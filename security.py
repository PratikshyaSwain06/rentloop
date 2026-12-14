"""Authentication, password hashing, HttpOnly cookie sessions, CSRF, Google OAuth PKCE, and rate limiting."""

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable
from uuid import uuid4

import bcrypt
import jwt
from dotenv import load_dotenv
from fastapi import Depends, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

APP_ENV = os.getenv("APP_ENV", "development").lower()
IS_PROD = APP_ENV == "production"

JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "")
if not JWT_SECRET_KEY:
    raise RuntimeError("JWT_SECRET_KEY must be set in .env or environment variables.")
if IS_PROD and (len(JWT_SECRET_KEY) < 32 or "replace-with" in JWT_SECRET_KEY.lower()):
    raise RuntimeError("Production requires a strong 32+ char JWT_SECRET_KEY.")

JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")
JWT_ISSUER = os.getenv("JWT_ISSUER", "rentloop")
JWT_AUDIENCE = os.getenv("JWT_AUDIENCE", "rentloop-web")
JWT_EXPIRE_MINUTES = int(os.getenv("JWT_EXPIRE_MINUTES", "1440"))

SESSION_COOKIE_NAME = "rentloop_session"
CSRF_COOKIE_NAME = "rentloop_csrf"
OAUTH_COOKIE_NAME = "rentloop_oauth"

bearer_scheme = HTTPBearer(auto_error=False)


def hash_password(password: str) -> str:
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))


def hash_request_payload(data: dict) -> str:
    canonical = json.dumps(data, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def create_access_token(user_id: str, email: str, token_version: int = 1) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user_id,
        "email": email,
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "jti": uuid4().hex,
        "tv": token_version,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=JWT_EXPIRE_MINUTES)).timestamp()),
    }
    return jwt.encode(payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)


def decode_access_token(token: str) -> dict:
    try:
        return jwt.decode(
            token,
            JWT_SECRET_KEY,
            algorithms=[JWT_ALGORITHM],
            issuer=JWT_ISSUER,
            audience=JWT_AUDIENCE,
            options={"require": ["sub", "exp", "iat", "iss", "aud", "jti"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired. Please log in again.",
        ) from exc
    except jwt.InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token.",
        ) from exc


def set_session_cookies(response: Response, token: str) -> str:
    max_age = JWT_EXPIRE_MINUTES * 60
    csrf_token = secrets.token_urlsafe(32)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=max_age,
        httponly=True,
        secure=IS_PROD,
        samesite="lax",
        path="/",
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        max_age=max_age,
        httponly=False,
        secure=IS_PROD,
        samesite="lax",
        path="/",
    )
    return csrf_token


def clear_session_cookies(response: Response) -> None:
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    response.delete_cookie(key=CSRF_COOKIE_NAME, path="/")


def revoke_token(jti: str, exp: int) -> None:
    from database import get_connection

    conn = get_connection()
    try:
        conn.execute(
            "INSERT OR IGNORE INTO revoked_tokens (jti, expires_at) VALUES (?, ?)",
            (jti, exp),
        )
        now_ts = int(datetime.now(timezone.utc).timestamp())
        conn.execute("DELETE FROM revoked_tokens WHERE expires_at < ?", (now_ts,))
        conn.commit()
    finally:
        conn.close()


# =============================================================================
# Google Cloud OAuth 2.0 (Authorization Code Flow + PKCE) Helpers
# =============================================================================


def get_google_oauth_config() -> dict:
    return {
        "client_id": os.getenv("GOOGLE_CLIENT_ID", "").strip(),
        "client_secret": os.getenv("GOOGLE_CLIENT_SECRET", "").strip(),
        "redirect_uri": os.getenv("GOOGLE_REDIRECT_URI", "").strip(),
    }


def is_google_oauth_configured() -> bool:
    cfg = get_google_oauth_config()
    return bool(cfg["client_id"] and cfg["client_secret"] and cfg["redirect_uri"])


def build_pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def sign_oauth_state(state_val: str, code_verifier: str) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "state": state_val,
        "cv": code_verifier,
        "iss": JWT_ISSUER,
        "aud": "rentloop-oauth",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=5)).timestamp()),
    }
    return jwt.encode(payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)


def verify_oauth_state(token: str) -> dict:
    try:
        return jwt.decode(
            token,
            JWT_SECRET_KEY,
            algorithms=[JWT_ALGORITHM],
            issuer=JWT_ISSUER,
            audience="rentloop-oauth",
            options={"require": ["state", "cv", "exp"]},
        )
    except jwt.InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="OAuth state expired or invalid. Please try signing in again.",
        ) from exc


# =============================================================================
# Rate Limiter & Auth Dependency
# =============================================================================


class RateLimiter:
    """Sliding-window rate limiter keyed by client IP and route scope."""

    def __init__(self, max_requests: int, window_seconds: int) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str) -> None:
        now = time.monotonic()
        q = self._hits[key]
        cutoff = now - self.window_seconds
        while q and q[0] < cutoff:
            q.popleft()
        if len(q) >= self.max_requests:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many requests. Please wait a moment and try again.",
            )
        q.append(now)

    def reset(self) -> None:
        self._hits.clear()


auth_rate_limiter = RateLimiter(max_requests=20, window_seconds=60)
booking_rate_limiter = RateLimiter(max_requests=30, window_seconds=60)


def rate_limit_dependency(limiter: RateLimiter, scope: str) -> Callable:
    def _dep(request: Request) -> None:
        client_ip = request.client.host if request.client else "unknown"
        limiter.check(f"{scope}:{client_ip}")

    return _dep


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> dict:
    using_cookie = False
    raw_token: str | None = None

    if credentials and credentials.scheme.lower() == "bearer":
        raw_token = credentials.credentials
    else:
        cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
        if cookie_token:
            raw_token = cookie_token
            using_cookie = True

    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )

    # Enforce double-submit CSRF protection on mutating cookie-authenticated requests
    if using_cookie and request.method.upper() in ("POST", "PUT", "PATCH", "DELETE"):
        csrf_cookie = request.cookies.get(CSRF_COOKIE_NAME, "")
        csrf_header = request.headers.get("X-CSRF-Token", "")
        if not csrf_cookie or not csrf_header or not hmac.compare_digest(csrf_cookie, csrf_header):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="CSRF token missing or invalid.",
            )

    payload = decode_access_token(raw_token)
    user_id = payload.get("sub")
    jti = payload.get("jti")
    token_version = payload.get("tv", 1)
    if not user_id or not jti:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token claims.",
        )

    from database import get_connection

    conn = get_connection()
    try:
        revoked = conn.execute(
            "SELECT 1 FROM revoked_tokens WHERE jti = ?",
            (jti,),
        ).fetchone()
        if revoked:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session has been revoked. Please log in again.",
            )

        row = conn.execute(
            """
            SELECT
                id, name, email, city, role, is_verified,
                email_verified, kyc_status, kyc_note,
                is_active, token_version, created_at
            FROM users WHERE id = ?
            """,
            (user_id,),
        ).fetchone()
    finally:
        conn.close()

    if not row:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account not found.",
        )
    if not row["is_active"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is suspended.",
        )
    if row["token_version"] != token_version:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session invalidated. Please log in again.",
        )

    user_dict = dict(row)
    user_dict["_jti"] = jti
    user_dict["_exp"] = payload.get("exp", 0)
    return user_dict


def require_admin(current_user: dict = Depends(get_current_user)) -> dict:
    if current_user.get("role") != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges required.",
        )
    return current_user


def create_one_time_token(conn, user_id: str, purpose: str, ttl_minutes: int = 30) -> str:
    raw = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    now = datetime.now(timezone.utc)
    expires_at = int((now + timedelta(minutes=ttl_minutes)).timestamp())
    conn.execute(
        """
        INSERT INTO auth_tokens (token_hash, user_id, purpose, expires_at, used_at, created_at)
        VALUES (?, ?, ?, ?, NULL, ?)
        """,
        (token_hash, user_id, purpose, expires_at, now.isoformat()),
    )
    return raw


def consume_one_time_token(conn, raw_token: str, purpose: str) -> str:
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    row = conn.execute(
        "SELECT * FROM auth_tokens WHERE token_hash = ? AND purpose = ?",
        (token_hash, purpose),
    ).fetchone()
    now_ts = int(datetime.now(timezone.utc).timestamp())
    if not row or row["used_at"] is not None or row["expires_at"] < now_ts:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Token is invalid, expired, or already used.",
        )
    conn.execute(
        "UPDATE auth_tokens SET used_at = ? WHERE token_hash = ?",
        (datetime.now(timezone.utc).isoformat(), token_hash),
    )
    return row["user_id"]


def authenticate_websocket_token(raw_token: str | None) -> dict | None:
    if not raw_token:
        return None
    try:
        payload = decode_access_token(raw_token)
    except HTTPException:
        return None
    user_id = payload.get("sub")
    jti = payload.get("jti")
    tv = payload.get("tv", 1)
    if not user_id or not jti:
        return None

    from database import get_connection

    conn = get_connection()
    try:
        if conn.execute("SELECT 1 FROM revoked_tokens WHERE jti = ?", (jti,)).fetchone():
            return None
        row = conn.execute(
            "SELECT id, name, email, role, is_active, token_version FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        if not row or not row["is_active"] or row["token_version"] != tv:
            return None
        return dict(row)
    finally:
        conn.close()
