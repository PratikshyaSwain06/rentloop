"""RentLoop FastAPI Application — REST APIs, Security Headers, and Frontend Serving."""

import asyncio
from collections import defaultdict
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import io
import json
import logging
import math
import os
from pathlib import Path
import secrets
import time
import urllib.parse
from uuid import uuid4

from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, Request, Response, UploadFile, WebSocket, WebSocketDisconnect, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
import httpx
from PIL import Image, ImageOps

from database import get_connection, init_db, record_audit_log, seed_db
from schemas import (
    AdminDisputeSettleRequest,
    AdminKycDecisionRequest,
    AdminUserStatusRequest,
    BookingCreateRequest,
    BookingStatusUpdateRequest,
    ChangePasswordRequest,
    CheckoutRequest,
    ConversationCreateRequest,
    DepositSettlementRequest,
    DisputeCreateRequest,
    ExtendBookingRequest,
    ForgotPasswordRequest,
    HandoverUpdateRequest,
    ItemCreateRequest,
    ItemUpdateRequest,
    KycRequest,
    LoginRequest,
    MessageCreateRequest,
    OfferCreateRequest,
    OfferRespondRequest,
    ProfileUpdateRequest,
    RegisterRequest,
    ReportCreateRequest,
    ResetPasswordRequest,
    ReviewCreateRequest,
    SavedSearchCreateRequest,
    VerifyEmailRequest,
    VerifyOtpRequest,
)
from security import (
    IS_PROD,
    OAUTH_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    auth_rate_limiter,
    authenticate_websocket_token,
    booking_rate_limiter,
    build_pkce_pair,
    clear_session_cookies,
    consume_one_time_token,
    create_access_token,
    create_one_time_token,
    get_current_user,
    get_google_oauth_config,
    hash_password,
    hash_request_payload,
    is_google_oauth_configured,
    rate_limit_dependency,
    require_admin,
    revoke_token,
    set_session_cookies,
    sign_oauth_state,
    verify_oauth_state,
    verify_password,
)

Image.MAX_IMAGE_PIXELS = 25_000_000
MAX_IMAGE_DIMENSION = 4096

logger = logging.getLogger("rentloop")
if not logger.handlers:
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
logger.setLevel(logging.INFO)

BASE_DIR = Path(__file__).resolve().parent
_raw_uploads = os.getenv("UPLOADS_DIR", "").strip()
UPLOADS_DIR = Path(_raw_uploads) if _raw_uploads else (BASE_DIR / "uploads")
MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB
ALLOWED_IMAGE_TYPES = {
    "image/jpeg": ".jpg",
    "image/png": ".png",
    "image/webp": ".webp",
}


class RealtimeBroker:
    """In-memory WebSocket connection hub for live chat & notifications."""

    def __init__(self) -> None:
        self._connections: dict[str, set[WebSocket]] = defaultdict(set)
        self._loop: asyncio.AbstractEventLoop | None = None

    def set_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    async def connect(self, user_id: str, ws: WebSocket) -> None:
        await ws.accept()
        self._connections[user_id].add(ws)

    def disconnect(self, user_id: str, ws: WebSocket) -> None:
        self._connections[user_id].discard(ws)

    async def _send_to_user(self, user_id: str, payload: dict) -> None:
        dead = []
        for ws in list(self._connections.get(user_id, set())):
            try:
                await ws.send_json(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self._connections[user_id].discard(ws)

    def push(self, user_id: str, payload: dict) -> None:
        if not self._connections.get(user_id) or self._loop is None:
            return
        try:
            asyncio.run_coroutine_threadsafe(self._send_to_user(user_id, payload), self._loop)
        except Exception:
            pass


realtime_broker = RealtimeBroker()


def create_notification(conn, user_id: str, notif_type: str, title: str, body: str) -> dict:
    notif_id = f"ntf-{uuid4().hex[:12]}"
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        INSERT INTO notifications (id, user_id, type, title, body, is_read, created_at)
        VALUES (?, ?, ?, ?, ?, 0, ?)
        """,
        (notif_id, user_id, notif_type, title[:120], body[:400], now),
    )
    notif = {
        "id": notif_id,
        "user_id": user_id,
        "type": notif_type,
        "title": title[:120],
        "body": body[:400],
        "is_read": False,
        "created_at": now,
    }
    realtime_broker.push(user_id, {"event": "notification", "notification": notif})
    return notif


@asynccontextmanager
async def lifespan(_app: FastAPI):
    realtime_broker.set_loop(asyncio.get_running_loop())
    UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
    init_db()
    seed_db()
    yield


app = FastAPI(
    title="RentLoop API",
    version="2.0.0",
    lifespan=lifespan,
)

# Compress HTML, CSS, JS, and JSON responses >= 500 bytes
app.add_middleware(GZipMiddleware, minimum_size=500)

# Configurable CORS driven by FRONTEND_URL / ALLOWED_ORIGINS
_raw_origins = os.getenv("ALLOWED_ORIGINS", "") or os.getenv("FRONTEND_URL", "")
_allowed_origins = [
    o.strip().rstrip("/")
    for o in _raw_origins.split(",")
    if o.strip().startswith(("http://", "https://"))
]
if _allowed_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "Authorization", "X-CSRF-Token", "Idempotency-Key", "X-Request-ID"],
    )


@app.middleware("http")
async def add_security_headers(request: Request, call_next) -> Response:
    req_id = request.headers.get("X-Request-ID") or uuid4().hex[:16]
    request.state.request_id = req_id
    started = time.perf_counter()

    response = await call_next(request)
    duration_ms = round((time.perf_counter() - started) * 1000, 1)

    response.headers["X-Request-ID"] = req_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(self), microphone=(), camera=()"
    if IS_PROD:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' https://unpkg.com; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://unpkg.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data: blob: https://images.unsplash.com https://*.tile.openstreetmap.org https://unpkg.com; "
        "connect-src 'self' ws: wss: https://nominatim.openstreetmap.org;"
    )
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
        response.headers["Pragma"] = "no-cache"
    elif request.url.path.startswith("/uploads/"):
        response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
    elif request.url.path in ("/styles.css", "/app.js", "/data.js"):
        response.headers["Cache-Control"] = "public, max-age=300, must-revalidate"
    elif request.url.path == "/":
        response.headers["Cache-Control"] = "no-cache"

    logger.info(
        json.dumps(
            {
                "event": "http_request",
                "request_id": req_id,
                "method": request.method,
                "path": request.url.path,
                "status": response.status_code,
                "duration_ms": duration_ms,
            }
        )
    )
    return response


@app.get("/api/health")
def health_check():
    conn = get_connection()
    try:
        conn.execute("SELECT 1").fetchone()
    finally:
        conn.close()
    return {"status": "ok", "service": "rentloop"}


# =============================================================================
# Auth Endpoints
# =============================================================================


@app.post(
    "/api/auth/register",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_dependency(auth_rate_limiter, "auth"))],
)
def register(payload: RegisterRequest, response: Response):
    conn = get_connection()
    try:
        existing = conn.execute(
            "SELECT id FROM users WHERE LOWER(email) = LOWER(?)",
            (payload.email,),
        ).fetchone()
        if existing:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An account with this email already exists.",
            )

        user_id = f"user-{uuid4().hex[:12]}"
        now = datetime.now(timezone.utc).isoformat()
        pw_hash = hash_password(payload.password)

        conn.execute(
            """
            INSERT INTO users (
                id, name, email, password_hash, city, role,
                is_verified, email_verified, kyc_status, created_at
            ) VALUES (?, ?, ?, ?, ?, 'user', 0, 0, 'none', ?)
            """,
            (user_id, payload.name, payload.email.lower(), pw_hash, payload.city, now),
        )
        verify_token = create_one_time_token(conn, user_id, "verify_email", ttl_minutes=60)
        conn.commit()

        token = create_access_token(user_id, payload.email.lower())
        set_session_cookies(response, token)
        res_body = {
            "access_token": token,
            "token_type": "bearer",
            "user": {
                "id": user_id,
                "name": payload.name,
                "email": payload.email.lower(),
                "city": payload.city,
                "role": "user",
                "is_verified": False,
                "email_verified": False,
                "kyc_status": "none",
            },
        }
        if not IS_PROD:
            res_body["dev_verify_token"] = verify_token
        return res_body
    finally:
        conn.close()


@app.post(
    "/api/auth/login",
    dependencies=[Depends(rate_limit_dependency(auth_rate_limiter, "auth"))],
)
def login(payload: LoginRequest, request: Request, response: Response):
    req_id = getattr(request.state, "request_id", None)
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM users WHERE LOWER(email) = LOWER(?)",
            (payload.email,),
        ).fetchone()
        if not row or not verify_password(payload.password, row["password_hash"]):
            record_audit_log(
                conn,
                actor_id=row["id"] if row else None,
                action="login_failed",
                resource_type="user",
                outcome="denied",
                request_id=req_id,
            )
            conn.commit()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid email or password.",
            )
        if not row["is_active"]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Account is suspended.",
            )

        record_audit_log(
            conn,
            actor_id=row["id"],
            action="login_success",
            resource_type="user",
            resource_id=row["id"],
            outcome="success",
            request_id=req_id,
        )
        conn.commit()
    finally:
        conn.close()

    token = create_access_token(row["id"], row["email"], row["token_version"])
    set_session_cookies(response, token)
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": row["id"],
            "name": row["name"],
            "email": row["email"],
            "city": row["city"],
            "role": row["role"],
            "is_verified": bool(row["is_verified"]),
            "email_verified": bool(row["email_verified"]),
            "kyc_status": row["kyc_status"],
        },
    }


@app.post("/api/auth/logout")
def logout(request: Request, response: Response, current_user: dict = Depends(get_current_user)):
    revoke_token(current_user["_jti"], current_user["_exp"])
    clear_session_cookies(response)
    conn = get_connection()
    try:
        record_audit_log(
            conn,
            actor_id=current_user["id"],
            action="logout",
            resource_type="session",
            outcome="success",
            request_id=getattr(request.state, "request_id", None),
        )
        conn.commit()
    finally:
        conn.close()
    return {"logged_out": True}


@app.post("/api/auth/logout-all")
def logout_all(request: Request, response: Response, current_user: dict = Depends(get_current_user)):
    clear_session_cookies(response)
    conn = get_connection()
    try:
        conn.execute(
            "UPDATE users SET token_version = token_version + 1 WHERE id = ?",
            (current_user["id"],),
        )
        record_audit_log(
            conn,
            actor_id=current_user["id"],
            action="logout_all",
            resource_type="session",
            outcome="success",
            request_id=getattr(request.state, "request_id", None),
        )
        conn.commit()
    finally:
        conn.close()
    return {"logged_out_all": True}


@app.get("/api/auth/providers")
def get_auth_providers():
    return {"google_enabled": is_google_oauth_configured()}


@app.get(
    "/api/auth/google/login",
    dependencies=[Depends(rate_limit_dependency(auth_rate_limiter, "oauth"))],
)
def google_oauth_login():
    if not is_google_oauth_configured():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Google Sign-In is not configured on this server.",
        )
    cfg = get_google_oauth_config()
    state_val = secrets.token_urlsafe(24)
    code_verifier, code_challenge = build_pkce_pair()
    signed_state = sign_oauth_state(state_val, code_verifier)

    params = urllib.parse.urlencode(
        {
            "client_id": cfg["client_id"],
            "redirect_uri": cfg["redirect_uri"],
            "response_type": "code",
            "scope": "openid email profile",
            "state": state_val,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "prompt": "select_account",
        }
    )
    redirect = RedirectResponse(
        url=f"https://accounts.google.com/o/oauth2/v2/auth?{params}",
        status_code=status.HTTP_302_FOUND,
    )
    redirect.set_cookie(
        key=OAUTH_COOKIE_NAME,
        value=signed_state,
        max_age=300,
        httponly=True,
        secure=IS_PROD,
        samesite="lax",
        path="/",
    )
    return redirect


@app.get(
    "/api/auth/google/callback",
    dependencies=[Depends(rate_limit_dependency(auth_rate_limiter, "oauth"))],
)
async def google_oauth_callback(
    request: Request,
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
):
    frontend_url = os.getenv("FRONTEND_URL", "/").strip() or "/"
    if error or not code or not state:
        return RedirectResponse(url=f"{frontend_url}?auth_error=google_cancelled", status_code=302)

    oauth_cookie = request.cookies.get(OAUTH_COOKIE_NAME)
    if not oauth_cookie:
        raise HTTPException(status_code=400, detail="Missing OAuth session cookie.")

    saved = verify_oauth_state(oauth_cookie)
    if not secrets.compare_digest(saved["state"], state):
        raise HTTPException(status_code=400, detail="OAuth state mismatch.")

    cfg = get_google_oauth_config()
    async with httpx.AsyncClient(timeout=10.0) as client:
        token_resp = await client.post(
            "https://oauth2.googleapis.com/token",
            data={
                "client_id": cfg["client_id"],
                "client_secret": cfg["client_secret"],
                "code": code,
                "code_verifier": saved["cv"],
                "grant_type": "authorization_code",
                "redirect_uri": cfg["redirect_uri"],
            },
        )
        if token_resp.status_code != 200:
            raise HTTPException(status_code=401, detail="Failed to exchange Google OAuth code.")
        google_tokens = token_resp.json()

        userinfo_resp = await client.get(
            "https://openidconnect.googleapis.com/v1/userinfo",
            headers={"Authorization": f"Bearer {google_tokens.get('access_token', '')}"},
        )
        if userinfo_resp.status_code != 200:
            raise HTTPException(status_code=401, detail="Failed to verify Google profile.")
        profile = userinfo_resp.json()

    if not profile.get("email_verified") or not profile.get("email") or not profile.get("sub"):
        raise HTTPException(status_code=403, detail="Google account email must be verified.")

    google_sub = str(profile["sub"])
    email = str(profile["email"]).lower()
    name = str(profile.get("name") or email.split("@")[0])[:80]

    conn = get_connection()
    try:
        row = conn.execute("SELECT * FROM users WHERE google_sub = ?", (google_sub,)).fetchone()
        if not row:
            row = conn.execute("SELECT * FROM users WHERE LOWER(email) = ?", (email,)).fetchone()
            if row:
                # Link verified Google identity to existing account
                conn.execute("UPDATE users SET google_sub = ? WHERE id = ?", (google_sub, row["id"]))
            else:
                user_id = f"user-{uuid4().hex[:12]}"
                now = datetime.now(timezone.utc).isoformat()
                random_pw = hash_password(secrets.token_urlsafe(32))
                conn.execute(
                    """
                    INSERT INTO users (id, name, email, password_hash, city, is_verified, google_sub, created_at)
                    VALUES (?, ?, ?, ?, 'Bengaluru, IN', 1, ?, ?)
                    """,
                    (user_id, name, email, random_pw, google_sub, now),
                )
                row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

        if not row["is_active"]:
            raise HTTPException(status_code=403, detail="Account is suspended.")

        record_audit_log(
            conn,
            actor_id=row["id"],
            action="google_login",
            resource_type="user",
            resource_id=row["id"],
            outcome="success",
            request_id=getattr(request.state, "request_id", None),
        )
        conn.commit()
        jwt_token = create_access_token(row["id"], row["email"], row["token_version"])
    finally:
        conn.close()

    redirect = RedirectResponse(url=frontend_url, status_code=status.HTTP_302_FOUND)
    redirect.delete_cookie(key=OAUTH_COOKIE_NAME, path="/")
    set_session_cookies(redirect, jwt_token)
    return redirect


@app.get("/api/auth/me")
def get_me(current_user: dict = Depends(get_current_user)):
    return {
        "id": current_user["id"],
        "name": current_user["name"],
        "email": current_user["email"],
        "city": current_user["city"],
        "role": current_user["role"],
        "is_verified": bool(current_user["is_verified"]),
        "email_verified": bool(current_user["email_verified"]),
        "kyc_status": current_user["kyc_status"],
        "kyc_note": current_user["kyc_note"],
        "created_at": current_user["created_at"],
    }


@app.post("/api/auth/resend-verification")
def resend_email_verification(current_user: dict = Depends(get_current_user)):
    if current_user.get("email_verified"):
        return {"email_verified": True, "message": "Email is already verified."}
    conn = get_connection()
    try:
        token = create_one_time_token(conn, current_user["id"], "verify_email", ttl_minutes=60)
        conn.commit()
    finally:
        conn.close()
    res = {"message": "Verification token generated."}
    if not IS_PROD:
        res["dev_verify_token"] = token
    return res


@app.post(
    "/api/auth/verify-email",
    dependencies=[Depends(rate_limit_dependency(auth_rate_limiter, "auth"))],
)
def verify_email(payload: VerifyEmailRequest):
    conn = get_connection()
    try:
        uid = consume_one_time_token(conn, payload.token, "verify_email")
        conn.execute("UPDATE users SET email_verified = 1 WHERE id = ?", (uid,))
        record_audit_log(conn, actor_id=uid, action="email_verified", resource_type="user", resource_id=uid)
        conn.commit()
    finally:
        conn.close()
    return {"email_verified": True}


@app.post(
    "/api/auth/forgot-password",
    dependencies=[Depends(rate_limit_dependency(auth_rate_limiter, "auth"))],
)
def forgot_password(payload: ForgotPasswordRequest):
    conn = get_connection()
    dev_token = None
    try:
        row = conn.execute(
            "SELECT id FROM users WHERE LOWER(email) = LOWER(?)", (payload.email,)
        ).fetchone()
        if row:
            dev_token = create_one_time_token(conn, row["id"], "reset_password", ttl_minutes=30)
            record_audit_log(
                conn,
                actor_id=row["id"],
                action="password_reset_requested",
                resource_type="user",
                resource_id=row["id"],
            )
            conn.commit()
    finally:
        conn.close()

    resp = {"message": "If an account exists for that email, a reset token has been generated."}
    if not IS_PROD and dev_token:
        resp["dev_reset_token"] = dev_token
    return resp


@app.post(
    "/api/auth/reset-password",
    dependencies=[Depends(rate_limit_dependency(auth_rate_limiter, "auth"))],
)
def reset_password(payload: ResetPasswordRequest):
    conn = get_connection()
    try:
        uid = consume_one_time_token(conn, payload.token, "reset_password")
        new_hash = hash_password(payload.new_password)
        conn.execute(
            "UPDATE users SET password_hash = ?, token_version = token_version + 1 WHERE id = ?",
            (new_hash, uid),
        )
        record_audit_log(conn, actor_id=uid, action="password_reset_completed", resource_type="user", resource_id=uid)
        conn.commit()
    finally:
        conn.close()
    return {"password_reset": True}


@app.patch("/api/profile")
def update_profile(payload: ProfileUpdateRequest, current_user: dict = Depends(get_current_user)):
    updates, params = [], []
    if payload.name is not None:
        updates.append("name = ?")
        params.append(payload.name)
    if payload.city is not None:
        updates.append("city = ?")
        params.append(payload.city)
    if not updates:
        return {"updated": False}
    params.append(current_user["id"])
    conn = get_connection()
    try:
        conn.execute(f"UPDATE users SET {', '.join(updates)} WHERE id = ?", params)
        conn.commit()
        row = conn.execute(
            "SELECT id, name, email, city, role, is_verified, email_verified, kyc_status FROM users WHERE id = ?",
            (current_user["id"],),
        ).fetchone()
    finally:
        conn.close()
    return {"user": dict(row)}


@app.post("/api/profile/change-password")
def change_password(
    payload: ChangePasswordRequest,
    response: Response,
    current_user: dict = Depends(get_current_user),
):
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT password_hash, token_version FROM users WHERE id = ?",
            (current_user["id"],),
        ).fetchone()
        if not verify_password(payload.current_password, row["password_hash"]):
            raise HTTPException(status_code=400, detail="Current password is incorrect.")
        new_tv = row["token_version"] + 1
        conn.execute(
            "UPDATE users SET password_hash = ?, token_version = ? WHERE id = ?",
            (hash_password(payload.new_password), new_tv, current_user["id"]),
        )
        record_audit_log(conn, actor_id=current_user["id"], action="password_changed", resource_type="user", resource_id=current_user["id"])
        conn.commit()
    finally:
        conn.close()
    new_token = create_access_token(current_user["id"], current_user["email"], new_tv)
    set_session_cookies(response, new_token)
    return {"password_changed": True}


@app.post("/api/profile/kyc-request")
def request_kyc(payload: KycRequest, current_user: dict = Depends(get_current_user)):
    conn = get_connection()
    try:
        conn.execute(
            "UPDATE users SET kyc_status = 'pending', kyc_note = ? WHERE id = ?",
            (payload.note.strip(), current_user["id"]),
        )
        record_audit_log(conn, actor_id=current_user["id"], action="kyc_requested", resource_type="user", resource_id=current_user["id"])
        conn.commit()
    finally:
        conn.close()
    return {"kyc_status": "pending"}


@app.get("/api/users/{user_id}/public")
def get_public_owner_profile(user_id: str):
    conn = get_connection()
    try:
        user = conn.execute(
            "SELECT id, name, city, is_verified, created_at FROM users WHERE id = ? AND is_active = 1",
            (user_id,),
        ).fetchone()
        if not user:
            raise HTTPException(status_code=404, detail="Owner not found.")
        items = conn.execute(
            """
            SELECT id, title, category, price_per_day, area, rating, reviews, image_url, badge
            FROM items WHERE owner_id = ? AND is_available = 1
            ORDER BY created_at DESC
            """,
            (user_id,),
        ).fetchall()
        rev_agg = conn.execute(
            """
            SELECT COUNT(*) AS cnt, AVG(r.rating) AS avg_r
            FROM reviews r JOIN items i ON r.item_id = i.id
            WHERE i.owner_id = ?
            """,
            (user_id,),
        ).fetchone()
    finally:
        conn.close()
    return {
        "owner": {
            "id": user["id"],
            "name": user["name"],
            "city": user["city"],
            "is_verified": bool(user["is_verified"]),
            "member_since": user["created_at"][:10],
            "review_count": int(rev_agg["cnt"] or 0),
            "avg_rating": round(float(rev_agg["avg_r"]), 1) if rev_agg["avg_r"] else None,
        },
        "items": [dict(i) for i in items],
    }


# =============================================================================
# Notifications & Real-Time WebSocket
# =============================================================================


@app.get("/api/notifications")
def get_notifications(current_user: dict = Depends(get_current_user)):
    conn = get_connection()
    try:
        rows = conn.execute(
            """
            SELECT id, type, title, body, is_read, created_at
            FROM notifications
            WHERE user_id = ?
            ORDER BY created_at DESC
            LIMIT 30
            """,
            (current_user["id"],),
        ).fetchall()
    finally:
        conn.close()
    notifs = [{**dict(r), "is_read": bool(r["is_read"])} for r in rows]
    unread = sum(1 for n in notifs if not n["is_read"])
    return {"notifications": notifs, "unread_count": unread}


@app.post("/api/notifications/read-all")
def mark_notifications_read(current_user: dict = Depends(get_current_user)):
    conn = get_connection()
    try:
        conn.execute(
            "UPDATE notifications SET is_read = 1 WHERE user_id = ? AND is_read = 0",
            (current_user["id"],),
        )
        conn.commit()
    finally:
        conn.close()
    return {"marked_read": True}


@app.websocket("/api/ws")
async def websocket_endpoint(ws: WebSocket):
    raw_token = ws.cookies.get(SESSION_COOKIE_NAME) or ws.query_params.get("token")
    user = authenticate_websocket_token(raw_token)
    if not user:
        await ws.close(code=4401)
        return
    uid = user["id"]
    await realtime_broker.connect(uid, ws)
    try:
        await ws.send_json({"event": "connected", "user_id": uid})
        while True:
            msg = await ws.receive_text()
            if msg == "ping":
                await ws.send_json({"event": "pong"})
    except WebSocketDisconnect:
        pass
    finally:
        realtime_broker.disconnect(uid, ws)


# =============================================================================
# Items Endpoints
# =============================================================================


def haversine_km(lat1: float, lng1: float, lat2: float, lng2: float) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lng2 - lng1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return round(2 * r * math.atan2(math.sqrt(a), math.sqrt(1 - a)), 1)


@app.get("/api/items")
def list_items(
    category: str | None = Query(default=None),
    search: str | None = Query(default=None, max_length=100),
    city: str | None = Query(default=None, max_length=80),
    priceRange: str | None = Query(default=None),
    verifiedOnly: bool = Query(default=False),
    sort: str = Query(default="newest"),
    user_lat: float | None = Query(default=None, ge=-90.0, le=90.0),
    user_lng: float | None = Query(default=None, ge=-180.0, le=180.0),
    max_distance_km: float | None = Query(default=None, gt=0, le=500),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
):
    query = """
        SELECT
            i.*,
            u.name AS owner_name,
            u.is_verified AS owner_verified
        FROM items i
        JOIN users u ON i.owner_id = u.id
        WHERE i.is_available = 1
    """
    params: list = []

    if category and category != "all":
        query += " AND i.category = ?"
        params.append(category)

    if city and city != "All Locations":
        query += " AND i.city = ?"
        params.append(city)

    if verifiedOnly:
        query += " AND u.is_verified = 1"

    if priceRange == "under500":
        query += " AND i.price_per_day < 500"
    elif priceRange == "500to1500":
        query += " AND i.price_per_day >= 500 AND i.price_per_day <= 1500"
    elif priceRange == "above1500":
        query += " AND i.price_per_day > 1500"

    if search and search.strip():
        like = f"%{search.strip().lower()}%"
        query += " AND (LOWER(i.title) LIKE ? OR LOWER(i.area) LIKE ? OR LOWER(i.category) LIKE ? OR LOWER(i.description) LIKE ?)"
        params.extend([like, like, like, like])

    sort_clauses = {
        "newest": "i.created_at DESC",
        "price_asc": "i.price_per_day ASC",
        "price_desc": "i.price_per_day DESC",
        "rating_desc": "i.rating DESC, i.reviews DESC",
        "distance_asc": "i.distance_km ASC",
    }
    query += f" ORDER BY {sort_clauses.get(sort, 'i.created_at DESC')}"

    conn = get_connection()
    try:
        rows = conn.execute(query, params).fetchall()
        matched_ids = [r["id"] for r in rows]
        images_by_item: dict[str, list[str]] = {}
        if matched_ids:
            placeholders = ",".join("?" for _ in matched_ids)
            img_rows = conn.execute(
                f"SELECT item_id, image_url FROM item_images WHERE item_id IN ({placeholders}) ORDER BY sort_order ASC",
                matched_ids,
            ).fetchall()
            for ir in img_rows:
                images_by_item.setdefault(ir["item_id"], []).append(ir["image_url"])
    finally:
        conn.close()

    items = []
    for r in rows:
        dist = (
            haversine_km(user_lat, user_lng, float(r["lat"]), float(r["lng"]))
            if user_lat is not None and user_lng is not None
            else r["distance_km"]
        )
        if max_distance_km is not None and dist > max_distance_km:
            continue
        items.append(
            {
                "id": r["id"],
                "owner_id": r["owner_id"],
                "ownerName": r["owner_name"],
                "verifiedOwner": bool(r["owner_verified"]),
                "title": r["title"],
                "category": r["category"],
                "pricePerDay": r["price_per_day"],
                "deposit": r["deposit"],
                "area": r["area"],
                "city": r["city"],
                "lat": r["lat"],
                "lng": r["lng"],
                "distanceKm": dist,
                "rating": r["rating"],
                "reviews": r["reviews"],
                "viewsCount": r["views_count"],
                "responseTime": "< 15 min" if r["owner_verified"] else "< 1 hr",
                "description": r["description"],
                "image": r["image_url"],
                "images": images_by_item.get(r["id"]) or ([r["image_url"]] if r["image_url"] else []),
                "badge": r["badge"],
                "deliveryAvailable": bool(r["delivery_available"]),
                "deliveryFee": int(r["delivery_fee"]),
                "is_available": bool(r["is_available"]),
                "created_at": r["created_at"],
            }
        )

    if sort == "distance_asc" and user_lat is not None and user_lng is not None:
        items.sort(key=lambda x: x["distanceKm"])

    total_count = len(items)
    paged_items = items[offset : offset + limit]
    return {"items": paged_items, "count": len(paged_items), "total": total_count}


@app.post("/api/items/{item_id}/view")
def record_item_view(item_id: str):
    conn = get_connection()
    try:
        conn.execute(
            "UPDATE items SET views_count = views_count + 1 WHERE id = ?",
            (item_id,),
        )
        conn.commit()
        row = conn.execute("SELECT views_count FROM items WHERE id = ?", (item_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Item not found.")
        return {"item_id": item_id, "views_count": row["views_count"]}
    finally:
        conn.close()


@app.get("/api/items/{item_id}/availability")
def get_item_availability(item_id: str):
    conn = get_connection()
    try:
        item = conn.execute(
            "SELECT id, is_available FROM items WHERE id = ?", (item_id,)
        ).fetchone()
        if not item or not item["is_available"]:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Item not found or unavailable.",
            )

        today_str = datetime.now(timezone.utc).date().isoformat()
        rows = conn.execute(
            """
            SELECT start_date, end_date, status
            FROM bookings
            WHERE item_id = ?
              AND status IN ('pending', 'approved', 'active')
              AND end_date >= ?
            ORDER BY start_date ASC
            """,
            (item_id, today_str),
        ).fetchall()
    finally:
        conn.close()

    return {
        "item_id": item_id,
        "booked_ranges": [dict(r) for r in rows],
    }


def _detect_image_ext(data: bytes) -> str | None:
    if data.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return ".webp"
    return None


@app.post(
    "/api/uploads/image",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_dependency(booking_rate_limiter, "uploads"))],
)
async def upload_image(
    file: UploadFile = File(...),
    _current_user: dict = Depends(get_current_user),
):
    if file.content_type not in ALLOWED_IMAGE_TYPES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only JPEG, PNG, and WebP images are allowed.",
        )

    data = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Image size must not exceed 5 MB.",
        )

    ext = _detect_image_ext(data)
    if not ext:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or corrupted image file.",
        )

    # Decode, enforce max dimensions, strip EXIF/GPS metadata, and re-encode cleanly
    try:
        with Image.open(io.BytesIO(data)) as img:
            img.verify()
        with Image.open(io.BytesIO(data)) as img:
            if img.width > MAX_IMAGE_DIMENSION or img.height > MAX_IMAGE_DIMENSION:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Image dimensions must not exceed {MAX_IMAGE_DIMENSION}x{MAX_IMAGE_DIMENSION}px.",
                )
            normalized = ImageOps.exif_transpose(img)
            mode = "RGB" if ext == ".jpg" else ("RGBA" if normalized.mode in ("RGBA", "LA") else "RGB")
            clean_img = Image.new(mode, normalized.size)
            clean_img.paste(normalized.convert(mode))

            out_buf = io.BytesIO()
            fmt = {".jpg": "JPEG", ".png": "PNG", ".webp": "WEBP"}[ext]
            save_kwargs = {"quality": 88} if fmt in ("JPEG", "WEBP") else {"optimize": True}
            clean_img.save(out_buf, format=fmt, **save_kwargs)
            clean_bytes = out_buf.getvalue()
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Image could not be safely decoded.",
        ) from exc

    UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
    filename = f"{uuid4().hex}{ext}"
    dest = UPLOADS_DIR / filename
    dest.write_bytes(clean_bytes)
    return {"image_url": f"/uploads/{filename}"}


@app.post("/api/items", status_code=status.HTTP_201_CREATED)
def create_item(
    payload: ItemCreateRequest,
    current_user: dict = Depends(get_current_user),
):
    item_id = f"item-{uuid4().hex[:12]}"
    now = datetime.now(timezone.utc).isoformat()
    deposit = (
        payload.deposit
        if payload.deposit is not None
        else int(round(payload.price_per_day * 2.5))
    )
    gallery = list(payload.images)
    primary_image = payload.image_url or (gallery[0] if gallery else "")
    if primary_image and primary_image not in gallery:
        gallery.insert(0, primary_image)

    item_lat = payload.lat if payload.lat is not None else 12.9716
    item_lng = payload.lng if payload.lng is not None else 77.5946

    conn = get_connection()
    try:
        conn.execute(
            """
            INSERT INTO items (
                id, owner_id, title, category, price_per_day, deposit,
                area, city, lat, lng, distance_km, rating, reviews, description,
                image_url, badge, delivery_available, delivery_fee, is_available, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                item_id,
                current_user["id"],
                payload.title,
                payload.category,
                payload.price_per_day,
                deposit,
                payload.area,
                payload.city,
                item_lat,
                item_lng,
                1.0,
                5.0,
                1,
                payload.description,
                primary_image,
                payload.badge,
                1 if payload.delivery_available else 0,
                payload.delivery_fee if payload.delivery_available else 0,
                1,
                now,
            ),
        )
        for idx, img_url in enumerate(gallery):
            conn.execute(
                """
                INSERT INTO item_images (id, item_id, image_url, sort_order, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (f"img-{uuid4().hex[:12]}", item_id, img_url, idx, now),
            )

        # Trigger Saved Search Alerts for matching users
        saved_rows = conn.execute(
            "SELECT * FROM saved_searches WHERE user_id != ?", (current_user["id"],)
        ).fetchall()
        title_lower = payload.title.lower()
        for ss in saved_rows:
            if ss["category"] != "all" and ss["category"] != payload.category:
                continue
            if ss["max_price"] is not None and payload.price_per_day > ss["max_price"]:
                continue
            if ss["query"] and ss["query"].lower() not in title_lower:
                continue
            create_notification(
                conn,
                ss["user_id"],
                "alert",
                "Saved Search Match!",
                f"New listing matches your alert: {payload.title} at ₹{payload.price_per_day}/day in {payload.area}.",
            )

        conn.commit()
    finally:
        conn.close()

    return {
        "item": {
            "id": item_id,
            "owner_id": current_user["id"],
            "ownerName": current_user["name"],
            "verifiedOwner": bool(current_user["is_verified"]),
            "title": payload.title,
            "category": payload.category,
            "pricePerDay": payload.price_per_day,
            "deposit": deposit,
            "area": payload.area,
            "city": payload.city,
            "lat": item_lat,
            "lng": item_lng,
            "distanceKm": 1.0,
            "rating": 5.0,
            "reviews": 1,
            "description": payload.description,
            "image": primary_image,
            "images": gallery,
            "badge": payload.badge,
            "is_available": True,
            "created_at": now,
        }
    }


@app.delete("/api/items/{item_id}")
def delete_item(
    item_id: str,
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    conn = get_connection()
    local_files_to_clean: list[str] = []
    try:
        row = conn.execute(
            "SELECT id, owner_id, image_url FROM items WHERE id = ?",
            (item_id,),
        ).fetchone()
        if not row:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Item not found.",
            )
        if row["owner_id"] != current_user["id"]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have permission to delete this item.",
            )

        img_rows = conn.execute(
            "SELECT image_url FROM item_images WHERE item_id = ?", (item_id,)
        ).fetchall()
        candidates = {r["image_url"] for r in img_rows if r["image_url"]}
        if row["image_url"]:
            candidates.add(row["image_url"])

        conn.execute("DELETE FROM items WHERE id = ?", (item_id,))
        record_audit_log(
            conn,
            actor_id=current_user["id"],
            action="item_deleted",
            resource_type="item",
            resource_id=item_id,
            outcome="success",
            request_id=getattr(request.state, "request_id", None),
        )
        conn.commit()

        for url in candidates:
            if url.startswith("/uploads/"):
                still_used = conn.execute(
                    "SELECT 1 FROM item_images WHERE image_url = ? LIMIT 1", (url,)
                ).fetchone()
                if not still_used:
                    local_files_to_clean.append(url.removeprefix("/uploads/"))
    finally:
        conn.close()

    for fname in local_files_to_clean:
        safe_path = (UPLOADS_DIR / Path(fname).name).resolve()
        if safe_path.parent == UPLOADS_DIR.resolve() and safe_path.is_file():
            safe_path.unlink(missing_ok=True)

    return {"deleted": True, "id": item_id}


# =============================================================================
# Bookings Endpoints
# =============================================================================


def calculate_server_rental_breakdown(price_per_day: int, days: int) -> tuple[int, int, int]:
    """Compute (base_rental, service_fee, total_price) strictly on the server."""
    if days >= 30:
        base = round(price_per_day * days * 0.70)
    elif days >= 7:
        base = round(price_per_day * days * 0.85)
    else:
        base = price_per_day * days
    service_fee = round(base * 0.08)
    return base, service_fee, base + service_fee


@app.post(
    "/api/bookings",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_dependency(booking_rate_limiter, "bookings"))],
)
def create_booking(
    payload: BookingCreateRequest,
    request: Request,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key", max_length=128),
    current_user: dict = Depends(get_current_user),
):
    req_hash = hash_request_payload(payload.model_dump())
    req_id = getattr(request.state, "request_id", None)

    conn = get_connection(isolation_level=None)
    try:
        conn.execute("BEGIN IMMEDIATE")

        if idempotency_key:
            idem = conn.execute(
                """
                SELECT request_hash, status_code, response_json
                FROM idempotency_keys
                WHERE user_id = ? AND operation = 'create_booking' AND idem_key = ?
                """,
                (current_user["id"], idempotency_key),
            ).fetchone()
            if idem:
                conn.execute("ROLLBACK")
                if idem["request_hash"] != req_hash:
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail="Idempotency-Key already used with different request data.",
                    )
                return JSONResponse(
                    status_code=idem["status_code"],
                    content=json.loads(idem["response_json"]),
                )

        item = conn.execute(
            "SELECT id, owner_id, title, price_per_day, deposit, badge, delivery_available, delivery_fee, is_available FROM items WHERE id = ?",
            (payload.item_id,),
        ).fetchone()
        if not item or not item["is_available"]:
            conn.execute("ROLLBACK")
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Rental item not found or unavailable.",
            )

        if item["owner_id"] == current_user["id"]:
            conn.execute("ROLLBACK")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="You cannot book your own listing.",
            )

        if payload.delivery_mode == "delivery" and not item["delivery_available"]:
            conn.execute("ROLLBACK")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Doorstep delivery is not offered for this listing.",
            )
        delivery_fee = int(item["delivery_fee"]) if payload.delivery_mode == "delivery" else 0

        start_str = payload.start_date.isoformat()
        end_str = payload.end_date.isoformat()

        # Atomic under BEGIN IMMEDIATE: no two overlapping bookings can commit
        overlap = conn.execute(
            """
            SELECT id FROM bookings
            WHERE item_id = ?
              AND status IN ('pending', 'approved', 'active')
              AND start_date < ?
              AND end_date > ?
            """,
            (payload.item_id, end_str, start_str),
        ).fetchone()
        if overlap:
            conn.execute("ROLLBACK")
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Selected dates overlap with an existing booking.",
            )

        days = (payload.end_date - payload.start_date).days
        _, service_fee, base_plus_fee = calculate_server_rental_breakdown(
            item["price_per_day"], days
        )
        total_price = base_plus_fee + delivery_fee
        booking_status = "approved" if item["badge"] == "Instant Rent" else "pending"
        pickup_otp = f"{secrets.randbelow(9000) + 1000}"
        return_otp = f"{secrets.randbelow(9000) + 1000}"

        booking_id = f"bk-{uuid4().hex[:12]}"
        now = datetime.now(timezone.utc).isoformat()

        conn.execute(
            """
            INSERT INTO bookings (
                id, item_id, renter_id, start_date, end_date,
                total_price, daily_rate_snapshot, deposit_snapshot,
                service_fee_snapshot, delivery_mode, delivery_fee_snapshot,
                currency, status, pickup_otp, return_otp, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'INR', ?, ?, ?, ?)
            """,
            (
                booking_id,
                payload.item_id,
                current_user["id"],
                start_str,
                end_str,
                total_price,
                item["price_per_day"],
                item["deposit"],
                service_fee,
                payload.delivery_mode,
                delivery_fee,
                booking_status,
                pickup_otp,
                return_otp,
                now,
            ),
        )

        response_body = {
            "booking": {
                "id": booking_id,
                "item_id": payload.item_id,
                "item_title": item["title"],
                "renter_id": current_user["id"],
                "start_date": start_str,
                "end_date": end_str,
                "days": days,
                "daily_rate_snapshot": item["price_per_day"],
                "deposit_snapshot": item["deposit"],
                "service_fee_snapshot": service_fee,
                "delivery_mode": payload.delivery_mode,
                "delivery_fee_snapshot": delivery_fee,
                "currency": "INR",
                "total_price": total_price,
                "status": booking_status,
                "pickup_otp": pickup_otp,
                "created_at": now,
            }
        }

        if idempotency_key:
            conn.execute(
                """
                INSERT INTO idempotency_keys (
                    user_id, operation, idem_key, request_hash, status_code, response_json, created_at
                ) VALUES (?, 'create_booking', ?, ?, 201, ?, ?)
                """,
                (current_user["id"], idempotency_key, req_hash, json.dumps(response_body), now),
            )

        record_audit_log(
            conn,
            actor_id=current_user["id"],
            action="booking_created",
            resource_type="booking",
            resource_id=booking_id,
            outcome="success",
            detail=f"item={payload.item_id} {start_str}..{end_str} total={total_price}",
            request_id=req_id,
        )
        create_notification(
            conn,
            item["owner_id"],
            "booking",
            "New Rental Booking",
            f"{current_user['name']} booked {item['title']} ({start_str} to {end_str}).",
        )
        conn.execute("COMMIT")
        return response_body
    except HTTPException:
        raise
    except Exception:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


@app.get("/api/bookings/my")
def get_my_bookings(current_user: dict = Depends(get_current_user)):
    conn = get_connection()
    try:
        rows = conn.execute(
            """
            SELECT
                b.*,
                i.title AS item_title,
                i.area AS item_area,
                i.city AS item_city,
                i.deposit AS item_deposit,
                i.image_url AS item_image,
                i.category AS item_category,
                p.payment_status AS payment_status,
                p.provider_ref AS payment_ref,
                EXISTS(SELECT 1 FROM reviews rev WHERE rev.booking_id = b.id) AS has_review
            FROM bookings b
            JOIN items i ON b.item_id = i.id
            LEFT JOIN payments p ON p.booking_id = b.id
            WHERE b.renter_id = ?
            ORDER BY b.created_at DESC
            """,
            (current_user["id"],),
        ).fetchall()
    finally:
        conn.close()

    return {"bookings": [dict(r) for r in rows]}


# =============================================================================
# Phase 1: Owner Dashboard & Booking Approvals
# =============================================================================


@app.get("/api/owner/items")
def get_owner_items(current_user: dict = Depends(get_current_user)):
    conn = get_connection()
    try:
        rows = conn.execute(
            """
            SELECT * FROM items
            WHERE owner_id = ?
            ORDER BY created_at DESC
            """,
            (current_user["id"],),
        ).fetchall()
    finally:
        conn.close()

    items = [
        {
            "id": r["id"],
            "title": r["title"],
            "category": r["category"],
            "pricePerDay": r["price_per_day"],
            "deposit": r["deposit"],
            "area": r["area"],
            "city": r["city"],
            "is_available": bool(r["is_available"]),
            "badge": r["badge"],
            "created_at": r["created_at"],
        }
        for r in rows
    ]
    return {"items": items}


@app.patch("/api/items/{item_id}")
def update_item(
    item_id: str,
    payload: ItemUpdateRequest,
    current_user: dict = Depends(get_current_user),
):
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM items WHERE id = ?",
            (item_id,),
        ).fetchone()
        if not row:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Item not found.",
            )
        if row["owner_id"] != current_user["id"]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have permission to modify this item.",
            )

        updates = []
        params = []
        if payload.title is not None:
            updates.append("title = ?")
            params.append(payload.title)
        if payload.price_per_day is not None:
            updates.append("price_per_day = ?")
            params.append(payload.price_per_day)
        if payload.deposit is not None:
            updates.append("deposit = ?")
            params.append(payload.deposit)
        if payload.description is not None:
            updates.append("description = ?")
            params.append(payload.description)
        if payload.lat is not None:
            updates.append("lat = ?")
            params.append(payload.lat)
        if payload.lng is not None:
            updates.append("lng = ?")
            params.append(payload.lng)
        if payload.is_available is not None:
            updates.append("is_available = ?")
            params.append(1 if payload.is_available else 0)

        if updates:
            params.append(item_id)
            conn.execute(
                f"UPDATE items SET {', '.join(updates)} WHERE id = ?",
                params,
            )
            conn.commit()

        updated = conn.execute("SELECT * FROM items WHERE id = ?", (item_id,)).fetchone()
        return {
            "item": {
                "id": updated["id"],
                "title": updated["title"],
                "pricePerDay": updated["price_per_day"],
                "deposit": updated["deposit"],
                "description": updated["description"],
                "is_available": bool(updated["is_available"]),
            }
        }
    finally:
        conn.close()


@app.get("/api/owner/bookings")
def get_owner_bookings(current_user: dict = Depends(get_current_user)):
    conn = get_connection()
    try:
        rows = conn.execute(
            """
            SELECT
                b.*,
                i.title AS item_title,
                i.area AS item_area,
                i.deposit AS item_deposit,
                u.name AS renter_name,
                u.email AS renter_email,
                p.payment_status AS payment_status
            FROM bookings b
            JOIN items i ON b.item_id = i.id
            JOIN users u ON b.renter_id = u.id
            LEFT JOIN payments p ON p.booking_id = b.id
            WHERE i.owner_id = ?
            ORDER BY b.created_at DESC
            """,
            (current_user["id"],),
        ).fetchall()
    finally:
        conn.close()

    bookings = [dict(r) for r in rows]
    total_earnings = sum(
        b["total_price"] for b in bookings if b["status"] in ("approved", "completed")
    )
    pending_count = sum(1 for b in bookings if b["status"] == "pending")
    return {
        "bookings": bookings,
        "summary": {
            "total_earnings": total_earnings,
            "pending_count": pending_count,
            "total_bookings": len(bookings),
        },
    }


@app.patch("/api/bookings/{booking_id}/status")
def update_booking_status(
    booking_id: str,
    payload: BookingStatusUpdateRequest,
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    req_id = getattr(request.state, "request_id", None)
    conn = get_connection()
    try:
        row = conn.execute(
            """
            SELECT b.*, i.owner_id, i.title AS item_title
            FROM bookings b
            JOIN items i ON b.item_id = i.id
            WHERE b.id = ?
            """,
            (booking_id,),
        ).fetchone()
        if not row:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Booking not found.",
            )

        is_owner = row["owner_id"] == current_user["id"]
        is_renter = row["renter_id"] == current_user["id"]
        if not is_owner and not is_renter:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have permission to update this booking.",
            )

        new_status = payload.status
        curr_status = row["status"]

        if is_owner:
            allowed = {
                "pending": {"approved", "rejected"},
                "approved": {"completed", "cancelled"},
            }
            if new_status not in allowed.get(curr_status, set()):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Cannot transition booking from '{curr_status}' to '{new_status}'.",
                )
        elif is_renter:
            if new_status != "cancelled" or curr_status not in ("pending", "approved"):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Renters can only cancel pending or approved bookings.",
                )

        conn.execute(
            "UPDATE bookings SET status = ? WHERE id = ?",
            (new_status, booking_id),
        )

        refunded_payment = False
        if new_status in ("cancelled", "rejected"):
            pay = conn.execute(
                "SELECT id, total_charged, payment_status FROM payments WHERE booking_id = ?",
                (booking_id,),
            ).fetchone()
            if pay and pay["payment_status"] == "captured":
                conn.execute(
                    """
                    UPDATE payments
                    SET payment_status = 'refunded', refunded_amount = ?
                    WHERE booking_id = ?
                    """,
                    (pay["total_charged"], booking_id),
                )
                refunded_payment = True
                record_audit_log(
                    conn,
                    actor_id=current_user["id"],
                    action="payment_refunded_on_cancel",
                    resource_type="payment",
                    resource_id=pay["id"],
                    outcome="success",
                    detail=f"booking={booking_id} refunded={pay['total_charged']}",
                    request_id=req_id,
                )

        record_audit_log(
            conn,
            actor_id=current_user["id"],
            action="booking_status_changed",
            resource_type="booking",
            resource_id=booking_id,
            outcome="success",
            detail=f"{curr_status}->{new_status}",
            request_id=req_id,
        )

        target_uid = row["renter_id"] if is_owner else row["owner_id"]
        create_notification(
            conn,
            target_uid,
            "booking",
            f"Booking {new_status.title()}",
            f"{row['item_title']} booking is now {new_status}."
            + (" Payment has been refunded." if refunded_payment else ""),
        )
        conn.commit()
        return {"id": booking_id, "status": new_status, "payment_refunded": refunded_payment}
    finally:
        conn.close()


@app.post("/api/bookings/{booking_id}/handover")
def update_booking_handover(
    booking_id: str,
    payload: HandoverUpdateRequest,
    current_user: dict = Depends(get_current_user),
):
    conn = get_connection()
    try:
        row = conn.execute(
            """
            SELECT b.id, b.renter_id, i.owner_id
            FROM bookings b JOIN items i ON b.item_id = i.id
            WHERE b.id = ?
            """,
            (booking_id,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Booking not found.")
        if current_user["id"] not in (row["renter_id"], row["owner_id"]):
            raise HTTPException(status_code=403, detail="Not a participant of this booking.")

        updates, params = [], []
        if payload.handover_notes is not None:
            updates.append("handover_notes = ?")
            params.append(payload.handover_notes.strip())
        if payload.return_notes is not None:
            updates.append("return_notes = ?")
            params.append(payload.return_notes.strip())
        if payload.handover_photo_url is not None:
            updates.append("handover_photo_url = ?")
            params.append(payload.handover_photo_url)
        if updates:
            params.append(booking_id)
            conn.execute(f"UPDATE bookings SET {', '.join(updates)} WHERE id = ?", params)
            conn.commit()
    finally:
        conn.close()
    return {"updated": True, "booking_id": booking_id}


# =============================================================================
# Wishlist Endpoints
# =============================================================================


@app.get("/api/wishlist")
def get_wishlist(current_user: dict = Depends(get_current_user)):
    conn = get_connection()
    try:
        rows = conn.execute(
            """
            SELECT i.id, i.title, i.category, i.price_per_day, i.area, i.image_url
            FROM wishlist w
            JOIN items i ON w.item_id = i.id
            WHERE w.user_id = ?
            """,
            (current_user["id"],),
        ).fetchall()
    finally:
        conn.close()

    items = [dict(r) for r in rows]
    return {"item_ids": [r["id"] for r in items], "items": items}


@app.post("/api/wishlist/{item_id}")
def toggle_wishlist(item_id: str, current_user: dict = Depends(get_current_user)):
    conn = get_connection()
    try:
        item = conn.execute("SELECT id FROM items WHERE id = ?", (item_id,)).fetchone()
        if not item:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Item not found.",
            )

        existing = conn.execute(
            "SELECT 1 FROM wishlist WHERE user_id = ? AND item_id = ?",
            (current_user["id"], item_id),
        ).fetchone()

        if existing:
            conn.execute(
                "DELETE FROM wishlist WHERE user_id = ? AND item_id = ?",
                (current_user["id"], item_id),
            )
            saved = False
        else:
            conn.execute(
                "INSERT INTO wishlist (user_id, item_id) VALUES (?, ?)",
                (current_user["id"], item_id),
            )
            saved = True

        conn.commit()
        return {"saved": saved, "item_id": item_id}
    finally:
        conn.close()


# =============================================================================
# Phase 4: Renter-Owner Chat (OLX-Style Messaging)
# =============================================================================


@app.post("/api/conversations", status_code=status.HTTP_201_CREATED)
def start_or_get_conversation(
    payload: ConversationCreateRequest,
    current_user: dict = Depends(get_current_user),
):
    conn = get_connection()
    try:
        item = conn.execute(
            "SELECT id, owner_id, title FROM items WHERE id = ?",
            (payload.item_id,),
        ).fetchone()
        if not item:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Item not found.",
            )
        if item["owner_id"] == current_user["id"]:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="You cannot start a chat on your own listing.",
            )

        existing = conn.execute(
            "SELECT * FROM conversations WHERE item_id = ? AND renter_id = ?",
            (payload.item_id, current_user["id"]),
        ).fetchone()
        if existing:
            return {"conversation": dict(existing), "created": False}

        conv_id = f"conv-{uuid4().hex[:12]}"
        now = datetime.now(timezone.utc).isoformat()
        conn.execute(
            """
            INSERT INTO conversations (id, item_id, renter_id, owner_id, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (conv_id, payload.item_id, current_user["id"], item["owner_id"], now),
        )
        conn.commit()
        return {
            "conversation": {
                "id": conv_id,
                "item_id": payload.item_id,
                "renter_id": current_user["id"],
                "owner_id": item["owner_id"],
                "created_at": now,
            },
            "created": True,
        }
    finally:
        conn.close()


@app.get("/api/conversations")
def list_conversations(current_user: dict = Depends(get_current_user)):
    uid = current_user["id"]
    conn = get_connection()
    try:
        rows = conn.execute(
            """
            SELECT
                c.id,
                c.item_id,
                c.renter_id,
                c.owner_id,
                c.created_at,
                i.title AS item_title,
                i.area AS item_area,
                CASE WHEN c.renter_id = ? THEN uo.name ELSE ur.name END AS other_name,
                CASE WHEN c.renter_id = ? THEN c.owner_id ELSE c.renter_id END AS other_user_id,
                EXISTS(
                    SELECT 1 FROM blocked_users bu
                    WHERE bu.blocker_id = ?
                      AND bu.blocked_id = (CASE WHEN c.renter_id = ? THEN c.owner_id ELSE c.renter_id END)
                ) AS is_blocked_by_me,
                (
                    SELECT m.body FROM messages m
                    WHERE m.conversation_id = c.id
                    ORDER BY m.created_at DESC LIMIT 1
                ) AS last_message,
                (
                    SELECT m.created_at FROM messages m
                    WHERE m.conversation_id = c.id
                    ORDER BY m.created_at DESC LIMIT 1
                ) AS last_message_at,
                (
                    SELECT COUNT(*) FROM messages m
                    WHERE m.conversation_id = c.id
                      AND m.sender_id != ?
                      AND m.is_read = 0
                ) AS unread_count
            FROM conversations c
            JOIN items i ON c.item_id = i.id
            JOIN users ur ON c.renter_id = ur.id
            JOIN users uo ON c.owner_id = uo.id
            WHERE c.renter_id = ? OR c.owner_id = ?
            ORDER BY COALESCE(last_message_at, c.created_at) DESC
            """,
            (uid, uid, uid, uid, uid, uid, uid),
        ).fetchall()
    finally:
        conn.close()

    convs = [dict(r) for r in rows]
    total_unread = sum(c["unread_count"] for c in convs)
    return {"conversations": convs, "total_unread": total_unread}


@app.get("/api/conversations/{conv_id}/messages")
def get_conversation_messages(
    conv_id: str,
    current_user: dict = Depends(get_current_user),
):
    uid = current_user["id"]
    conn = get_connection()
    try:
        conv = conn.execute(
            "SELECT * FROM conversations WHERE id = ?",
            (conv_id,),
        ).fetchone()
        if not conv:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Conversation not found.",
            )
        if conv["renter_id"] != uid and conv["owner_id"] != uid:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have access to this conversation.",
            )

        other_id = conv["owner_id"] if uid == conv["renter_id"] else conv["renter_id"]
        blocked = conn.execute(
            """
            SELECT 1 FROM blocked_users
            WHERE (blocker_id = ? AND blocked_id = ?) OR (blocker_id = ? AND blocked_id = ?)
            """,
            (uid, other_id, other_id, uid),
        ).fetchone()
        if blocked:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Messaging is blocked between these accounts.",
            )

        conn.execute(
            """
            UPDATE messages
            SET is_read = 1
            WHERE conversation_id = ? AND sender_id != ? AND is_read = 0
            """,
            (conv_id, uid),
        )
        conn.commit()

        rows = conn.execute(
            """
            SELECT m.*, u.name AS sender_name
            FROM messages m
            JOIN users u ON m.sender_id = u.id
            WHERE m.conversation_id = ?
            ORDER BY m.created_at ASC
            """,
            (conv_id,),
        ).fetchall()
        offer_rows = conn.execute(
            "SELECT * FROM offers WHERE conversation_id = ? ORDER BY created_at DESC",
            (conv_id,),
        ).fetchall()
    finally:
        conn.close()

    return {"messages": [dict(r) for r in rows], "offers": [dict(o) for o in offer_rows]}


@app.post(
    "/api/conversations/{conv_id}/messages",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_dependency(booking_rate_limiter, "messages"))],
)
def send_message(
    conv_id: str,
    payload: MessageCreateRequest,
    current_user: dict = Depends(get_current_user),
):
    uid = current_user["id"]
    conn = get_connection()
    try:
        conv = conn.execute(
            "SELECT * FROM conversations WHERE id = ?",
            (conv_id,),
        ).fetchone()
        if not conv:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Conversation not found.",
            )
        if conv["renter_id"] != uid and conv["owner_id"] != uid:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have access to this conversation.",
            )

        other_id = conv["owner_id"] if uid == conv["renter_id"] else conv["renter_id"]
        blocked = conn.execute(
            """
            SELECT 1 FROM blocked_users
            WHERE (blocker_id = ? AND blocked_id = ?) OR (blocker_id = ? AND blocked_id = ?)
            """,
            (uid, other_id, other_id, uid),
        ).fetchone()
        if blocked:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Messaging is blocked between these accounts.",
            )

        msg_id = f"msg-{uuid4().hex[:12]}"
        now = datetime.now(timezone.utc).isoformat()
        conn.execute(
            """
            INSERT INTO messages (id, conversation_id, sender_id, body, is_read, created_at)
            VALUES (?, ?, ?, ?, 0, ?)
            """,
            (msg_id, conv_id, uid, payload.body, now),
        )
        recipient_id = conv["owner_id"] if uid == conv["renter_id"] else conv["renter_id"]
        msg_obj = {
            "id": msg_id,
            "conversation_id": conv_id,
            "sender_id": uid,
            "sender_name": current_user["name"],
            "body": payload.body,
            "is_read": 0,
            "created_at": now,
        }
        create_notification(
            conn,
            recipient_id,
            "chat",
            f"Message from {current_user['name']}",
            payload.body[:140],
        )
        conn.commit()
        realtime_broker.push(recipient_id, {"event": "chat_message", "message": msg_obj})
    finally:
        conn.close()

    return {"message": msg_obj}


# =============================================================================
# Phase 5: Verified Reviews & Ratings
# =============================================================================


@app.get("/api/items/{item_id}/reviews")
def get_item_reviews(item_id: str):
    conn = get_connection()
    try:
        rows = conn.execute(
            """
            SELECT r.*, u.name AS reviewer_name
            FROM reviews r
            JOIN users u ON r.reviewer_id = u.id
            WHERE r.item_id = ?
            ORDER BY r.created_at DESC
            LIMIT 50
            """,
            (item_id,),
        ).fetchall()
    finally:
        conn.close()
    return {"reviews": [dict(r) for r in rows]}


@app.post("/api/reviews", status_code=status.HTTP_201_CREATED)
def create_review(
    payload: ReviewCreateRequest,
    current_user: dict = Depends(get_current_user),
):
    conn = get_connection()
    try:
        booking = conn.execute(
            "SELECT id, item_id, renter_id, status FROM bookings WHERE id = ?",
            (payload.booking_id,),
        ).fetchone()
        if not booking:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Booking not found.",
            )
        if booking["renter_id"] != current_user["id"]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You can only review your own bookings.",
            )
        if booking["status"] != "completed":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Only completed rentals can be reviewed.",
            )

        existing = conn.execute(
            "SELECT id FROM reviews WHERE booking_id = ?",
            (payload.booking_id,),
        ).fetchone()
        if existing:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="You have already reviewed this booking.",
            )

        rev_id = f"rev-{uuid4().hex[:12]}"
        now = datetime.now(timezone.utc).isoformat()
        conn.execute(
            """
            INSERT INTO reviews (id, booking_id, item_id, reviewer_id, rating, comment, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                rev_id,
                payload.booking_id,
                booking["item_id"],
                current_user["id"],
                payload.rating,
                payload.comment,
                now,
            ),
        )

        # Recompute item rating & review count
        agg = conn.execute(
            "SELECT COUNT(*) AS cnt, AVG(rating) AS avg_r FROM reviews WHERE item_id = ?",
            (booking["item_id"],),
        ).fetchone()
        conn.execute(
            "UPDATE items SET rating = ?, reviews = ? WHERE id = ?",
            (round(float(agg["avg_r"]), 1), int(agg["cnt"]), booking["item_id"]),
        )
        item_row = conn.execute(
            "SELECT owner_id, title FROM items WHERE id = ?", (booking["item_id"],)
        ).fetchone()
        if item_row:
            create_notification(
                conn,
                item_row["owner_id"],
                "review",
                f"New {payload.rating}★ Review",
                f"{current_user['name']} reviewed {item_row['title']}: {payload.comment[:120]}",
            )
        conn.commit()
        return {
            "review": {
                "id": rev_id,
                "booking_id": payload.booking_id,
                "item_id": booking["item_id"],
                "reviewer_name": current_user["name"],
                "rating": payload.rating,
                "comment": payload.comment,
                "created_at": now,
            }
        }
    finally:
        conn.close()


# =============================================================================
# Phase 6: Payments, Security Deposits & Receipts
# =============================================================================


@app.post(
    "/api/payments/checkout",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_dependency(booking_rate_limiter, "payments"))],
)
def process_checkout(
    payload: CheckoutRequest,
    request: Request,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key", max_length=128),
    current_user: dict = Depends(get_current_user),
):
    req_hash = hash_request_payload(payload.model_dump())
    req_id = getattr(request.state, "request_id", None)

    conn = get_connection(isolation_level=None)
    try:
        conn.execute("BEGIN IMMEDIATE")

        if idempotency_key:
            idem = conn.execute(
                """
                SELECT request_hash, status_code, response_json
                FROM idempotency_keys
                WHERE user_id = ? AND operation = 'checkout' AND idem_key = ?
                """,
                (current_user["id"], idempotency_key),
            ).fetchone()
            if idem:
                conn.execute("ROLLBACK")
                if idem["request_hash"] != req_hash:
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail="Idempotency-Key already used with different request data.",
                    )
                return JSONResponse(
                    status_code=idem["status_code"],
                    content=json.loads(idem["response_json"]),
                )

        row = conn.execute(
            """
            SELECT b.*, i.price_per_day, i.deposit, i.title AS item_title
            FROM bookings b
            JOIN items i ON b.item_id = i.id
            WHERE b.id = ?
            """,
            (payload.booking_id,),
        ).fetchone()
        if not row:
            conn.execute("ROLLBACK")
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Booking not found.",
            )
        if row["renter_id"] != current_user["id"]:
            conn.execute("ROLLBACK")
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You can only pay for your own booking.",
            )
        if row["status"] in ("cancelled", "rejected"):
            conn.execute("ROLLBACK")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot pay for a cancelled or rejected booking.",
            )

        existing = conn.execute(
            "SELECT * FROM payments WHERE booking_id = ?",
            (payload.booking_id,),
        ).fetchone()
        if existing:
            conn.execute("ROLLBACK")
            return {"payment": dict(existing), "already_paid": True}

        # Use immutable booking snapshots if recorded (fallback to item for legacy rows)
        rate = row["daily_rate_snapshot"] if row["daily_rate_snapshot"] > 0 else row["price_per_day"]
        deposit_amount = (
            row["deposit_snapshot"] if row["daily_rate_snapshot"] > 0 else int(row["deposit"])
        )
        start_d = datetime.fromisoformat(row["start_date"]).date()
        end_d = datetime.fromisoformat(row["end_date"]).date()
        days = max(1, (end_d - start_d).days)
        rental_amount, service_fee, _ = calculate_server_rental_breakdown(rate, days)
        delivery_fee = int(row["delivery_fee_snapshot"] or 0)
        total_charged = rental_amount + service_fee + delivery_fee + deposit_amount

        pay_id = f"pay-{uuid4().hex[:12]}"
        ref = f"RLP-{uuid4().hex[:10].upper()}"
        now = datetime.now(timezone.utc).isoformat()

        conn.execute(
            """
            INSERT INTO payments (
                id, booking_id, payer_id, rental_amount, deposit_amount,
                service_fee, total_charged, payment_method, payment_status,
                provider_ref, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'captured', ?, ?)
            """,
            (
                pay_id,
                payload.booking_id,
                current_user["id"],
                rental_amount,
                deposit_amount,
                service_fee,
                total_charged,
                payload.payment_method,
                ref,
                now,
            ),
        )

        response_body = {
            "payment": {
                "id": pay_id,
                "booking_id": payload.booking_id,
                "rental_amount": rental_amount,
                "deposit_amount": deposit_amount,
                "service_fee": service_fee,
                "total_charged": total_charged,
                "payment_method": payload.payment_method,
                "payment_status": "captured",
                "provider_ref": ref,
                "created_at": now,
            },
            "already_paid": False,
        }

        if idempotency_key:
            conn.execute(
                """
                INSERT INTO idempotency_keys (
                    user_id, operation, idem_key, request_hash, status_code, response_json, created_at
                ) VALUES (?, 'checkout', ?, ?, 201, ?, ?)
                """,
                (current_user["id"], idempotency_key, req_hash, json.dumps(response_body), now),
            )

        record_audit_log(
            conn,
            actor_id=current_user["id"],
            action="payment_captured",
            resource_type="payment",
            resource_id=pay_id,
            outcome="success",
            detail=f"booking={payload.booking_id} charged={total_charged} ref={ref}",
            request_id=req_id,
        )
        conn.execute("COMMIT")
        return response_body
    except HTTPException:
        raise
    except Exception:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


@app.post("/api/payments/{booking_id}/refund-deposit")
def refund_security_deposit(
    booking_id: str,
    request: Request,
    payload: DepositSettlementRequest | None = None,
    current_user: dict = Depends(get_current_user),
):
    settlement = payload or DepositSettlementRequest()
    conn = get_connection()
    try:
        row = conn.execute(
            """
            SELECT p.*, b.renter_id, i.owner_id, i.title AS item_title
            FROM payments p
            JOIN bookings b ON p.booking_id = b.id
            JOIN items i ON b.item_id = i.id
            WHERE p.booking_id = ?
            """,
            (booking_id,),
        ).fetchone()
        if not row:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Payment record not found for this booking.",
            )
        if row["owner_id"] != current_user["id"]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only the item owner can release the security deposit.",
            )
        if row["payment_status"] in ("deposit_refunded", "deposit_partial_refund", "refunded"):
            return {
                "booking_id": booking_id,
                "payment_status": row["payment_status"],
                "refunded_amount": row["refunded_amount"],
                "deducted_amount": row["deducted_amount"],
            }

        deposit_amt = int(row["deposit_amount"])
        if settlement.deducted_amount > deposit_amt:
            raise HTTPException(
                status_code=400,
                detail="Deduction cannot exceed the security deposit.",
            )
        refunded_amt = deposit_amt - settlement.deducted_amount
        new_pay_status = (
            "deposit_partial_refund" if settlement.deducted_amount > 0 else "deposit_refunded"
        )

        conn.execute(
            """
            UPDATE payments
            SET payment_status = ?, refunded_amount = ?, deducted_amount = ?, deduction_reason = ?
            WHERE booking_id = ?
            """,
            (
                new_pay_status,
                refunded_amt,
                settlement.deducted_amount,
                settlement.deduction_reason.strip(),
                booking_id,
            ),
        )
        conn.execute(
            "UPDATE bookings SET status = 'completed' WHERE id = ? AND status = 'approved'",
            (booking_id,),
        )
        record_audit_log(
            conn,
            actor_id=current_user["id"],
            action="deposit_settled",
            resource_type="payment",
            resource_id=row["id"],
            outcome="success",
            detail=f"refunded={refunded_amt} deducted={settlement.deducted_amount}",
            request_id=getattr(request.state, "request_id", None),
        )
        create_notification(
            conn,
            row["renter_id"],
            "deposit",
            "Security Deposit Settled",
            f"₹{refunded_amt} refunded for {row['item_title']}"
            + (f" (₹{settlement.deducted_amount} deducted: {settlement.deduction_reason})" if settlement.deducted_amount > 0 else "."),
        )
        conn.commit()
        return {
            "booking_id": booking_id,
            "payment_status": new_pay_status,
            "refunded_amount": refunded_amt,
            "deducted_amount": settlement.deducted_amount,
        }
    finally:
        conn.close()


@app.post("/api/bookings/{booking_id}/dispute")
def open_deposit_dispute(
    booking_id: str,
    payload: DisputeCreateRequest,
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    conn = get_connection()
    try:
        row = conn.execute(
            """
            SELECT p.id, p.payment_status, p.dispute_status, b.renter_id, i.owner_id, i.title AS item_title
            FROM payments p
            JOIN bookings b ON p.booking_id = b.id
            JOIN items i ON b.item_id = i.id
            WHERE p.booking_id = ?
            """,
            (booking_id,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Payment record not found.")
        if row["renter_id"] != current_user["id"]:
            raise HTTPException(status_code=403, detail="Only the renter can dispute a deduction.")
        if row["dispute_status"] == "open":
            raise HTTPException(status_code=409, detail="Dispute is already open.")

        conn.execute(
            "UPDATE payments SET dispute_status = 'open', dispute_reason = ? WHERE booking_id = ?",
            (payload.reason.strip(), booking_id),
        )
        record_audit_log(
            conn,
            actor_id=current_user["id"],
            action="dispute_opened",
            resource_type="booking",
            resource_id=booking_id,
            detail=payload.reason.strip(),
            request_id=getattr(request.state, "request_id", None),
        )
        create_notification(
            conn,
            row["owner_id"],
            "dispute",
            "Deposit Dispute Opened",
            f"{current_user['name']} opened a deposit dispute for {row['item_title']}.",
        )
        conn.commit()
    finally:
        conn.close()
    return {"booking_id": booking_id, "dispute_status": "open"}


@app.post(
    "/api/reports",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_dependency(booking_rate_limiter, "reports"))],
)
def create_report(
    payload: ReportCreateRequest,
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    rep_id = f"rep-{uuid4().hex[:12]}"
    now = datetime.now(timezone.utc).isoformat()
    conn = get_connection()
    try:
        conn.execute(
            """
            INSERT INTO reports (id, reporter_id, target_type, target_id, reason, details, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 'open', ?)
            """,
            (
                rep_id,
                current_user["id"],
                payload.target_type,
                payload.target_id,
                payload.reason,
                payload.details.strip(),
                now,
            ),
        )
        record_audit_log(
            conn,
            actor_id=current_user["id"],
            action="report_submitted",
            resource_type=payload.target_type,
            resource_id=payload.target_id,
            detail=payload.reason,
            request_id=getattr(request.state, "request_id", None),
        )
        conn.commit()
    finally:
        conn.close()
    return {"id": rep_id, "status": "open"}


# =============================================================================
# Admin & Moderation Dashboard APIs (Admin RBAC Only)
# =============================================================================


@app.get("/api/admin/overview")
def admin_overview(_admin: dict = Depends(require_admin)):
    conn = get_connection()
    try:
        kyc_requests = [
            dict(r)
            for r in conn.execute(
                "SELECT id, name, email, city, kyc_status, kyc_note, created_at FROM users WHERE kyc_status = 'pending' ORDER BY created_at DESC"
            ).fetchall()
        ]
        open_reports = [
            dict(r)
            for r in conn.execute(
                """
                SELECT rep.*, u.name AS reporter_name
                FROM reports rep JOIN users u ON rep.reporter_id = u.id
                WHERE rep.status = 'open'
                ORDER BY rep.created_at DESC
                """
            ).fetchall()
        ]
        open_disputes = [
            dict(r)
            for r in conn.execute(
                """
                SELECT p.booking_id, p.deposit_amount, p.deducted_amount, p.refunded_amount,
                       p.deduction_reason, p.dispute_reason, i.title AS item_title,
                       ur.name AS renter_name, uo.name AS owner_name
                FROM payments p
                JOIN bookings b ON p.booking_id = b.id
                JOIN items i ON b.item_id = i.id
                JOIN users ur ON b.renter_id = ur.id
                JOIN users uo ON i.owner_id = uo.id
                WHERE p.dispute_status = 'open'
                ORDER BY p.created_at DESC
                """
            ).fetchall()
        ]
        users = [
            dict(r)
            for r in conn.execute(
                "SELECT id, name, email, role, is_verified, is_active, kyc_status, created_at FROM users ORDER BY created_at DESC LIMIT 50"
            ).fetchall()
        ]
        audit_logs = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 40"
            ).fetchall()
        ]
    finally:
        conn.close()

    return {
        "kyc_requests": kyc_requests,
        "open_reports": open_reports,
        "open_disputes": open_disputes,
        "users": users,
        "audit_logs": audit_logs,
    }


@app.post("/api/admin/kyc/{user_id}")
def admin_decide_kyc(
    user_id: str,
    payload: AdminKycDecisionRequest,
    request: Request,
    admin: dict = Depends(require_admin),
):
    conn = get_connection()
    try:
        user = conn.execute("SELECT id, name FROM users WHERE id = ?", (user_id,)).fetchone()
        if not user:
            raise HTTPException(status_code=404, detail="User not found.")
        is_ver = 1 if payload.decision == "verified" else 0
        conn.execute(
            "UPDATE users SET kyc_status = ?, is_verified = ?, kyc_note = ? WHERE id = ?",
            (payload.decision, is_ver, payload.note.strip(), user_id),
        )
        record_audit_log(
            conn,
            actor_id=admin["id"],
            action=f"admin_kyc_{payload.decision}",
            resource_type="user",
            resource_id=user_id,
            request_id=getattr(request.state, "request_id", None),
        )
        create_notification(
            conn,
            user_id,
            "kyc",
            f"Owner Verification {payload.decision.title()}",
            "Your verified owner badge is now active!" if is_ver else f"Verification rejected: {payload.note}",
        )
        conn.commit()
    finally:
        conn.close()
    return {"user_id": user_id, "kyc_status": payload.decision, "is_verified": bool(is_ver)}


@app.post("/api/admin/users/{user_id}/status")
def admin_set_user_status(
    user_id: str,
    payload: AdminUserStatusRequest,
    request: Request,
    admin: dict = Depends(require_admin),
):
    if user_id == admin["id"] and not payload.is_active:
        raise HTTPException(status_code=400, detail="Cannot suspend your own admin account.")
    conn = get_connection()
    try:
        row = conn.execute("SELECT id FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="User not found.")
        conn.execute(
            "UPDATE users SET is_active = ?, token_version = token_version + 1 WHERE id = ?",
            (1 if payload.is_active else 0, user_id),
        )
        record_audit_log(
            conn,
            actor_id=admin["id"],
            action="admin_user_reactivated" if payload.is_active else "admin_user_suspended",
            resource_type="user",
            resource_id=user_id,
            request_id=getattr(request.state, "request_id", None),
        )
        conn.commit()
    finally:
        conn.close()
    return {"user_id": user_id, "is_active": payload.is_active}


@app.post("/api/admin/items/{item_id}/delist")
def admin_delist_item(
    item_id: str,
    request: Request,
    admin: dict = Depends(require_admin),
):
    conn = get_connection()
    try:
        item = conn.execute("SELECT id, owner_id, title FROM items WHERE id = ?", (item_id,)).fetchone()
        if not item:
            raise HTTPException(status_code=404, detail="Item not found.")
        conn.execute("UPDATE items SET is_available = 0 WHERE id = ?", (item_id,))
        conn.execute(
            "UPDATE reports SET status = 'resolved' WHERE target_type = 'listing' AND target_id = ?",
            (item_id,),
        )
        record_audit_log(
            conn,
            actor_id=admin["id"],
            action="admin_item_delisted",
            resource_type="item",
            resource_id=item_id,
            request_id=getattr(request.state, "request_id", None),
        )
        create_notification(
            conn,
            item["owner_id"],
            "moderation",
            "Listing Delisted by Moderation",
            f"Your listing '{item['title']}' was paused following a moderation review.",
        )
        conn.commit()
    finally:
        conn.close()
    return {"item_id": item_id, "is_available": False}


@app.post("/api/admin/disputes/{booking_id}/settle")
def admin_settle_dispute(
    booking_id: str,
    payload: AdminDisputeSettleRequest,
    request: Request,
    admin: dict = Depends(require_admin),
):
    conn = get_connection()
    try:
        row = conn.execute(
            """
            SELECT p.*, b.renter_id, i.owner_id, i.title AS item_title
            FROM payments p
            JOIN bookings b ON p.booking_id = b.id
            JOIN items i ON b.item_id = i.id
            WHERE p.booking_id = ?
            """,
            (booking_id,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Payment record not found.")
        deposit_amt = int(row["deposit_amount"])
        if payload.deducted_amount > deposit_amt:
            raise HTTPException(status_code=400, detail="Deduction cannot exceed deposit.")
        refunded_amt = deposit_amt - payload.deducted_amount
        pay_status = "deposit_partial_refund" if payload.deducted_amount > 0 else "deposit_refunded"
        conn.execute(
            """
            UPDATE payments
            SET payment_status = ?, refunded_amount = ?, deducted_amount = ?,
                deduction_reason = ?, dispute_status = 'resolved'
            WHERE booking_id = ?
            """,
            (pay_status, refunded_amt, payload.deducted_amount, payload.resolution_note.strip(), booking_id),
        )
        record_audit_log(
            conn,
            actor_id=admin["id"],
            action="admin_dispute_settled",
            resource_type="booking",
            resource_id=booking_id,
            detail=f"refunded={refunded_amt} deducted={payload.deducted_amount}",
            request_id=getattr(request.state, "request_id", None),
        )
        for target_uid in (row["renter_id"], row["owner_id"]):
            create_notification(
                conn,
                target_uid,
                "dispute",
                "Deposit Dispute Resolved",
                f"Admin settled dispute for {row['item_title']}: ₹{refunded_amt} refunded, ₹{payload.deducted_amount} deducted.",
            )
        conn.commit()
    finally:
        conn.close()
    return {
        "booking_id": booking_id,
        "dispute_status": "resolved",
        "refunded_amount": refunded_amt,
        "deducted_amount": payload.deducted_amount,
    }


@app.get("/api/bookings/{booking_id}/receipt")
def get_booking_receipt(
    booking_id: str,
    current_user: dict = Depends(get_current_user),
):
    conn = get_connection()
    try:
        row = conn.execute(
            """
            SELECT
                b.id AS booking_id, b.start_date, b.end_date, b.total_price, b.status AS booking_status,
                i.title AS item_title, i.area AS item_area, i.city AS item_city, i.deposit AS item_deposit,
                i.owner_id,
                b.renter_id,
                uo.name AS owner_name,
                ur.name AS renter_name, ur.email AS renter_email,
                p.rental_amount, p.deposit_amount, p.service_fee, p.total_charged,
                p.payment_method, p.payment_status, p.provider_ref, p.created_at AS paid_at
            FROM bookings b
            JOIN items i ON b.item_id = i.id
            JOIN users uo ON i.owner_id = uo.id
            JOIN users ur ON b.renter_id = ur.id
            LEFT JOIN payments p ON p.booking_id = b.id
            WHERE b.id = ?
            """,
            (booking_id,),
        ).fetchone()
        if not row:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Booking not found.",
            )
        if row["renter_id"] != current_user["id"] and row["owner_id"] != current_user["id"]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have access to this receipt.",
            )
    finally:
        conn.close()

    return {"receipt": dict(row)}


# =============================================================================
# Phase A & B Superpowers: OTP Handover, Digital Agreement, Blocks, Offers, Saved Searches
# =============================================================================


@app.post("/api/bookings/{booking_id}/extend")
def extend_booking(
    booking_id: str,
    payload: ExtendBookingRequest,
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    conn = get_connection(isolation_level=None)
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            """
            SELECT b.*, i.owner_id, i.title AS item_title, i.price_per_day
            FROM bookings b JOIN items i ON b.item_id = i.id
            WHERE b.id = ?
            """,
            (booking_id,),
        ).fetchone()
        if not row:
            conn.execute("ROLLBACK")
            raise HTTPException(status_code=404, detail="Booking not found.")
        if row["renter_id"] != current_user["id"]:
            conn.execute("ROLLBACK")
            raise HTTPException(status_code=403, detail="Only the renter can extend their booking.")
        if row["status"] not in ("approved", "active"):
            conn.execute("ROLLBACK")
            raise HTTPException(status_code=400, detail="Only approved or active rentals can be extended.")

        old_end = datetime.fromisoformat(row["end_date"]).date()
        new_end = payload.new_end_date
        if new_end <= old_end:
            conn.execute("ROLLBACK")
            raise HTTPException(status_code=400, detail="new_end_date must be after the current end date.")

        extra_days = (new_end - old_end).days
        if extra_days > 90:
            conn.execute("ROLLBACK")
            raise HTTPException(status_code=400, detail="Cannot extend by more than 90 days at once.")

        # Atomic overlap check for the extension window [old_end, new_end)
        overlap = conn.execute(
            """
            SELECT id FROM bookings
            WHERE item_id = ?
              AND id != ?
              AND status IN ('pending', 'approved', 'active')
              AND start_date < ?
              AND end_date > ?
            """,
            (row["item_id"], booking_id, new_end.isoformat(), old_end.isoformat()),
        ).fetchone()
        if overlap:
            conn.execute("ROLLBACK")
            raise HTTPException(
                status_code=409,
                detail="Cannot extend: requested dates overlap with another booking.",
            )

        rate = row["daily_rate_snapshot"] if row["daily_rate_snapshot"] > 0 else row["price_per_day"]
        _, extra_fee, extra_total = calculate_server_rental_breakdown(rate, extra_days)
        new_total = int(row["total_price"]) + extra_total
        new_fee_snap = int(row["service_fee_snapshot"]) + extra_fee

        conn.execute(
            """
            UPDATE bookings
            SET end_date = ?, total_price = ?, service_fee_snapshot = ?
            WHERE id = ?
            """,
            (new_end.isoformat(), new_total, new_fee_snap, booking_id),
        )
        record_audit_log(
            conn,
            actor_id=current_user["id"],
            action="booking_extended",
            resource_type="booking",
            resource_id=booking_id,
            detail=f"{old_end.isoformat()}->{new_end.isoformat()} extra={extra_total}",
            request_id=getattr(request.state, "request_id", None),
        )
        create_notification(
            conn,
            row["owner_id"],
            "booking",
            "Rental Extended",
            f"{current_user['name']} extended {row['item_title']} until {new_end.isoformat()} (+₹{extra_total}).",
        )
        conn.execute("COMMIT")
        return {
            "id": booking_id,
            "end_date": new_end.isoformat(),
            "extra_days": extra_days,
            "extra_cost": extra_total,
            "total_price": new_total,
        }
    except HTTPException:
        raise
    except Exception:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


@app.post("/api/bookings/{booking_id}/verify-pickup")
def verify_pickup_otp(
    booking_id: str,
    payload: VerifyOtpRequest,
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    conn = get_connection()
    try:
        row = conn.execute(
            """
            SELECT b.*, i.owner_id, i.title AS item_title
            FROM bookings b JOIN items i ON b.item_id = i.id
            WHERE b.id = ?
            """,
            (booking_id,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Booking not found.")
        if row["owner_id"] != current_user["id"]:
            raise HTTPException(status_code=403, detail="Only the item owner verifies Pickup OTP.")
        if row["status"] != "approved":
            raise HTTPException(status_code=400, detail="Booking must be approved before pickup verification.")
        if not row["pickup_otp"] or not secrets.compare_digest(row["pickup_otp"], payload.otp.strip()):
            raise HTTPException(status_code=400, detail="Invalid 4-digit Pickup OTP.")

        now = datetime.now(timezone.utc).isoformat()
        conn.execute(
            """
            UPDATE bookings
            SET status = 'active', pickup_verified_at = ?, handover_notes = ?, handover_photo_url = ?
            WHERE id = ?
            """,
            (now, payload.notes.strip(), payload.photo_url.strip(), booking_id),
        )
        record_audit_log(
            conn,
            actor_id=current_user["id"],
            action="pickup_otp_verified",
            resource_type="booking",
            resource_id=booking_id,
            request_id=getattr(request.state, "request_id", None),
        )
        create_notification(
            conn,
            row["renter_id"],
            "booking",
            "Pickup Verified — Rental Active",
            f"Pickup OTP confirmed for {row['item_title']}. Enjoy your rental!",
        )
        conn.commit()
        return {"id": booking_id, "status": "active", "pickup_verified_at": now}
    finally:
        conn.close()


@app.post("/api/bookings/{booking_id}/verify-return")
def verify_return_otp(
    booking_id: str,
    payload: VerifyOtpRequest,
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    conn = get_connection()
    try:
        row = conn.execute(
            """
            SELECT b.*, i.owner_id, i.title AS item_title
            FROM bookings b JOIN items i ON b.item_id = i.id
            WHERE b.id = ?
            """,
            (booking_id,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Booking not found.")
        if current_user["id"] not in (row["owner_id"], row["renter_id"]):
            raise HTTPException(status_code=403, detail="Not a participant of this booking.")
        if row["status"] != "active":
            raise HTTPException(status_code=400, detail="Booking must be active before return verification.")
        if not row["return_otp"] or not secrets.compare_digest(row["return_otp"], payload.otp.strip()):
            raise HTTPException(status_code=400, detail="Invalid 4-digit Return OTP.")

        now = datetime.now(timezone.utc).isoformat()
        conn.execute(
            """
            UPDATE bookings
            SET status = 'completed', return_verified_at = ?, return_notes = ?
            WHERE id = ?
            """,
            (now, payload.notes.strip(), booking_id),
        )
        record_audit_log(
            conn,
            actor_id=current_user["id"],
            action="return_otp_verified",
            resource_type="booking",
            resource_id=booking_id,
            request_id=getattr(request.state, "request_id", None),
        )
        other_uid = row["renter_id"] if current_user["id"] == row["owner_id"] else row["owner_id"]
        create_notification(
            conn,
            other_uid,
            "booking",
            "Return Verified — Rental Completed",
            f"Return OTP confirmed for {row['item_title']}. You can now settle deposit & leave a review.",
        )
        conn.commit()
        return {"id": booking_id, "status": "completed", "return_verified_at": now}
    finally:
        conn.close()


@app.get("/api/bookings/{booking_id}/agreement")
def get_digital_rental_agreement(
    booking_id: str,
    current_user: dict = Depends(get_current_user),
):
    conn = get_connection()
    try:
        row = conn.execute(
            """
            SELECT
                b.*,
                i.title AS item_title, i.category AS item_category, i.area AS item_area, i.city AS item_city,
                i.owner_id,
                uo.name AS owner_name, uo.email AS owner_email,
                ur.name AS renter_name, ur.email AS renter_email
            FROM bookings b
            JOIN items i ON b.item_id = i.id
            JOIN users uo ON i.owner_id = uo.id
            JOIN users ur ON b.renter_id = ur.id
            WHERE b.id = ?
            """,
            (booking_id,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Booking not found.")
        if current_user["id"] not in (row["owner_id"], row["renter_id"]):
            raise HTTPException(status_code=403, detail="Access denied to this rental agreement.")
    finally:
        conn.close()

    return {
        "agreement": {
            "agreement_no": f"RLA-{booking_id.upper()}",
            "booking_id": booking_id,
            "status": row["status"],
            "owner_name": row["owner_name"],
            "renter_name": row["renter_name"],
            "item_title": row["item_title"],
            "item_location": f"{row['item_area']}, {row['item_city']}",
            "start_date": row["start_date"],
            "end_date": row["end_date"],
            "daily_rate": row["daily_rate_snapshot"],
            "service_fee": row["service_fee_snapshot"],
            "total_rental": row["total_price"],
            "security_deposit": row["deposit_snapshot"],
            "currency": row["currency"],
            "pickup_verified_at": row["pickup_verified_at"],
            "return_verified_at": row["return_verified_at"],
            "handover_notes": row["handover_notes"],
            "return_notes": row["return_notes"],
            "clauses": [
                "1. Renter agrees to inspect the item at pickup and confirm handover via the 4-digit Pickup OTP.",
                "2. Renter shall return the item in the same working condition on or before the End Date and confirm via Return OTP.",
                "3. The refundable security deposit will be released upon verified return, minus any documented damage deductions.",
                "4. Any deposit deduction dispute may be raised within 48 hours for RentLoop moderation review.",
            ],
        }
    }


@app.post("/api/users/{target_user_id}/block")
def block_user(target_user_id: str, current_user: dict = Depends(get_current_user)):
    if target_user_id == current_user["id"]:
        raise HTTPException(status_code=400, detail="You cannot block yourself.")
    conn = get_connection()
    try:
        conn.execute(
            "INSERT OR IGNORE INTO blocked_users (blocker_id, blocked_id, created_at) VALUES (?, ?, ?)",
            (current_user["id"], target_user_id, datetime.now(timezone.utc).isoformat()),
        )
        conn.commit()
    finally:
        conn.close()
    return {"blocked": True, "user_id": target_user_id}


@app.delete("/api/users/{target_user_id}/block")
def unblock_user(target_user_id: str, current_user: dict = Depends(get_current_user)):
    conn = get_connection()
    try:
        conn.execute(
            "DELETE FROM blocked_users WHERE blocker_id = ? AND blocked_id = ?",
            (current_user["id"], target_user_id),
        )
        conn.commit()
    finally:
        conn.close()
    return {"blocked": False, "user_id": target_user_id}


@app.post("/api/conversations/{conv_id}/offers", status_code=status.HTTP_201_CREATED)
def create_offer(
    conv_id: str,
    payload: OfferCreateRequest,
    current_user: dict = Depends(get_current_user),
):
    conn = get_connection()
    try:
        conv = conn.execute(
            """
            SELECT c.*, i.title AS item_title
            FROM conversations c JOIN items i ON c.item_id = i.id
            WHERE c.id = ?
            """,
            (conv_id,),
        ).fetchone()
        if not conv:
            raise HTTPException(status_code=404, detail="Conversation not found.")
        if conv["renter_id"] != current_user["id"]:
            raise HTTPException(status_code=403, detail="Only the renter can propose an offer in this thread.")

        offer_id = f"ofr-{uuid4().hex[:12]}"
        now = datetime.now(timezone.utc).isoformat()
        conn.execute(
            """
            INSERT INTO offers (
                id, conversation_id, item_id, renter_id, owner_id,
                proposed_price_per_day, start_date, end_date, status, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
            """,
            (
                offer_id,
                conv_id,
                conv["item_id"],
                conv["renter_id"],
                conv["owner_id"],
                payload.proposed_price_per_day,
                payload.start_date.isoformat(),
                payload.end_date.isoformat(),
                now,
            ),
        )
        create_notification(
            conn,
            conv["owner_id"],
            "offer",
            "New Custom Offer Received",
            f"{current_user['name']} offered ₹{payload.proposed_price_per_day}/day for {conv['item_title']}.",
        )
        conn.commit()
        return {
            "offer": {
                "id": offer_id,
                "conversation_id": conv_id,
                "item_id": conv["item_id"],
                "proposed_price_per_day": payload.proposed_price_per_day,
                "start_date": payload.start_date.isoformat(),
                "end_date": payload.end_date.isoformat(),
                "status": "pending",
                "created_at": now,
            }
        }
    finally:
        conn.close()


@app.post("/api/offers/{offer_id}/respond")
def respond_to_offer(
    offer_id: str,
    payload: OfferRespondRequest,
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    conn = get_connection(isolation_level=None)
    try:
        conn.execute("BEGIN IMMEDIATE")
        offer = conn.execute(
            """
            SELECT o.*, i.title AS item_title, i.deposit AS item_deposit
            FROM offers o JOIN items i ON o.item_id = i.id
            WHERE o.id = ?
            """,
            (offer_id,),
        ).fetchone()
        if not offer:
            conn.execute("ROLLBACK")
            raise HTTPException(status_code=404, detail="Offer not found.")
        if offer["owner_id"] != current_user["id"]:
            conn.execute("ROLLBACK")
            raise HTTPException(status_code=403, detail="Only the item owner can respond to offers.")
        if offer["status"] not in ("pending", "countered"):
            conn.execute("ROLLBACK")
            raise HTTPException(status_code=400, detail="Offer is already finalized.")

        now = datetime.now(timezone.utc).isoformat()
        booking_id = None

        if payload.action == "decline":
            conn.execute("UPDATE offers SET status = 'declined' WHERE id = ?", (offer_id,))
            create_notification(
                conn, offer["renter_id"], "offer", "Offer Declined", f"Your offer for {offer['item_title']} was declined."
            )
        elif payload.action == "counter":
            if not payload.counter_price:
                conn.execute("ROLLBACK")
                raise HTTPException(status_code=400, detail="counter_price is required when countering.")
            conn.execute(
                "UPDATE offers SET status = 'countered', counter_price = ? WHERE id = ?",
                (payload.counter_price, offer_id),
            )
            create_notification(
                conn,
                offer["renter_id"],
                "offer",
                "Counter Offer Received",
                f"Owner countered at ₹{payload.counter_price}/day for {offer['item_title']}.",
            )
        elif payload.action == "accept":
            overlap = conn.execute(
                """
                SELECT id FROM bookings
                WHERE item_id = ? AND status IN ('pending', 'approved', 'active')
                  AND start_date < ? AND end_date > ?
                """,
                (offer["item_id"], offer["end_date"], offer["start_date"]),
            ).fetchone()
            if overlap:
                conn.execute("ROLLBACK")
                raise HTTPException(status_code=409, detail="Dates overlap with an existing booking.")

            start_d = datetime.fromisoformat(offer["start_date"]).date()
            end_d = datetime.fromisoformat(offer["end_date"]).date()
            days = max(1, (end_d - start_d).days)
            agreed_rate = offer["proposed_price_per_day"]
            _, fee, total_price = calculate_server_rental_breakdown(agreed_rate, days)
            booking_id = f"bk-{uuid4().hex[:12]}"
            pickup_otp = f"{secrets.randbelow(9000) + 1000}"
            return_otp = f"{secrets.randbelow(9000) + 1000}"

            conn.execute(
                """
                INSERT INTO bookings (
                    id, item_id, renter_id, start_date, end_date,
                    total_price, daily_rate_snapshot, deposit_snapshot,
                    service_fee_snapshot, currency, status,
                    pickup_otp, return_otp, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'INR', 'approved', ?, ?, ?)
                """,
                (
                    booking_id,
                    offer["item_id"],
                    offer["renter_id"],
                    offer["start_date"],
                    offer["end_date"],
                    total_price,
                    agreed_rate,
                    offer["item_deposit"],
                    fee,
                    pickup_otp,
                    return_otp,
                    now,
                ),
            )
            conn.execute(
                "UPDATE offers SET status = 'accepted', booking_id = ? WHERE id = ?",
                (booking_id, offer_id),
            )
            record_audit_log(
                conn,
                actor_id=current_user["id"],
                action="offer_accepted_booking_created",
                resource_type="booking",
                resource_id=booking_id,
                detail=f"offer={offer_id} agreed_rate={agreed_rate} total={total_price}",
                request_id=getattr(request.state, "request_id", None),
            )
            create_notification(
                conn,
                offer["renter_id"],
                "offer",
                "Offer Accepted! Booking Locked",
                f"Your ₹{agreed_rate}/day offer for {offer['item_title']} was accepted. Total: ₹{total_price}.",
            )

        conn.execute("COMMIT")
        return {
            "id": offer_id,
            "status": "accepted" if payload.action == "accept" else ("countered" if payload.action == "counter" else "declined"),
            "booking_id": booking_id,
        }
    except HTTPException:
        raise
    except Exception:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


@app.get("/api/saved-searches")
def list_saved_searches(current_user: dict = Depends(get_current_user)):
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM saved_searches WHERE user_id = ? ORDER BY created_at DESC",
            (current_user["id"],),
        ).fetchall()
    finally:
        conn.close()
    return {"saved_searches": [dict(r) for r in rows]}


@app.post("/api/saved-searches", status_code=status.HTTP_201_CREATED)
def create_saved_search(
    payload: SavedSearchCreateRequest,
    current_user: dict = Depends(get_current_user),
):
    sid = f"ss-{uuid4().hex[:12]}"
    now = datetime.now(timezone.utc).isoformat()
    conn = get_connection()
    try:
        conn.execute(
            """
            INSERT INTO saved_searches (id, user_id, query, category, max_price, max_distance_km, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (sid, current_user["id"], payload.query.strip(), payload.category, payload.max_price, payload.max_distance_km, now),
        )
        conn.commit()
    finally:
        conn.close()
    return {"saved_search": {"id": sid, "query": payload.query.strip(), "category": payload.category, "max_price": payload.max_price, "max_distance_km": payload.max_distance_km}}


@app.delete("/api/saved-searches/{search_id}")
def delete_saved_search(search_id: str, current_user: dict = Depends(get_current_user)):
    conn = get_connection()
    try:
        conn.execute(
            "DELETE FROM saved_searches WHERE id = ? AND user_id = ?",
            (search_id, current_user["id"]),
        )
        conn.commit()
    finally:
        conn.close()
    return {"deleted": True}


# =============================================================================
# Frontend Static Serving (Explicit Allowlist Only — Never Expose BASE_DIR)
# =============================================================================


@app.get("/")
def serve_index():
    return FileResponse(BASE_DIR / "index.html")


@app.get("/styles.css")
def serve_styles():
    return FileResponse(BASE_DIR / "styles.css", media_type="text/css")


@app.get("/app.js")
def serve_app_js():
    return FileResponse(BASE_DIR / "app.js", media_type="application/javascript")


@app.get("/data.js")
def serve_data_js():
    return FileResponse(BASE_DIR / "data.js", media_type="application/javascript")


UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
app.mount("/uploads", StaticFiles(directory=str(UPLOADS_DIR)), name="uploads")
