"""Real end-to-end adversarial, concurrency, upload, and backup/restore verification suite."""

from concurrent.futures import ThreadPoolExecutor
from datetime import date, timedelta
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from uuid import uuid4

from PIL import Image

BASE_DIR = Path(__file__).resolve().parent
PORT = 8011
BASE_URL = f"http://127.0.0.1:{PORT}"


def http_req(method: str, path: str, body=None, headers=None, raw_bytes=None):
    hdrs = dict(headers or {})
    data = None
    if raw_bytes is not None:
        data = raw_bytes
    elif body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(BASE_URL + path, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read()
            return resp.status, dict(resp.headers), raw
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def json_req(method: str, path: str, body=None, headers=None):
    code, hdrs, raw = http_req(method, path, body=body, headers=headers)
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except Exception:
        parsed = {"raw": raw.decode("utf-8", errors="replace")}
    return code, hdrs, parsed


def register(name: str, email: str):
    code, _, data = json_req(
        "POST",
        "/api/auth/register",
        {"name": name, "email": email, "password": "StrongPassword!123", "city": "Bengaluru, IN"},
    )
    assert code == 201, f"Register failed: {code} {data}"
    return data["access_token"], data["user"]["id"]


def run_suite():
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "verify_rentloop.db"
        env = os.environ.copy()
        env["DATABASE_PATH"] = str(db_path)
        env["APP_ENV"] = "development"

        proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "main:app", "--host", "127.0.0.1", "--port", str(PORT)],
            cwd=str(BASE_DIR),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            # Wait for server readiness
            ready = False
            for _ in range(40):
                try:
                    c, _, d = json_req("GET", "/api/health")
                    if c == 200 and d.get("status") == "ok":
                        ready = True
                        break
                except Exception:
                    time.sleep(0.25)
            assert ready, "Test Uvicorn server did not become ready in time"
            results.append(("Health & startup", "PASS"))

            # 1. Secret & source file exposure blocked
            for secret_path in ["/.env", "/rentloop.db", "/main.py", "/security.py", "/database.py"]:
                c, _, _ = http_req("GET", secret_path)
                assert c == 404, f"EXPOSED {secret_path}: got {c}"
            c_idx, _, _ = http_req("GET", "/")
            assert c_idx == 200, f"Index failed: {c_idx}"
            results.append(("Static allowlist (.env/db/src blocked -> 404)", "PASS"))

            # 2. Security headers & private Cache-Control
            c, hdrs, data = json_req("GET", "/api/items")
            assert c == 200 and data["count"] == 8
            lower_hdrs = {k.lower(): v for k, v in hdrs.items()}
            assert lower_hdrs.get("x-content-type-options") == "nosniff"
            assert lower_hdrs.get("x-frame-options") == "DENY"
            assert "no-store" in lower_hdrs.get("cache-control", "")
            assert lower_hdrs.get("x-request-id")
            results.append(("Security headers, X-Request-ID & no-store cache", "PASS"))

            # 3. Auth & immediate JWT revocation
            tok_a, uid_a = register("Alice Owner", "alice@example.com")
            tok_b, uid_b = register("Bob Renter", "bob@example.com")
            tok_c, uid_c = register("Charlie Outsider", "charlie@example.com")

            c, _, _ = json_req("GET", "/api/auth/me", headers={"Authorization": f"Bearer {tok_a}"})
            assert c == 200
            c, _, _ = json_req("POST", "/api/auth/logout", headers={"Authorization": f"Bearer {tok_a}"})
            assert c == 200
            c, _, _ = json_req("GET", "/api/auth/me", headers={"Authorization": f"Bearer {tok_a}"})
            assert c == 401, f"Revoked token was accepted! {c}"
            # Re-login Alice
            c, _, login_data = json_req(
                "POST", "/api/auth/login", {"email": "alice@example.com", "password": "StrongPassword!123"}
            )
            assert c == 200
            tok_a = login_data["access_token"]
            results.append(("JWT revocation on logout (401 on reuse)", "PASS"))

            # 4. Upload hardening: reject disguised HTML, strip EXIF from valid JPEG
            boundary = "----RentLoopBoundary7MA4YWxkTrZu0gW"
            fake_payload = (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="file"; filename="evil.jpg"\r\n'
                f"Content-Type: image/jpeg\r\n\r\n"
                f"<html><script>alert(1)</script></html>\r\n"
                f"--{boundary}--\r\n"
            ).encode("utf-8")
            c, _, _ = http_req(
                "POST",
                "/api/uploads/image",
                raw_bytes=fake_payload,
                headers={
                    "Authorization": f"Bearer {tok_a}",
                    "Content-Type": f"multipart/form-data; boundary={boundary}",
                },
            )
            assert c == 400, f"Disguised HTML upload not rejected: {c}"

            # Valid JPEG with EXIF tag
            img = Image.new("RGB", (120, 80), color=(13, 122, 111))
            exif = img.getexif()
            exif[0x010E] = "SECRET_GPS_TAG_12345"
            buf = io.BytesIO()
            img.save(buf, format="JPEG", exif=exif)
            jpeg_bytes = buf.getvalue()
            assert b"SECRET_GPS_TAG_12345" in jpeg_bytes

            good_payload = (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="file"; filename="cam.jpg"\r\n'
                f"Content-Type: image/jpeg\r\n\r\n"
            ).encode("utf-8") + jpeg_bytes + f"\r\n--{boundary}--\r\n".encode("utf-8")
            c, _, raw_up = http_req(
                "POST",
                "/api/uploads/image",
                raw_bytes=good_payload,
                headers={
                    "Authorization": f"Bearer {tok_a}",
                    "Content-Type": f"multipart/form-data; boundary={boundary}",
                },
            )
            assert c == 201, f"Valid JPEG upload failed: {c} {raw_up}"
            up_url = json.loads(raw_up.decode())["image_url"]
            c_fetch, _, fetched_img = http_req("GET", up_url)
            assert c_fetch == 200
            assert b"SECRET_GPS_TAG_12345" not in fetched_img, "EXIF metadata was NOT stripped!"
            results.append(("Upload validation (HTML blocked, EXIF stripped)", "PASS"))

            # 5. Item creation, IDOR protection & unlist visibility
            c, _, item_res = json_req(
                "POST",
                "/api/items",
                {
                    "title": "Nikon Z8 Kit",
                    "category": "cameras",
                    "price_per_day": 1000,
                    "deposit": 2000,
                    "area": "Indiranagar",
                    "city": "Bengaluru, IN",
                    "lat": 12.9784,
                    "lng": 77.6408,
                    "description": "Mirrorless full-frame camera kit with 2 lenses.",
                    "images": [up_url],
                },
                headers={"Authorization": f"Bearer {tok_a}"},
            )
            assert c == 201
            item_id = item_res["item"]["id"]

            # User B cannot edit or delete Alice's item
            c_edit, _, _ = json_req(
                "PATCH",
                f"/api/items/{item_id}",
                {"price_per_day": 1},
                headers={"Authorization": f"Bearer {tok_b}"},
            )
            assert c_edit == 403
            c_del, _, _ = json_req(
                "DELETE",
                f"/api/items/{item_id}",
                headers={"Authorization": f"Bearer {tok_b}"},
            )
            assert c_del == 403
            results.append(("IDOR protection on item PATCH & DELETE (403)", "PASS"))

            # 6. Real concurrency race: 6 overlapping bookings -> exactly 1 succeeds
            s1 = (date.today() + timedelta(days=5)).isoformat()
            e1 = (date.today() + timedelta(days=8)).isoformat()

            def attempt_book(idx):
                return json_req(
                    "POST",
                    "/api/bookings",
                    {"item_id": item_id, "start_date": s1, "end_date": e1},
                    headers={"Authorization": f"Bearer {tok_b}"},
                )[0]

            with ThreadPoolExecutor(max_workers=6) as ex:
                codes = list(ex.map(attempt_book, range(6)))
            assert codes.count(201) == 1 and codes.count(409) == 5, f"Race failed: {codes}"

            # Valid non-overlapping bookings succeed concurrently
            s2 = (date.today() + timedelta(days=10)).isoformat()
            e2 = (date.today() + timedelta(days=12)).isoformat()
            s3 = (date.today() + timedelta(days=14)).isoformat()
            e3 = (date.today() + timedelta(days=16)).isoformat()
            with ThreadPoolExecutor(max_workers=2) as ex:
                f1 = ex.submit(
                    json_req,
                    "POST",
                    "/api/bookings",
                    {"item_id": item_id, "start_date": s2, "end_date": e2},
                    {"Authorization": f"Bearer {tok_b}"},
                )
                f2 = ex.submit(
                    json_req,
                    "POST",
                    "/api/bookings",
                    {"item_id": item_id, "start_date": s3, "end_date": e3},
                    {"Authorization": f"Bearer {tok_c}"},
                )
                assert f1.result()[0] == 201 and f2.result()[0] == 201
            results.append(("Concurrency race (6 overlapping -> 1x201, 5x409; non-overlap -> 2x201)", "PASS"))

            # 7. Idempotency & immutable price/deposit snapshots
            s4 = (date.today() + timedelta(days=20)).isoformat()
            e4 = (date.today() + timedelta(days=22)).isoformat()  # 2 days @ 1000 = 2000 + 8% (160) = 2160
            idem_key = f"idem-{uuid4().hex[:8]}"
            c1, _, b1 = json_req(
                "POST",
                "/api/bookings",
                {"item_id": item_id, "start_date": s4, "end_date": e4},
                headers={"Authorization": f"Bearer {tok_b}", "Idempotency-Key": idem_key},
            )
            c2, _, b2 = json_req(
                "POST",
                "/api/bookings",
                {"item_id": item_id, "start_date": s4, "end_date": e4},
                headers={"Authorization": f"Bearer {tok_b}", "Idempotency-Key": idem_key},
            )
            assert c1 == 201 and c2 == 201 and b1["booking"]["id"] == b2["booking"]["id"]
            # Same key, different payload -> 409
            c3, _, _ = json_req(
                "POST",
                "/api/bookings",
                {"item_id": item_id, "start_date": s4, "end_date": (date.today() + timedelta(days=23)).isoformat()},
                headers={"Authorization": f"Bearer {tok_b}", "Idempotency-Key": idem_key},
            )
            assert c3 == 409

            # Alice doubles price & deposit AFTER Bob booked -> Bob's checkout MUST use original snapshot!
            c_up, _, _ = json_req(
                "PATCH",
                f"/api/items/{item_id}",
                {"price_per_day": 5000, "deposit": 9000},
                headers={"Authorization": f"Bearer {tok_a}"},
            )
            assert c_up == 200
            c_pay, _, pay_res = json_req(
                "POST",
                "/api/payments/checkout",
                {"booking_id": b1["booking"]["id"], "payment_method": "upi"},
                headers={"Authorization": f"Bearer {tok_b}", "Idempotency-Key": f"pay-{idem_key}"},
            )
            assert c_pay == 201
            # Original: 2000 rental + 160 fee + 2000 deposit = 4160 (NOT 19800!)
            assert pay_res["payment"]["total_charged"] == 4160, f"Snapshot violated: {pay_res}"
            # Charlie cannot view Bob's receipt
            c_rec_idor, _, _ = json_req(
                "GET",
                f"/api/bookings/{b1['booking']['id']}/receipt",
                headers={"Authorization": f"Bearer {tok_c}"},
            )
            assert c_rec_idor == 403
            results.append(("Idempotency replay/conflict & immutable price snapshot", "PASS"))

            # 8. Chat participant-only IDOR
            c_conv, _, conv_res = json_req(
                "POST",
                "/api/conversations",
                {"item_id": item_id},
                headers={"Authorization": f"Bearer {tok_b}"},
            )
            assert c_conv == 201
            conv_id = conv_res["conversation"]["id"]
            c_msg_idor, _, _ = json_req(
                "GET",
                f"/api/conversations/{conv_id}/messages",
                headers={"Authorization": f"Bearer {tok_c}"},
            )
            assert c_msg_idor == 403
            results.append(("Chat non-participant isolation (403)", "PASS"))

            # 9. Unlist visibility & orphan upload cleanup on delete
            c_pause, _, _ = json_req(
                "PATCH",
                f"/api/items/{item_id}",
                {"is_available": False},
                headers={"Authorization": f"Bearer {tok_a}"},
            )
            assert c_pause == 200
            c_avail, _, _ = json_req("GET", f"/api/items/{item_id}/availability")
            assert c_avail == 404
            c_del_ok, _, _ = json_req(
                "DELETE",
                f"/api/items/{item_id}",
                headers={"Authorization": f"Bearer {tok_a}"},
            )
            assert c_del_ok == 200
            c_orphan, _, _ = http_req("GET", up_url)
            assert c_orphan == 404, "Orphan upload was not cleaned up on item delete!"
            results.append(("Unlist visibility (404) & orphan upload cleanup", "PASS"))

            # 10. HttpOnly Cookie Auth + Double-Submit CSRF Enforcement & Auth Providers
            c_prov, _, prov_data = json_req("GET", "/api/auth/providers")
            assert c_prov == 200 and "google_enabled" in prov_data

            # Perform fresh login and inspect Set-Cookie headers via http.client
            import http.client

            hc = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
            hc.request(
                "POST",
                "/api/auth/login",
                body=json.dumps({"email": "bob@example.com", "password": "StrongPassword!123"}),
                headers={"Content-Type": "application/json"},
            )
            hresp = hc.getresponse()
            hresp.read()
            assert hresp.status == 200
            set_cookies = hresp.headers.get_all("Set-Cookie") or []
            hc.close()

            cookie_map = {}
            has_httponly = False
            for sc in set_cookies:
                pair = sc.split(";", 1)[0]
                k, v = pair.split("=", 1)
                cookie_map[k.strip()] = v.strip()
                if k.strip() == "rentloop_session" and "httponly" in sc.lower():
                    has_httponly = True
            assert has_httponly and "rentloop_csrf" in cookie_map, f"Missing cookies: {set_cookies}"

            cookie_header = f"rentloop_session={cookie_map['rentloop_session']}; rentloop_csrf={cookie_map['rentloop_csrf']}"
            # GET with cookie works
            c_me_ck, _, _ = json_req("GET", "/api/auth/me", headers={"Cookie": cookie_header})
            assert c_me_ck == 200
            # Mutating POST with cookie but NO X-CSRF-Token -> 403
            c_csrf_fail, _, _ = json_req("POST", "/api/wishlist/item-1", headers={"Cookie": cookie_header})
            assert c_csrf_fail == 403, f"CSRF was not enforced: {c_csrf_fail}"
            # Mutating POST with cookie AND matching X-CSRF-Token -> 200
            c_csrf_ok, _, _ = json_req(
                "POST",
                "/api/wishlist/item-1",
                headers={"Cookie": cookie_header, "X-CSRF-Token": cookie_map["rentloop_csrf"]},
            )
            assert c_csrf_ok == 200
            results.append(("HttpOnly session cookie + CSRF enforcement (403 without token, 200 with token)", "PASS"))

            # 11. Notifications, WebSocket Handshake, Password Reset, Cancellation Refund & Admin RBAC
            # 11a. Notifications auto-created for Alice (owner) on Bob's bookings & chat
            c_ntf, _, ntf_data = json_req("GET", "/api/notifications", headers={"Authorization": f"Bearer {tok_a}"})
            assert c_ntf == 200 and ntf_data["unread_count"] >= 1, f"Expected notifications: {ntf_data}"
            c_rd, _, _ = json_req("POST", "/api/notifications/read-all", headers={"Authorization": f"Bearer {tok_a}"})
            assert c_rd == 200
            c_ntf2, _, ntf_data2 = json_req("GET", "/api/notifications", headers={"Authorization": f"Bearer {tok_a}"})
            assert ntf_data2["unread_count"] == 0
            results.append(("Live notifications creation & read-all", "PASS"))

            # 11b. Real WebSocket RFC6455 handshake on /api/ws
            import base64 as _b64
            import socket as _sock

            ws_key = _b64.b64encode(os.urandom(16)).decode("ascii")
            s_ws = _sock.create_connection(("127.0.0.1", PORT), timeout=5)
            s_ws.sendall(
                (
                    f"GET /api/ws?token={tok_a} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{PORT}\r\n"
                    f"Upgrade: websocket\r\n"
                    f"Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Key: {ws_key}\r\n"
                    f"Sec-WebSocket-Version: 13\r\n\r\n"
                ).encode("ascii")
            )
            ws_resp = s_ws.recv(1024).decode("utf-8", errors="ignore")
            s_ws.close()
            assert "101 Switching Protocols" in ws_resp, f"WS upgrade failed: {ws_resp}"
            results.append(("WebSocket /api/ws authenticated handshake (101)", "PASS"))

            # 11c. Paid booking cancellation -> automatic refund
            s_can = (date.today() + timedelta(days=30)).isoformat()
            e_can = (date.today() + timedelta(days=32)).isoformat()
            c_bk_can, _, bk_can = json_req(
                "POST",
                "/api/bookings",
                {"item_id": "item-1", "start_date": s_can, "end_date": e_can},
                headers={"Authorization": f"Bearer {tok_b}"},
            )
            assert c_bk_can == 201
            bk_can_id = bk_can["booking"]["id"]
            c_pay_can, _, _ = json_req(
                "POST",
                "/api/payments/checkout",
                {"booking_id": bk_can_id, "payment_method": "card"},
                headers={"Authorization": f"Bearer {tok_b}"},
            )
            assert c_pay_can == 201
            c_cancel, _, cancel_res = json_req(
                "PATCH",
                f"/api/bookings/{bk_can_id}/status",
                {"status": "cancelled"},
                headers={"Authorization": f"Bearer {tok_b}"},
            )
            assert c_cancel == 200 and cancel_res["payment_refunded"] is True
            c_rcpt, _, rcpt_data = json_req(
                "GET",
                f"/api/bookings/{bk_can_id}/receipt",
                headers={"Authorization": f"Bearer {tok_b}"},
            )
            assert c_rcpt == 200 and rcpt_data["receipt"]["payment_status"] == "refunded"
            results.append(("Paid booking cancellation auto-refund & audit", "PASS"))

            # 11d. Forgot/Reset password single-use token flow
            c_fp, _, fp_res = json_req("POST", "/api/auth/forgot-password", {"email": "charlie@example.com"})
            assert c_fp == 200 and fp_res.get("dev_reset_token")
            rtok = fp_res["dev_reset_token"]
            c_rp, _, _ = json_req(
                "POST",
                "/api/auth/reset-password",
                {"token": rtok, "new_password": "NewStrongPassword!456"},
            )
            assert c_rp == 200
            # Reusing single-use token fails
            c_rp_reuse, _, _ = json_req(
                "POST",
                "/api/auth/reset-password",
                {"token": rtok, "new_password": "AnotherPassword!789"},
            )
            assert c_rp_reuse == 400
            results.append(("Password reset single-use token & replay rejection", "PASS"))

            # 11e. Admin RBAC: non-admin rejected (403), dev admin approves KYC & suspends user
            c_adm_forbid, _, _ = json_req("GET", "/api/admin/overview", headers={"Authorization": f"Bearer {tok_b}"})
            assert c_adm_forbid == 403
            c_adm_login, _, adm_login = json_req(
                "POST",
                "/api/auth/login",
                {"email": "admin@rentloop.app", "password": "AdminLoop@2026"},
            )
            assert c_adm_login == 200
            tok_admin = adm_login["access_token"]
            c_kyc_req, _, _ = json_req(
                "POST",
                "/api/profile/kyc-request",
                {"note": "Aadhaar verified local ID"},
                headers={"Authorization": f"Bearer {tok_b}"},
            )
            assert c_kyc_req == 200
            c_adm_ov, _, adm_ov = json_req("GET", "/api/admin/overview", headers={"Authorization": f"Bearer {tok_admin}"})
            assert c_adm_ov == 200 and len(adm_ov["kyc_requests"]) >= 1
            c_kyc_ok, _, kyc_ok = json_req(
                "POST",
                f"/api/admin/kyc/{uid_b}",
                {"decision": "verified", "note": "Approved"},
                headers={"Authorization": f"Bearer {tok_admin}"},
            )
            assert c_kyc_ok == 200 and kyc_ok["is_verified"] is True
            # Suspend Charlie -> Charlie's session immediately rejected
            c_susp, _, _ = json_req(
                "POST",
                f"/api/admin/users/{uid_c}/status",
                {"is_active": False},
                headers={"Authorization": f"Bearer {tok_admin}"},
            )
            assert c_susp == 200
            c_c_me, _, _ = json_req("GET", "/api/auth/me", headers={"Authorization": f"Bearer {tok_c}"})
            assert c_c_me in (401, 403)
            results.append(("Admin RBAC (403 non-admin, KYC approval, user suspension)", "PASS"))

            # 12. Phase A & B Superpowers: OTP Handover, Digital Agreement, Radius, Offers, Block, Saved Search
            # 12a. Distance radius filter & view counter
            c_rad, _, rad_data = json_req("GET", "/api/items?max_distance_km=2")
            assert c_rad == 200 and rad_data["count"] >= 1 and all(i["distanceKm"] <= 2.0 for i in rad_data["items"])
            c_vw, _, vw_data = json_req("POST", "/api/items/item-1/view")
            assert c_vw == 200 and vw_data["views_count"] >= 1
            results.append(("Distance radius filter (<=2km) & listing view counter", "PASS"))

            # 12b. Saved search alert triggers notification on matching new listing
            c_ss, _, _ = json_req(
                "POST",
                "/api/saved-searches",
                {"query": "Insta360", "category": "cameras", "max_price": 1200},
                headers={"Authorization": f"Bearer {tok_b}"},
            )
            assert c_ss == 201
            c_it2, _, it2_res = json_req(
                "POST",
                "/api/items",
                {
                    "title": "Insta360 X4 Action Cam",
                    "category": "cameras",
                    "price_per_day": 900,
                    "deposit": 2000,
                    "area": "Indiranagar",
                    "city": "Bengaluru, IN",
                    "description": "8K 360 camera with invisible selfie stick.",
                },
                headers={"Authorization": f"Bearer {tok_a}"},
            )
            assert c_it2 == 201
            it2_id = it2_res["item"]["id"]
            c_bn, _, bn_data = json_req("GET", "/api/notifications", headers={"Authorization": f"Bearer {tok_b}"})
            assert any("Saved Search Match" in n["title"] for n in bn_data["notifications"])
            results.append(("Saved search alert triggers real-time notification", "PASS"))

            # 12c. Make an Offer -> Owner Accept -> Locked Booking + 4-digit Pickup/Return OTP + Agreement
            c_cv2, _, cv2 = json_req(
                "POST",
                "/api/conversations",
                {"item_id": it2_id},
                headers={"Authorization": f"Bearer {tok_b}"},
            )
            assert c_cv2 == 201
            cv2_id = cv2["conversation"]["id"]
            s_of = (date.today() + timedelta(days=40)).isoformat()
            e_of = (date.today() + timedelta(days=42)).isoformat()
            c_of, _, of_res = json_req(
                "POST",
                f"/api/conversations/{cv2_id}/offers",
                {"proposed_price_per_day": 700, "start_date": s_of, "end_date": e_of},
                headers={"Authorization": f"Bearer {tok_b}"},
            )
            assert c_of == 201
            offer_id = of_res["offer"]["id"]
            c_acc, _, acc_res = json_req(
                "POST",
                f"/api/offers/{offer_id}/respond",
                {"action": "accept"},
                headers={"Authorization": f"Bearer {tok_a}"},
            )
            assert c_acc == 200 and acc_res["booking_id"]
            obk_id = acc_res["booking_id"]

            # Verify Pickup OTP (renter gets pickup_otp, owner verifies -> active)
            c_mb, _, mb_data = json_req("GET", "/api/bookings/my", headers={"Authorization": f"Bearer {tok_b}"})
            obk = next(b for b in mb_data["bookings"] if b["id"] == obk_id)
            assert len(obk["pickup_otp"]) == 4 and obk["daily_rate_snapshot"] == 700
            c_vp, _, vp_res = json_req(
                "POST",
                f"/api/bookings/{obk_id}/verify-pickup",
                {"otp": obk["pickup_otp"], "notes": "Mint condition at handover"},
                headers={"Authorization": f"Bearer {tok_a}"},
            )
            assert c_vp == 200 and vp_res["status"] == "active"

            # Verify Return OTP (owner gets return_otp, renter verifies -> completed)
            c_ob, _, ob_data = json_req("GET", "/api/owner/bookings", headers={"Authorization": f"Bearer {tok_a}"})
            owner_obk = next(b for b in ob_data["bookings"] if b["id"] == obk_id)
            c_vr, _, vr_res = json_req(
                "POST",
                f"/api/bookings/{obk_id}/verify-return",
                {"otp": owner_obk["return_otp"], "notes": "Returned clean"},
                headers={"Authorization": f"Bearer {tok_b}"},
            )
            assert c_vr == 200 and vr_res["status"] == "completed"

            # Digital Rental Agreement reflects agreed rate & OTP timestamps
            c_ag, _, ag_res = json_req(
                "GET",
                f"/api/bookings/{obk_id}/agreement",
                headers={"Authorization": f"Bearer {tok_b}"},
            )
            assert c_ag == 200 and ag_res["agreement"]["daily_rate"] == 700 and ag_res["agreement"]["pickup_verified_at"]
            results.append(("Offer accept -> Pickup/Return OTP lifecycle -> Digital Agreement", "PASS"))

            # 12d. Block user prevents further chat messages (403)
            c_blk, _, _ = json_req("POST", f"/api/users/{uid_b}/block", headers={"Authorization": f"Bearer {tok_a}"})
            assert c_blk == 200
            c_blk_msg, _, _ = json_req(
                "POST",
                f"/api/conversations/{cv2_id}/messages",
                {"body": "Hello after block"},
                headers={"Authorization": f"Bearer {tok_b}"},
            )
            assert c_blk_msg == 403
            results.append(("Block user enforces chat isolation (403)", "PASS"))

            # 12e. Doorstep Delivery Fee server breakdown & 1-Click Extend Rental + Overlap Check
            # item-1 has delivery_available=1, delivery_fee=150, price_per_day=1450
            sd1 = (date.today() + timedelta(days=60)).isoformat()
            ed1 = (date.today() + timedelta(days=62)).isoformat()  # 2 days = 2900 + 8% (232) + 150 delivery = 3282
            c_deliv, _, b_deliv = json_req(
                "POST",
                "/api/bookings",
                {"item_id": "item-1", "start_date": sd1, "end_date": ed1, "delivery_mode": "delivery"},
                headers={"Authorization": f"Bearer {tok_b}"},
            )
            assert c_deliv == 201 and b_deliv["booking"]["delivery_fee_snapshot"] == 150
            assert b_deliv["booking"]["total_price"] == 3282, f"Delivery total mismatch: {b_deliv}"
            deliv_bk_id = b_deliv["booking"]["id"]

            # Book a blocking reservation on days 64..66 to test extension overlap
            sd_blk = (date.today() + timedelta(days=64)).isoformat()
            ed_blk = (date.today() + timedelta(days=66)).isoformat()
            c_blk_bk, _, _ = json_req(
                "POST",
                "/api/bookings",
                {"item_id": "item-1", "start_date": sd_blk, "end_date": ed_blk},
                headers={"Authorization": f"Bearer {tok_b}"},
            )
            assert c_blk_bk == 201

            # Extending deliv_bk from day 62 -> day 65 overlaps day 64..66 -> MUST return 409!
            c_ext_fail, _, _ = json_req(
                "POST",
                f"/api/bookings/{deliv_bk_id}/extend",
                {"new_end_date": (date.today() + timedelta(days=65)).isoformat()},
                headers={"Authorization": f"Bearer {tok_b}"},
            )
            assert c_ext_fail == 409, f"Extension overlap not blocked: {c_ext_fail}"

            # Extending deliv_bk from day 62 -> day 64 (non-overlapping) -> succeeds (200) and adds 2 days!
            c_ext_ok, _, ext_res = json_req(
                "POST",
                f"/api/bookings/{deliv_bk_id}/extend",
                {"new_end_date": (date.today() + timedelta(days=64)).isoformat()},
                headers={"Authorization": f"Bearer {tok_b}"},
            )
            assert c_ext_ok == 200 and ext_res["extra_days"] == 2 and ext_res["extra_cost"] == 3132
            results.append(("Doorstep delivery fee server breakdown (+₹150)", "PASS"))
            results.append(("Extend rental overlap check (409) & valid extension (200)", "PASS"))

            # 13. SQLite Online Backup & Isolated Restore Verification
            restore_path = Path(tmp) / "restored_rentloop.db"
            src = sqlite3.connect(str(db_path))
            dst = sqlite3.connect(str(restore_path))
            src.backup(dst)
            src.close()
            integrity = dst.execute("PRAGMA integrity_check").fetchone()[0]
            fk_errors = dst.execute("PRAGMA foreign_key_check").fetchall()
            audit_cnt = dst.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
            dst.close()
            assert integrity == "ok" and len(fk_errors) == 0 and audit_cnt >= 3
            results.append((f"SQLite backup/restore integrity_check=ok, fk_errors=0, audit_logs={audit_cnt}", "PASS"))

            # 14. Production fail-safe check: weak secret must refuse to start, strong secret enables HSTS & disables demo seeding
            weak_env = os.environ.copy()
            weak_env["APP_ENV"] = "production"
            weak_env["JWT_SECRET_KEY"] = "too-short"
            weak_res = subprocess.run(
                [sys.executable, "-c", "import security"],
                cwd=str(BASE_DIR),
                env=weak_env,
                capture_output=True,
                text=True,
            )
            assert weak_res.returncode != 0, "Production started with a weak JWT_SECRET_KEY!"

            prod_db = Path(tmp) / "prod_check.db"
            prod_env = os.environ.copy()
            prod_env["APP_ENV"] = "production"
            prod_env["DATABASE_PATH"] = str(prod_db)
            prod_env["JWT_SECRET_KEY"] = "a" * 64
            prod_proc = subprocess.Popen(
                [sys.executable, "-m", "uvicorn", "main:app", "--host", "127.0.0.1", "--port", "8012"],
                cwd=str(BASE_DIR),
                env=prod_env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                prod_ready = False
                for _ in range(30):
                    try:
                        req = urllib.request.Request("http://127.0.0.1:8012/api/items")
                        with urllib.request.urlopen(req, timeout=5) as resp:
                            hsts = resp.headers.get("Strict-Transport-Security", "")
                            body = json.loads(resp.read().decode())
                            assert "max-age=31536000" in hsts, f"Missing HSTS in prod: {hsts}"
                            assert body["count"] == 0, f"Demo items seeded in prod! {body}"
                            prod_ready = True
                            break
                    except Exception:
                        time.sleep(0.25)
                assert prod_ready, "Production check server did not become ready"
            finally:
                prod_proc.terminate()
                try:
                    prod_proc.wait(timeout=5)
                except Exception:
                    prod_proc.kill()
            results.append(("Production fail-safe (weak secret blocked, HSTS on, no demo seed)", "PASS"))

        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()

    print("\n=== RENTLOOP PRODUCTION VERIFICATION RESULTS ===")
    for name, status_str in results:
        print(f"  [PASS] {name}")
    print(f"Total passed: {len(results)}/{len(results)}")


if __name__ == "__main__":
    run_suite()
