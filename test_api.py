"""Automated API and security test suite for RentLoop."""

import asyncio
from datetime import date, timedelta
import httpx
import pytest


@pytest.fixture()
def api(tmp_path, monkeypatch):
    test_db = tmp_path / "test_rentloop.db"
    monkeypatch.setenv("DATABASE_PATH", str(test_db))

    from database import init_db, seed_db
    from main import app
    from security import auth_rate_limiter, booking_rate_limiter

    auth_rate_limiter.reset()
    booking_rate_limiter.reset()
    init_db()
    seed_db()

    def request(method: str, path: str, **kwargs):
        async def _call():
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                return await client.request(method, path, **kwargs)

        return asyncio.run(_call())

    return request


def register_user(api, name, email, password="Password123!"):
    res = api(
        "POST",
        "/api/auth/register",
        json={"name": name, "email": email, "password": password, "city": "Bengaluru, IN"},
    )
    assert res.status_code == 201, res.text
    return res.json()["access_token"]


def test_seeded_items_and_filters(api):
    res = api("GET", "/api/items")
    assert res.status_code == 200
    data = res.json()
    assert data["count"] == 8

    # Security headers present
    assert res.headers.get("X-Content-Type-Options") == "nosniff"
    assert res.headers.get("X-Frame-Options") == "DENY"
    assert "Content-Security-Policy" in res.headers

    # Category filter
    cam_res = api("GET", "/api/items?category=cameras")
    assert cam_res.status_code == 200
    assert cam_res.json()["count"] == 2

    # Search filter
    search_res = api("GET", "/api/items?search=Sony")
    assert search_res.status_code == 200
    assert search_res.json()["count"] == 1

    # Verified only filter (item-6 Mahesh is unverified)
    ver_res = api("GET", "/api/items?verifiedOnly=true")
    assert ver_res.status_code == 200
    assert ver_res.json()["count"] == 7


def test_auth_register_login_me(api):
    token = register_user(api, "Alice", "alice@example.com")

    me_res = api("GET", "/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_res.status_code == 200
    assert me_res.json()["email"] == "alice@example.com"

    # Duplicate email
    dup = api(
        "POST",
        "/api/auth/register",
        json={"name": "Alice2", "email": "alice@example.com", "password": "Password123!"},
    )
    assert dup.status_code == 409

    # Login success
    login_ok = api(
        "POST",
        "/api/auth/login",
        json={"email": "alice@example.com", "password": "Password123!"},
    )
    assert login_ok.status_code == 200

    # Login failure
    login_bad = api(
        "POST",
        "/api/auth/login",
        json={"email": "alice@example.com", "password": "WrongPassword"},
    )
    assert login_bad.status_code == 401


def test_item_creation_validation_and_idor(api):
    # Unauthenticated rejected
    unauth = api("POST", "/api/items", json={})
    assert unauth.status_code == 401

    token_a = register_user(api, "Owner A", "ownera@example.com")
    token_b = register_user(api, "User B", "userb@example.com")

    # Invalid price_per_day <= 0
    bad_price = api(
        "POST",
        "/api/items",
        headers={"Authorization": f"Bearer {token_a}"},
        json={
            "title": "Bad Price Item",
            "category": "tools",
            "price_per_day": 0,
            "area": "Indiranagar",
            "description": "Valid description length here.",
        },
    )
    assert bad_price.status_code == 422

    # Valid creation
    create_res = api(
        "POST",
        "/api/items",
        headers={"Authorization": f"Bearer {token_a}"},
        json={
            "title": "GoPro Hero 12",
            "category": "cameras",
            "price_per_day": 800,
            "area": "Indiranagar",
            "description": "Action camera with chest mount and 2 batteries.",
        },
    )
    assert create_res.status_code == 201
    item_id = create_res.json()["item"]["id"]

    # IDOR check: User B cannot delete Owner A's item
    idor_del = api(
        "DELETE",
        f"/api/items/{item_id}",
        headers={"Authorization": f"Bearer {token_b}"},
    )
    assert idor_del.status_code == 403

    # Owner A can delete
    ok_del = api(
        "DELETE",
        f"/api/items/{item_id}",
        headers={"Authorization": f"Bearer {token_a}"},
    )
    assert ok_del.status_code == 200


def test_booking_server_total_and_overlap_protection(api):
    token = register_user(api, "Renter", "renter@example.com")
    start = (date.today() + timedelta(days=2)).isoformat()
    end = (date.today() + timedelta(days=5)).isoformat()  # 3 days

    # Invalid dates (end <= start)
    bad_dates = api(
        "POST",
        "/api/bookings",
        headers={"Authorization": f"Bearer {token}"},
        json={"item_id": "item-1", "start_date": end, "end_date": start},
    )
    assert bad_dates.status_code == 422

    # Valid booking for item-1 (1450/day * 3 = 4350 + 8% fee 348 = 4698)
    bk_res = api(
        "POST",
        "/api/bookings",
        headers={"Authorization": f"Bearer {token}"},
        json={"item_id": "item-1", "start_date": start, "end_date": end, "total_price": 1},
    )
    assert bk_res.status_code == 201
    assert bk_res.json()["booking"]["total_price"] == 4698
    assert bk_res.json()["booking"]["status"] == "approved"

    # Overlapping dates rejected with 409
    overlap_start = (date.today() + timedelta(days=3)).isoformat()
    overlap_end = (date.today() + timedelta(days=6)).isoformat()
    overlap_res = api(
        "POST",
        "/api/bookings",
        headers={"Authorization": f"Bearer {token}"},
        json={"item_id": "item-1", "start_date": overlap_start, "end_date": overlap_end},
    )
    assert overlap_res.status_code == 409

    # My bookings returns the booking
    my_bk = api("GET", "/api/bookings/my", headers={"Authorization": f"Bearer {token}"})
    assert my_bk.status_code == 200
    assert len(my_bk.json()["bookings"]) == 1


def test_wishlist_toggle(api):
    token = register_user(api, "Saver", "saver@example.com")

    res1 = api(
        "POST",
        "/api/wishlist/item-1",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert res1.status_code == 200
    assert res1.json()["saved"] is True

    wl = api("GET", "/api/wishlist", headers={"Authorization": f"Bearer {token}"})
    assert wl.status_code == 200
    assert "item-1" in wl.json()["item_ids"]

    res2 = api(
        "POST",
        "/api/wishlist/item-1",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert res2.status_code == 200
    assert res2.json()["saved"] is False
