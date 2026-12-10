"""Adversarial tests: each one is an attack someone would actually try against this API."""
import asyncio
import base64
import json
import time
import uuid
from datetime import UTC, datetime, timedelta

import jwt
from admin import make_coupon, order_with_coupon
from conftest import PASSWORD, bearer, register_and_login
from orders import pay, place, setup_shop, signed

from app.config import get_settings


def b64(d: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()


def claims_of(token: str) -> dict:
    return jwt.decode(token, options={"verify_signature": False})


def auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


# --- token forgery -----------------------------------------------------------------------------

async def test_alg_none_token_is_rejected(client):
    tokens = await register_and_login(client, "none@example.com")
    claims = claims_of(tokens["access_token"]) | {"role": "admin"}
    forged = f"{b64({'alg': 'none', 'typ': 'JWT'})}.{b64(claims)}."
    assert (await client.get("/auth/me", headers=auth(forged))).status_code == 401


async def test_token_signed_with_another_key_is_rejected(client):
    tokens = await register_and_login(client, "key@example.com")
    forged = jwt.encode(claims_of(tokens["access_token"]) | {"role": "admin"}, "x" * 40, algorithm="HS256")
    assert (await client.get("/auth/me", headers=auth(forged))).status_code == 401


async def test_role_claim_is_never_trusted(client):
    # Even a validly signed token that says "admin" grants nothing: the role is read from the database.
    tokens = await register_and_login(client, "claim@example.com")
    s = get_settings()
    elevated = jwt.encode(claims_of(tokens["access_token"]) | {"role": "admin"}, s.jwt_secret, algorithm="HS256")
    assert (await client.get("/admin/reconciliation", headers=auth(elevated))).status_code == 403


async def test_expired_token_and_wrong_audience_are_rejected(client):
    tokens = await register_and_login(client, "exp@example.com")
    s = get_settings()
    base = claims_of(tokens["access_token"])
    past = int((datetime.now(UTC) - timedelta(hours=2)).timestamp())
    expired = jwt.encode(base | {"iat": past, "nbf": past, "exp": past + 60}, s.jwt_secret, algorithm="HS256")
    other_aud = jwt.encode(base | {"aud": "another-service"}, s.jwt_secret, algorithm="HS256")
    for t in (expired, other_aud):
        assert (await client.get("/auth/me", headers=auth(t))).status_code == 401


async def test_refresh_token_cannot_be_used_as_access_token(client):
    tokens = await register_and_login(client, "swap@example.com")
    assert (await client.get("/auth/me", headers=auth(tokens["refresh_token"]))).status_code == 401


async def test_access_tokens_die_on_logout_all_and_password_change(client):
    phone = await register_and_login(client, "multi@example.com")
    laptop = (await client.post("/auth/login", json={"email": "multi@example.com", "password": PASSWORD})).json()
    assert (await client.post("/auth/logout-all", headers=bearer(laptop))).status_code == 204
    assert (await client.get("/auth/me", headers=bearer(phone))).status_code == 401  # stolen token now useless
    assert (await client.post("/auth/refresh", json={"refresh_token": phone["refresh_token"]})).status_code == 401

    fresh = (await client.post("/auth/login", json={"email": "multi@example.com", "password": PASSWORD})).json()
    r = await client.post("/auth/password", headers=bearer(fresh),
                          json={"current_password": PASSWORD, "new_password": "a-brand-new-passphrase"})
    assert r.status_code == 200
    assert (await client.get("/auth/me", headers=bearer(fresh))).status_code == 401
    assert (await client.get("/auth/me", headers=bearer(r.json()))).status_code == 200


# --- credential attacks ------------------------------------------------------------------------

async def test_account_locks_after_repeated_failures_even_with_right_password(client):
    await register_and_login(client, "brute@example.com")
    for _ in range(get_settings().max_failed_logins):
        await client.post("/auth/login", json={"email": "brute@example.com", "password": "guess-guess-guess"})
    r = await client.post("/auth/login", json={"email": "brute@example.com", "password": PASSWORD})
    assert r.status_code == 401 and r.json()["detail"] == "invalid credentials"


async def test_sql_injection_strings_are_just_data(client):
    r = await client.post("/auth/login", json={"email": "a@b.co' OR '1'='1", "password": "x" * 12})
    assert r.status_code == 422  # not a valid email: rejected before reaching the database
    assert (await client.get("/products/' OR 1=1 --")).status_code == 404


# --- mass assignment and tampering -------------------------------------------------------------

async def test_cannot_register_as_admin(client):
    r = await client.post("/auth/register", json={"email": "sneaky@example.com", "password": PASSWORD, "role": "admin"})
    assert r.status_code == 422


async def test_cannot_send_own_price_or_status(client):
    _, buyer, product = await setup_shop(client)
    for extra in ({"unit_price_cents": 1}, {"status": "paid"}):
        r = await client.post("/orders", headers={**bearer(buyer), "Idempotency-Key": uuid.uuid4().hex},
                              json={"items": [{"product_id": product["id"], "quantity": 1, **extra}]})
        assert r.status_code == 422
    r = await client.post("/orders", headers={**bearer(buyer), "Idempotency-Key": uuid.uuid4().hex},
                          json={"items": [{"product_id": product["id"], "quantity": 1}], "total_cents": 1})
    assert r.status_code == 422


async def test_negative_zero_and_huge_quantities(client):
    _, buyer, product = await setup_shop(client)
    for qty in (-1, 0, 10**9):
        assert (await place(client, buyer, product, qty=qty)).status_code == 422


# --- broken access control ---------------------------------------------------------------------

async def test_idor_on_every_order_action(client):
    _, buyer, product = await setup_shop(client)
    order = (await place(client, buyer, product)).json()
    thief = await register_and_login(client, "thief@example.com")
    for method, path in (("get", ""), ("post", "/payment-intent"), ("post", "/cancel")):
        r = await getattr(client, method)(f"/orders/{order['id']}{path}", headers=bearer(thief))
        assert r.status_code == 404
    assert (await client.get(f"/orders/{order['id']}", headers=bearer(buyer))).json()["status"] == "awaiting_payment"


# --- payment fraud -----------------------------------------------------------------------------

async def test_webhook_for_someone_elses_intent_with_lower_amount(client):
    _, buyer, product = await setup_shop(client)
    order = (await place(client, buyer, product, qty=3)).json()
    r, _ = await pay(client, buyer, order, amount=1999)  # pays for one, tries to get three
    assert r.status_code == 400


async def test_replayed_event_with_fresh_timestamp_is_still_deduplicated(client):
    _, buyer, product = await setup_shop(client)
    order = (await place(client, buyer, product)).json()
    _, event = await pay(client, buyer, order)
    body, headers = signed(event, ts=int(time.time()) + 1)
    assert (await client.post("/webhooks/payments", content=body, headers=headers)).json()["status"] == "duplicate"


async def test_unsigned_webhook(client):
    r = await client.post("/webhooks/payments", json={"id": "evt", "type": "payment_intent.succeeded", "data": {}})
    assert r.status_code == 400


# --- race conditions ---------------------------------------------------------------------------

async def test_race_for_the_last_item(client):
    admin, _, _ = await setup_shop(client)
    r = await client.post("/products", headers=bearer(admin),
                          json={"sku": "LAST-1", "name": "Last one", "price_cents": 500, "stock": 1})
    last = r.json()
    buyers = [await register_and_login(client, f"racer{i}@example.com") for i in range(6)]
    results = await asyncio.gather(*(place(client, b, last) for b in buyers))
    codes = sorted(r.status_code for r in results)
    assert codes.count(201) == 1 and all(c == 409 for c in codes if c != 201), codes
    assert (await client.get(f"/products/{last['id']}")).json()["stock"] == 0


async def test_race_for_a_single_use_coupon(client):
    admin, _, product = await setup_shop(client)
    await make_coupon(client, admin, code="RACE", cap=1)
    buyers = [await register_and_login(client, f"coupon{i}@example.com") for i in range(3)]
    results = await asyncio.gather(*(order_with_coupon(client, b, product, "RACE") for b in buyers))
    assert sorted(r.status_code for r in results).count(201) == 1


# --- transport abuse ---------------------------------------------------------------------------

async def test_oversized_body_is_rejected_before_parsing(client):
    huge = json.dumps({"email": "x@example.com", "password": "p" * 200_000})
    r = await client.post("/auth/register", content=huge, headers={"Content-Type": "application/json"})
    assert r.status_code == 413


async def test_security_headers_present(client):
    h = (await client.get("/healthz")).headers
    assert h["X-Frame-Options"] == "DENY" and "default-src 'none'" in h["Content-Security-Policy"]
    assert h["Cache-Control"] == "no-store" and "max-age" in h["Strict-Transport-Security"]
