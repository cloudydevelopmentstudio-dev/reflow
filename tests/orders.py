import json
import time
import uuid

from conftest import bearer, register_and_login

from app.db import SessionLocal
from app.models import OutboxEvent
from app.services import webhooks
from app.services.outbox import relay_once


async def setup_shop(client):
    admin = await register_and_login(client, f"admin-{uuid.uuid4().hex[:6]}@example.com", admin=True)
    r = await client.post("/products", headers=bearer(admin),
                          json={"sku": "KEY-001", "name": "License key", "price_cents": 1999, "stock": 3})
    assert r.status_code == 201, r.text
    buyer = await register_and_login(client, f"buyer-{uuid.uuid4().hex[:6]}@example.com")
    return admin, buyer, r.json()


async def place(client, buyer, product, qty=1, key=None):
    return await client.post("/orders", headers={**bearer(buyer), "Idempotency-Key": key or uuid.uuid4().hex},
                             json={"items": [{"product_id": product["id"], "quantity": qty}]})


def signed(event: dict, secret="whsec_test", ts=None):
    body = json.dumps(event).encode()
    return body, {"Signature": webhooks.sign(body, secret, ts), "Content-Type": "application/json"}


async def pay(client, buyer, order, event_id=None, amount=None):
    intent = (await client.post(f"/orders/{order['id']}/payment-intent", headers=bearer(buyer))).json()
    event = {"id": event_id or "evt_" + uuid.uuid4().hex, "type": "payment_intent.succeeded",
             "data": {"payment_intent_id": intent["payment_intent_id"],
                      "amount_cents": amount if amount is not None else intent["amount_cents"],
                      "currency": intent["currency"]}}
    body, headers = signed(event)
    return await client.post("/webhooks/payments", content=body, headers=headers), event


async def test_only_admin_creates_products(client):
    user = await register_and_login(client, "plain@example.com")
    r = await client.post("/products", headers=bearer(user),
                          json={"sku": "NOPE-1", "name": "x", "price_cents": 100, "stock": 1})
    assert r.status_code == 403


async def test_order_total_is_computed_server_side_and_stock_reserved(client):
    _, buyer, product = await setup_shop(client)
    r = await place(client, buyer, product, qty=2)
    assert r.status_code == 201
    assert r.json()["total_cents"] == 2 * 1999
    assert (await client.get(f"/products/{product['id']}")).json()["stock"] == 1


async def test_idempotency_key_prevents_duplicate_orders(client):
    _, buyer, product = await setup_shop(client)
    a = await place(client, buyer, product, key="same-key-123")
    b = await place(client, buyer, product, key="same-key-123")
    assert (a.status_code, b.status_code) == (201, 200)
    assert a.json()["id"] == b.json()["id"]
    assert (await client.get(f"/products/{product['id']}")).json()["stock"] == 2


async def test_cannot_oversell(client):
    _, buyer, product = await setup_shop(client)
    assert (await place(client, buyer, product, qty=4)).status_code == 409


async def test_users_cannot_see_each_others_orders(client):
    _, buyer, product = await setup_shop(client)
    order = (await place(client, buyer, product)).json()
    other = await register_and_login(client, "snoop@example.com")
    assert (await client.get(f"/orders/{order['id']}", headers=bearer(other))).status_code == 404


async def test_full_payment_flow_with_outbox_fulfilment(client):
    _, buyer, product = await setup_shop(client)
    order = (await place(client, buyer, product)).json()
    r, _ = await pay(client, buyer, order)
    assert r.json() == {"status": "processed"}
    assert (await client.get(f"/orders/{order['id']}", headers=bearer(buyer))).json()["status"] == "paid"

    assert await relay_once(SessionLocal) == 1
    assert (await client.get(f"/orders/{order['id']}", headers=bearer(buyer))).json()["status"] == "fulfilled"
    assert await relay_once(SessionLocal) == 0  # nothing processed twice


async def test_duplicate_webhook_is_acknowledged_but_not_applied(client):
    _, buyer, product = await setup_shop(client)
    order = (await place(client, buyer, product)).json()
    r1, event = await pay(client, buyer, order)
    body, headers = signed(event)
    r2 = await client.post("/webhooks/payments", content=body, headers=headers)
    assert (r1.json()["status"], r2.json()["status"]) == ("processed", "duplicate")
    async with SessionLocal() as s:
        from sqlalchemy import func, select
        assert await s.scalar(select(func.count()).select_from(OutboxEvent)) == 1


async def test_webhook_with_bad_signature_is_rejected(client):
    body, headers = signed({"id": "evt_x", "type": "payment_intent.succeeded", "data": {}}, secret="wrong")
    assert (await client.post("/webhooks/payments", content=body, headers=headers)).status_code == 400


async def test_replayed_old_webhook_is_rejected(client):
    body, headers = signed({"id": "evt_old", "type": "x", "data": {}}, ts=int(time.time()) - 3600)
    r = await client.post("/webhooks/payments", content=body, headers=headers)
    assert r.status_code == 400 and "replay" in r.json()["detail"]


async def test_amount_mismatch_does_not_mark_paid(client):
    _, buyer, product = await setup_shop(client)
    order = (await place(client, buyer, product)).json()
    r, _ = await pay(client, buyer, order, amount=1)
    assert r.status_code == 400
    assert (await client.get(f"/orders/{order['id']}", headers=bearer(buyer))).json()["status"] == "awaiting_payment"


async def test_cancel_releases_stock_and_paid_order_cannot_be_cancelled(client):
    _, buyer, product = await setup_shop(client)
    order = (await place(client, buyer, product, qty=2)).json()
    assert (await client.post(f"/orders/{order['id']}/cancel", headers=bearer(buyer))).json()["status"] == "cancelled"
    assert (await client.get(f"/products/{product['id']}")).json()["stock"] == 3

    paid = (await place(client, buyer, product)).json()
    await pay(client, buyer, paid)
    assert (await client.post(f"/orders/{paid['id']}/cancel", headers=bearer(buyer))).status_code == 409
