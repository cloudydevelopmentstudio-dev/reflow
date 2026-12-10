import uuid
from datetime import UTC, datetime, timedelta

from conftest import bearer, register_and_login
from orders import pay, place, setup_shop
from sqlalchemy import update

from app.db import SessionLocal
from app.models import Order, OutboxEvent
from app.services import outbox
from app.services.outbox import relay_once
from app.services.sweeper import expire_unpaid


async def make_coupon(client, admin, code="LAUNCH20", percent=20, cap=1, **extra):
    r = await client.post("/admin/coupons", headers=bearer(admin),
                          json={"code": code, "percent_off": percent, "max_redemptions": cap, **extra})
    assert r.status_code == 201, r.text
    return r.json()


async def order_with_coupon(client, buyer, product, code, qty=1):
    return await client.post("/orders", headers={**bearer(buyer), "Idempotency-Key": uuid.uuid4().hex},
                             json={"items": [{"product_id": product["id"], "quantity": qty}], "coupon_code": code})


async def test_admin_routes_need_admin(client):
    user = await register_and_login(client, "nobody@example.com")
    assert (await client.get("/admin/reconciliation", headers=bearer(user))).status_code == 403
    assert (await client.get("/admin/reconciliation")).status_code == 401


async def test_coupon_discount_is_applied_server_side(client):
    admin, buyer, product = await setup_shop(client)
    await make_coupon(client, admin, percent=20, cap=5)
    r = await order_with_coupon(client, buyer, product, "launch20", qty=2)
    assert r.status_code == 201, r.text
    body = r.json()
    assert (body["subtotal_cents"], body["discount_cents"], body["total_cents"]) == (3998, 799, 3199)


async def test_coupon_cap_is_enforced(client):
    admin, buyer, product = await setup_shop(client)
    await make_coupon(client, admin, code="ONCE", cap=1)
    assert (await order_with_coupon(client, buyer, product, "ONCE")).status_code == 201
    r = await order_with_coupon(client, buyer, product, "ONCE")
    assert r.status_code == 422 and "fully redeemed" in r.json()["detail"]


async def test_expired_and_unknown_coupons(client):
    admin, buyer, product = await setup_shop(client)
    await make_coupon(client, admin, code="OLD", cap=9, expires_at=(datetime.now(UTC) - timedelta(days=1)).isoformat())
    assert "expired" in (await order_with_coupon(client, buyer, product, "OLD")).json()["detail"]
    assert "unknown" in (await order_with_coupon(client, buyer, product, "NOPE")).json()["detail"]


async def test_cancelling_gives_the_coupon_back(client):
    admin, buyer, product = await setup_shop(client)
    await make_coupon(client, admin, code="BACK", cap=1)
    order = (await order_with_coupon(client, buyer, product, "BACK")).json()
    await client.post(f"/orders/{order['id']}/cancel", headers=bearer(buyer))
    assert (await order_with_coupon(client, buyer, product, "BACK")).status_code == 201


async def test_unpaid_orders_expire_and_release_stock_and_coupon(client):
    admin, buyer, product = await setup_shop(client)
    await make_coupon(client, admin, code="EXP", cap=1)
    order = (await order_with_coupon(client, buyer, product, "EXP", qty=3)).json()
    assert (await client.get(f"/products/{product['id']}")).json()["stock"] == 0

    assert await expire_unpaid(SessionLocal) == 0  # still within the reservation window
    assert await expire_unpaid(SessionLocal, now=datetime.now(UTC) + timedelta(hours=1)) == 1

    assert (await client.get(f"/orders/{order['id']}", headers=bearer(buyer))).json()["status"] == "cancelled"
    assert (await client.get(f"/products/{product['id']}")).json()["stock"] == 3
    assert (await order_with_coupon(client, buyer, product, "EXP")).status_code == 201


async def test_paid_order_is_not_expired(client):
    _, buyer, product = await setup_shop(client)
    order = (await place(client, buyer, product)).json()
    await pay(client, buyer, order)
    assert await expire_unpaid(SessionLocal, now=datetime.now(UTC) + timedelta(hours=1)) == 0


async def test_refund_flow_emits_revocation_event(client):
    admin, buyer, product = await setup_shop(client)
    order = (await place(client, buyer, product)).json()
    await pay(client, buyer, order)
    await relay_once(SessionLocal)  # fulfilled

    url = f"/admin/orders/{order['id']}/refund"
    r = await client.post(url, headers=bearer(admin), json={"reason": "duplicate purchase"})
    assert r.status_code == 200 and r.json()["status"] == "refunded"
    assert await relay_once(SessionLocal) == 1  # order.refunded handled
    again = await client.post(f"/admin/orders/{order['id']}/refund", headers=bearer(admin), json={"reason": "again"})
    assert again.status_code == 409


async def test_unpaid_order_cannot_be_refunded(client):
    admin, buyer, product = await setup_shop(client)
    order = (await place(client, buyer, product)).json()
    r = await client.post(f"/admin/orders/{order['id']}/refund", headers=bearer(admin), json={"reason": "test"})
    assert r.status_code == 409


async def test_failing_handler_goes_to_dead_letter_and_can_be_retried(client, monkeypatch):
    admin, buyer, product = await setup_shop(client)
    order = (await place(client, buyer, product)).json()
    await pay(client, buyer, order)

    async def broken(session, payload):
        raise RuntimeError("downstream unavailable")

    monkeypatch.setitem(outbox.HANDLERS, "order.paid", broken)
    for _ in range(5):
        await relay_once(SessionLocal)
        async with SessionLocal() as s:  # skip the backoff wait
            await s.execute(update(OutboxEvent).values(next_attempt_at=datetime.now(UTC) - timedelta(seconds=1)))
            await s.commit()

    dead = (await client.get("/admin/outbox/dead", headers=bearer(admin))).json()
    assert len(dead) == 1 and dead[0]["attempts"] == 5 and "downstream unavailable" in dead[0]["last_error"]
    recon = (await client.get("/admin/reconciliation", headers=bearer(admin))).json()
    assert recon["dead_letters"] == 1 and recon["healthy"] is False

    monkeypatch.setitem(outbox.HANDLERS, "order.paid", outbox.fulfil_order)
    assert (await client.post(f"/admin/outbox/{dead[0]['id']}/retry", headers=bearer(admin))).status_code == 200
    assert await relay_once(SessionLocal) == 1
    assert (await client.get(f"/orders/{order['id']}", headers=bearer(buyer))).json()["status"] == "fulfilled"


async def test_reconciliation_flags_paid_order_without_payment_evidence(client):
    admin, buyer, product = await setup_shop(client)
    order = (await place(client, buyer, product)).json()
    await pay(client, buyer, order)
    recon = (await client.get("/admin/reconciliation", headers=bearer(admin))).json()
    assert recon["healthy"] is True and recon["revenue_cents"] == {"EUR": 1999}

    async with SessionLocal() as s:  # simulate a status changed outside the payment flow
        await s.execute(update(Order).where(Order.id == order["id"]).values(payment_event_id=None))
        await s.commit()
    recon = (await client.get("/admin/reconciliation", headers=bearer(admin))).json()
    assert recon["paid_without_payment_event"] == [order["id"]] and recon["healthy"] is False


async def test_metrics_endpoint(client):
    await client.get("/healthz")
    text = (await client.get("/metrics")).text
    assert 'http_requests_total{method="GET",route="/healthz",status="200"} 1' in text
    assert "outbox_pending 0" in text
