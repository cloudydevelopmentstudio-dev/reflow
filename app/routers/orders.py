"""Customer order endpoints: create, list, read, start payment, cancel.

All order lookups go through _own_order, which is the single place where ownership is checked.
"""
import secrets
from typing import Annotated

from fastapi import APIRouter, Header, HTTPException, Response, status
from sqlalchemy import select

from app.deps import CurrentUser, Session
from app.models import Order, OrderItem, OrderStatus, Product
from app.schemas import OrderIn, OrderOut, PaymentIntentOut
from app.services import coupons
from app.services.lifecycle import IllegalTransition, transition
from app.services.sweeper import release_reservation

router = APIRouter(prefix="/orders", tags=["orders"])
IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=8, max_length=128)]


async def _own_order(session: Session, user, order_id: str, lock: bool = False) -> Order:
    order = await session.get(Order, order_id, with_for_update=lock)
    if order is None or order.user_id != user.id:  # 404, not 403: don't reveal other users' orders
        raise HTTPException(status.HTTP_404_NOT_FOUND, "order not found")
    return order


@router.post("", response_model=OrderOut, status_code=status.HTTP_201_CREATED)
async def create_order(body: OrderIn, user: CurrentUser, session: Session, response: Response,
                       idempotency_key: IdempotencyKey):
    """Creates an order and reserves its stock in one transaction.

    A repeated Idempotency-Key returns the order created the first time (200 instead of 201),
    so a client that times out and retries never buys twice.
    """
    existing = await session.scalar(select(Order).where(Order.user_id == user.id,
                                                        Order.idempotency_key == idempotency_key))
    if existing:
        response.status_code = status.HTTP_200_OK  # retry of a request we already handled
        return existing

    # Merge duplicate lines first: [{A,1},{A,1}] must be checked against stock as {A,2}.
    quantities: dict[str, int] = {}
    for line in body.items:
        quantities[line.product_id] = quantities.get(line.product_id, 0) + line.quantity
    products = {p.id: p for p in (await session.scalars(
        select(Product).where(Product.id.in_(quantities)).with_for_update())).all()}
    if len(products) != len(quantities):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "unknown product in order")
    if len({p.currency for p in products.values()}) > 1:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "mixed currencies in one order")

    order = Order(user_id=user.id, idempotency_key=idempotency_key, total_cents=0, subtotal_cents=0, discount_cents=0,
                  currency=next(iter(products.values())).currency)
    for pid, qty in quantities.items():
        p = products[pid]
        if p.stock < qty:
            raise HTTPException(status.HTTP_409_CONFLICT, f"insufficient stock for {p.sku}")
        p.stock -= qty  # version column makes a concurrent update fail instead of overselling
        order.items.append(OrderItem(product_id=pid, quantity=qty, unit_price_cents=p.price_cents))
        order.subtotal_cents += qty * p.price_cents  # prices always come from the server, never the client
    if body.coupon_code:
        try:
            order.discount_cents = await coupons.redeem(session, body.coupon_code, order.subtotal_cents)
        except coupons.CouponError as e:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from None
        order.coupon_code = body.coupon_code.upper()
    order.total_cents = order.subtotal_cents - order.discount_cents
    session.add(order)
    await session.commit()
    return order


@router.get("", response_model=list[OrderOut])
async def list_orders(user: CurrentUser, session: Session):
    rows = await session.scalars(select(Order).where(Order.user_id == user.id)
                                 .order_by(Order.created_at.desc()).limit(100))
    return rows.all()


@router.get("/{order_id}", response_model=OrderOut)
async def get_order(order_id: str, user: CurrentUser, session: Session):
    return await _own_order(session, user, order_id)


@router.post("/{order_id}/payment-intent", response_model=PaymentIntentOut)
async def create_payment_intent(order_id: str, user: CurrentUser, session: Session):
    """Starts payment. Calling it twice returns the same intent instead of creating a second charge."""
    order = await _own_order(session, user, order_id, lock=True)
    if order.status != OrderStatus.awaiting_payment:
        raise HTTPException(status.HTTP_409_CONFLICT, f"order is {order.status}")
    if order.payment_intent_id is None:
        # With a real provider this is the call to Stripe's PaymentIntents API.
        order.payment_intent_id = "pi_" + secrets.token_hex(12)
        await session.commit()
    return PaymentIntentOut(payment_intent_id=order.payment_intent_id, amount_cents=order.total_cents,
                            currency=order.currency)


@router.post("/{order_id}/cancel", response_model=OrderOut)
async def cancel_order(order_id: str, user: CurrentUser, session: Session):
    """Customer cancellation. Only possible before payment; the state machine refuses it afterwards."""
    order = await _own_order(session, user, order_id, lock=True)
    try:
        transition(order, OrderStatus.cancelled)
    except IllegalTransition as e:
        raise HTTPException(status.HTTP_409_CONFLICT, str(e)) from None
    await release_reservation(session, order)  # stock and coupon redemption go back
    await session.commit()
    return order
