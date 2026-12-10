"""Back-office endpoints: coupons, refunds, dead-letter inspection and replay, reconciliation.
"""
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from app.config import get_settings
from app.deps import Session, require_admin
from app.models import AuditLog, Coupon, Order, OrderStatus, OutboxEvent
from app.schemas import CouponIn, CouponOut, OrderOut, OutboxOut, ReconciliationOut, RefundIn
from app.services.lifecycle import IllegalTransition, transition
from app.services.outbox import enqueue

router = APIRouter(prefix="/admin", tags=["admin"], dependencies=[Depends(require_admin)])


@router.post("/coupons", response_model=CouponOut, status_code=status.HTTP_201_CREATED)
async def create_coupon(body: CouponIn, session: Session, admin=Depends(require_admin)):
    coupon = Coupon(**body.model_dump())
    session.add(coupon)
    try:
        await session.flush()
    except IntegrityError:
        await session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "coupon code exists") from None
    session.add(AuditLog(actor_id=admin.id, action="coupon.create", target=coupon.code))
    await session.commit()
    return coupon


@router.post("/orders/{order_id}/refund", response_model=OrderOut)
async def refund_order(order_id: str, body: RefundIn, session: Session, admin=Depends(require_admin)):
    """Refunds a paid or fulfilled order and queues revocation of what was delivered."""
    order = await session.get(Order, order_id, with_for_update=True)
    if order is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "order not found")
    try:
        transition(order, OrderStatus.refunded)
    except IllegalTransition as e:
        raise HTTPException(status.HTTP_409_CONFLICT, str(e)) from None
    order.refund_reason = body.reason
    # With a real provider this is where the refund call goes; the event makes delivery revocation reliable.
    enqueue(session, "order.refunded", {"order_id": order.id, "amount_cents": order.total_cents})
    session.add(AuditLog(actor_id=admin.id, action="order.refund", target=order.id))
    await session.commit()
    return order


@router.get("/outbox/dead", response_model=list[OutboxOut])
async def dead_letters(session: Session):
    rows = await session.scalars(select(OutboxEvent).where(OutboxEvent.dead.is_(True))
                                 .order_by(OutboxEvent.created_at).limit(100))
    return rows.all()


@router.post("/outbox/{event_id}/retry", response_model=OutboxOut)
async def retry_dead_letter(event_id: str, session: Session, admin=Depends(require_admin)):
    """Puts a dead event back in the queue once the downstream problem is fixed."""
    ev = await session.get(OutboxEvent, event_id, with_for_update=True)
    if ev is None or not ev.dead:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no dead letter with that id")
    ev.dead, ev.attempts, ev.next_attempt_at = False, 0, datetime.now(UTC)
    session.add(AuditLog(actor_id=admin.id, action="outbox.retry", target=ev.id))
    await session.commit()
    return ev


@router.get("/reconciliation", response_model=ReconciliationOut)
async def reconciliation(session: Session):
    """Cross-checks order state against payment evidence. Anything listed here needs a human."""
    by_status = dict((await session.execute(select(Order.status, func.count()).group_by(Order.status))).all())
    revenue = dict((await session.execute(
        select(Order.currency, func.sum(Order.total_cents))
        .where(Order.status.in_([OrderStatus.paid, OrderStatus.fulfilled])).group_by(Order.currency))).all())
    paid_no_event = (await session.scalars(
        select(Order.id).where(Order.status.in_([OrderStatus.paid, OrderStatus.fulfilled]),
                               Order.payment_event_id.is_(None)))).all()
    cutoff = datetime.now(UTC) - timedelta(seconds=get_settings().reservation_ttl_s * 2)
    overdue = (await session.scalars(select(Order.id).where(Order.status == OrderStatus.awaiting_payment,
                                                            Order.created_at < cutoff))).all()
    dead = await session.scalar(select(func.count()).select_from(OutboxEvent).where(OutboxEvent.dead.is_(True)))
    return ReconciliationOut(
        orders_by_status={str(k): v for k, v in by_status.items()},
        revenue_cents={k: int(v) for k, v in revenue.items()},
        paid_without_payment_event=list(paid_no_event), overdue_unpaid=list(overdue), dead_letters=dead or 0,
        healthy=not paid_no_event and not overdue and not dead)
