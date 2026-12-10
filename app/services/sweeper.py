"""Expires orders that were never paid, so reserved stock and coupon redemptions don't leak."""
import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import get_settings
from app.models import AuditLog, Order, OrderStatus, Product
from app.services import coupons
from app.services.lifecycle import transition

log = logging.getLogger("reflow.sweeper")


async def release_reservation(session: AsyncSession, order: Order) -> None:
    for item in order.items:
        product = await session.get(Product, item.product_id, with_for_update=True)
        product.stock += item.quantity
    await coupons.release(session, order.coupon_code)


async def expire_unpaid(sessionmaker: async_sessionmaker, now: datetime | None = None) -> int:
    cutoff = (now or datetime.now(UTC)) - timedelta(seconds=get_settings().reservation_ttl_s)
    async with sessionmaker() as s:
        ids = (await s.scalars(select(Order.id).where(Order.status == OrderStatus.awaiting_payment,
                                                      Order.created_at < cutoff).limit(200))).all()
    expired = 0
    for order_id in ids:
        async with sessionmaker() as s, s.begin():
            order = await s.get(Order, order_id, with_for_update=True)
            if order is None or order.status != OrderStatus.awaiting_payment:
                continue  # paid or cancelled in the meantime
            transition(order, OrderStatus.cancelled)
            await release_reservation(s, order)
            s.add(AuditLog(action="order.expired", target=order.id))
            expired += 1
    if expired:
        log.info("expired %d unpaid orders", expired)
    return expired
