from datetime import UTC, datetime

from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Coupon


class CouponError(Exception):
    pass


def _aware(dt: datetime | None) -> datetime | None:
    return dt.replace(tzinfo=UTC) if dt and dt.tzinfo is None else dt


async def redeem(session: AsyncSession, code: str, subtotal_cents: int) -> int:
    """Claims one redemption and returns the discount in cents. The UPDATE only matches while
    redeemed < max_redemptions, so the cap holds under concurrency without a table lock."""
    coupon = await session.get(Coupon, code.upper())
    if coupon is None:
        raise CouponError("unknown coupon")
    if coupon.expires_at and _aware(coupon.expires_at) < datetime.now(UTC):
        raise CouponError("coupon expired")
    claimed = await session.execute(
        update(Coupon).where(Coupon.code == coupon.code, Coupon.redeemed < Coupon.max_redemptions)
        .values(redeemed=Coupon.redeemed + 1).execution_options(synchronize_session=False))
    if claimed.rowcount != 1:
        raise CouponError("coupon fully redeemed")
    return subtotal_cents * coupon.percent_off // 100  # rounds the discount down, never the price


async def release(session: AsyncSession, code: str | None) -> None:
    """Gives a redemption back when an unpaid order is cancelled or expires."""
    if code:
        await session.execute(update(Coupon).where(Coupon.code == code, Coupon.redeemed > 0)
                              .values(redeemed=Coupon.redeemed - 1).execution_options(synchronize_session=False))
