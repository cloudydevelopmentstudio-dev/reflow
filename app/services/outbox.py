"""Transactional outbox.

State changes write an event row in the same transaction; this relay picks events up afterwards
and runs their handler. Handlers must be idempotent because an event can be delivered more than once.
"""
import logging
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import get_settings
from app.models import Order, OrderStatus, OutboxEvent
from app.services.lifecycle import transition

log = logging.getLogger("reflow.outbox")
Handler = Callable[[AsyncSession, dict], Awaitable[None]]


def enqueue(session: AsyncSession, topic: str, payload: dict) -> None:
    """Call inside the same transaction as the state change."""
    session.add(OutboxEvent(topic=topic, payload=payload))


async def fulfil_order(session: AsyncSession, payload: dict) -> None:
    order = await session.get(Order, payload["order_id"], with_for_update=True)
    if order is None or order.status != OrderStatus.paid:
        return  # already fulfilled or no longer eligible: handlers are idempotent
    # Delivery to the downstream system would happen here.
    transition(order, OrderStatus.fulfilled)


async def revoke_delivery(session: AsyncSession, payload: dict) -> None:
    # A refunded digital good is revoked downstream (licence disabled, access removed).
    log.info("revoking delivery for order %s", payload["order_id"])


HANDLERS: dict[str, Handler] = {"order.paid": fulfil_order, "order.refunded": revoke_delivery}


def backoff(attempt: int) -> timedelta:
    return timedelta(seconds=min(2 ** attempt, 300))


async def relay_once(sessionmaker: async_sessionmaker, batch: int = 50) -> int:
    """Process due events. Each event is handled in its own transaction, so one failure
    never blocks or rolls back the others. Returns how many events were handled."""
    now = datetime.now(UTC)
    async with sessionmaker() as s:
        ids = (await s.scalars(
            select(OutboxEvent.id).where(OutboxEvent.processed_at.is_(None), OutboxEvent.dead.is_(False),
                                         OutboxEvent.next_attempt_at <= now)
            .order_by(OutboxEvent.created_at).limit(batch))).all()
    done = 0
    for event_id in ids:
        async with sessionmaker() as s, s.begin():
            ev = await s.get(OutboxEvent, event_id, with_for_update=True)
            if ev is None or ev.processed_at is not None:
                continue
            try:
                async with s.begin_nested():
                    await HANDLERS[ev.topic](s, ev.payload)
                ev.processed_at = datetime.now(UTC)
                done += 1
            except Exception as e:  # noqa: BLE001 - any handler failure is retried
                ev.attempts += 1
                ev.last_error = repr(e)[:500]
                if ev.attempts >= get_settings().outbox_max_attempts:
                    ev.dead = True
                    log.error("outbox event %s moved to dead letter: %s", ev.id, ev.last_error)
                else:
                    ev.next_attempt_at = datetime.now(UTC) + backoff(ev.attempts)
    return done
