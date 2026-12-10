"""Payment provider webhooks.

Order of checks matters: signature on the raw bytes first, then de-duplication by event id,
then business validation. Nothing is parsed or trusted before the signature is verified.
"""
import json
import logging

from fastapi import APIRouter, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.config import get_settings
from app.deps import Session
from app.models import Order, OrderStatus, ProcessedWebhook
from app.services import webhooks
from app.services.lifecycle import IllegalTransition, transition
from app.services.outbox import enqueue

router = APIRouter(prefix="/webhooks", tags=["webhooks"])
log = logging.getLogger("reflow.webhooks")


@router.post("/payments")
async def payment_webhook(request: Request, session: Session):
    s = get_settings()
    raw = await request.body()  # verify the exact bytes, before any parsing
    try:
        webhooks.verify(raw, request.headers.get("Signature"), s.webhook_secret, s.webhook_tolerance_s)
    except webhooks.InvalidSignature as e:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(e)) from None
    event = json.loads(raw)

    session.add(ProcessedWebhook(event_id=event["id"]))
    try:
        await session.flush()
    except IntegrityError:
        await session.rollback()
        return {"status": "duplicate"}  # provider retry: acknowledge, apply nothing

    if event["type"] == "payment_intent.succeeded":
        data = event["data"]
        order = await session.scalar(select(Order).where(Order.payment_intent_id == data["payment_intent_id"])
                                     .with_for_update())
        if order is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown payment intent")
        if (data["amount_cents"], data["currency"]) != (order.total_cents, order.currency):
            log.error("amount mismatch on order %s", order.id)
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "amount mismatch")
        try:
            transition(order, OrderStatus.paid)
            order.payment_event_id = event["id"]
        except IllegalTransition as e:
            raise HTTPException(status.HTTP_409_CONFLICT, str(e)) from None
        enqueue(session, "order.paid", {"order_id": order.id})  # same transaction as the state change
    await session.commit()
    return {"status": "processed"}
