import pytest

from app.models import OrderStatus
from app.services import webhooks
from app.services.lifecycle import IllegalTransition, transition
from app.services.throttle import TokenBucket


class _O:
    def __init__(self, status):
        self.status = status


@pytest.mark.parametrize(("start", "target"), [
    (OrderStatus.awaiting_payment, OrderStatus.fulfilled),
    (OrderStatus.cancelled, OrderStatus.paid),
    (OrderStatus.refunded, OrderStatus.paid),
    (OrderStatus.fulfilled, OrderStatus.awaiting_payment),
])
def test_illegal_transitions(start, target):
    with pytest.raises(IllegalTransition):
        transition(_O(start), target)


def test_legal_path():
    o = _O(OrderStatus.awaiting_payment)
    for s in (OrderStatus.paid, OrderStatus.fulfilled, OrderStatus.refunded):
        transition(o, s)
    assert o.status == OrderStatus.refunded


def test_signature_roundtrip_and_tamper():
    body = b'{"id":"evt_1"}'
    header = webhooks.sign(body, "s", timestamp=1000)
    webhooks.verify(body, header, "s", 300, now=1100)
    with pytest.raises(webhooks.InvalidSignature):
        webhooks.verify(body + b" ", header, "s", 300, now=1100)
    with pytest.raises(webhooks.InvalidSignature):
        webhooks.verify(body, "garbage", "s", 300, now=1100)


def test_token_bucket_blocks_after_burst():
    tb = TokenBucket(rate_per_min=2)
    assert [tb.allow("ip")[0] for _ in range(3)] == [True, True, False]
    assert tb.allow("other-ip")[0] is True
