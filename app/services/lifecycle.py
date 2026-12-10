"""Order state machine. Every status change in the codebase goes through transition().
"""
from app.models import OrderStatus as S

# The only legal transitions. Anything else is a bug or an attack, never a silent update.
TRANSITIONS: dict[S, set[S]] = {
    S.awaiting_payment: {S.paid, S.cancelled},
    S.paid: {S.fulfilled, S.refunded},
    S.fulfilled: {S.refunded},
    S.cancelled: set(),
    S.refunded: set(),
}


class IllegalTransition(Exception):
    def __init__(self, current: S, target: S):
        super().__init__(f"cannot move order from {current} to {target}")
        self.current, self.target = current, target


def transition(order, target: S) -> None:
    if target not in TRANSITIONS[order.status]:
        raise IllegalTransition(order.status, target)
    order.status = target
