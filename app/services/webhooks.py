"""Webhook signatures in the same format Stripe uses, so a real provider can be dropped in.
"""
import hashlib
import hmac
import time


class InvalidSignature(Exception):
    pass


def sign(payload: bytes, secret: str, timestamp: int | None = None) -> str:
    """Stripe-style header: t=<unix>,v1=<hex hmac-sha256 of "t.payload">."""
    t = int(time.time()) if timestamp is None else timestamp
    mac = hmac.new(secret.encode(), f"{t}.".encode() + payload, hashlib.sha256).hexdigest()
    return f"t={t},v1={mac}"


def verify(payload: bytes, header: str | None, secret: str, tolerance_s: int, now: int | None = None) -> None:
    if not header:
        raise InvalidSignature("missing signature header")
    try:
        parts = dict(p.split("=", 1) for p in header.split(","))
        t = int(parts["t"])
        given = parts["v1"]
    except (KeyError, ValueError) as e:
        raise InvalidSignature("malformed signature header") from e
    if abs((now or int(time.time())) - t) > tolerance_s:
        raise InvalidSignature("timestamp outside tolerance (possible replay)")
    if not given.isascii():  # compare_digest raises on non-ASCII str; found by fuzzing
        raise InvalidSignature("signature mismatch")
    expected = hmac.new(secret.encode(), f"{t}.".encode() + payload, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, given):
        raise InvalidSignature("signature mismatch")
