import time
from dataclasses import dataclass, field


@dataclass
class _Bucket:
    tokens: float
    updated: float = field(default_factory=time.monotonic)


class TokenBucket:
    """In-process token bucket keyed by client. Swap for a Redis-backed implementation
    when running more than one instance; the interface stays the same."""

    def __init__(self, rate_per_min: int, burst: int | None = None):
        self.rate = rate_per_min / 60.0
        self.capacity = float(burst or rate_per_min)
        self._buckets: dict[str, _Bucket] = {}

    def allow(self, key: str) -> tuple[bool, float]:
        now = time.monotonic()
        b = self._buckets.setdefault(key, _Bucket(self.capacity, now))
        b.tokens = min(self.capacity, b.tokens + (now - b.updated) * self.rate)
        b.updated = now
        if b.tokens >= 1:
            b.tokens -= 1
            return True, 0.0
        return False, (1 - b.tokens) / self.rate

    def reset(self) -> None:
        self._buckets.clear()
