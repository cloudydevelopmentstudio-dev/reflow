"""Prometheus text-format metrics without extra dependencies."""
from collections import defaultdict

BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5)


class Metrics:
    def __init__(self) -> None:
        self.requests: dict[tuple[str, str, int], int] = defaultdict(int)
        self.latency: dict[tuple[str, str], list[int]] = defaultdict(lambda: [0] * (len(BUCKETS) + 1))
        self.latency_sum: dict[tuple[str, str], float] = defaultdict(float)

    def observe(self, method: str, route: str, status: int, seconds: float) -> None:
        self.requests[(method, route, status)] += 1
        buckets = self.latency[(method, route)]
        for i, bound in enumerate(BUCKETS):
            if seconds <= bound:
                buckets[i] += 1
        buckets[-1] += 1
        self.latency_sum[(method, route)] += seconds

    def render(self, gauges: dict[str, float]) -> str:
        out = ["# TYPE http_requests_total counter"]
        for (m, r, s), n in sorted(self.requests.items()):
            out.append(f'http_requests_total{{method="{m}",route="{r}",status="{s}"}} {n}')
        out.append("# TYPE http_request_duration_seconds histogram")
        for (m, r), b in sorted(self.latency.items()):
            labels = f'method="{m}",route="{r}"'
            for bound, n in zip(BUCKETS, b, strict=False):
                out.append(f'http_request_duration_seconds_bucket{{{labels},le="{bound}"}} {n}')
            out.append(f'http_request_duration_seconds_bucket{{{labels},le="+Inf"}} {b[-1]}')
            out.append(f"http_request_duration_seconds_sum{{{labels}}} {self.latency_sum[(m, r)]:.6f}")
            out.append(f"http_request_duration_seconds_count{{{labels}}} {b[-1]}")
        for name, value in gauges.items():
            out += [f"# TYPE {name} gauge", f"{name} {value}"]
        return "\n".join(out) + "\n"
