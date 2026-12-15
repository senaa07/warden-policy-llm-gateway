from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram

_BUCKETS = (0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120)


class Metrics:
    """Per-app registry. Labels are registry ids / fixed endpoints only, never request text."""

    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        r = self.registry
        self.requests = Counter(
            "warden_model_requests_total", "requests", ["model", "endpoint", "code"], registry=r
        )
        self.seconds = Histogram(
            "warden_model_request_seconds",
            "latency",
            ["model", "endpoint"],
            buckets=_BUCKETS,
            registry=r,
        )
        self.queue_wait = Histogram(
            "warden_model_queue_wait_seconds", "queue wait", ["model"], buckets=_BUCKETS, registry=r
        )
        self.active = Gauge("warden_model_active_requests", "active", ["model"], registry=r)
        self.queue_depth = Gauge("warden_model_queue_depth", "queued", ["model"], registry=r)
        self.tps = Histogram(
            "warden_model_completion_tokens_per_second",
            "tokens/s",
            ["model"],
            buckets=(1, 2, 5, 10, 20, 40, 80, 160, 320),
            registry=r,
        )
        self.loaded = Gauge("warden_model_loaded", "1 if loaded", ["model"], registry=r)
        self.memory = Gauge("warden_model_memory_bytes", "loaded size", ["model"], registry=r)
