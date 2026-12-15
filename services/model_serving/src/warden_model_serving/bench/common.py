import math
from dataclasses import dataclass

import httpx

from warden_model_serving.tags import normalize_tag


@dataclass
class SuiteResult:
    suite: str
    role: str = ""
    exact_match: float | None = None
    schema_valid_rate: float | None = None
    task_success: float | None = None
    recall_at_5: float | None = None
    ttft_p95_ms: float | None = None
    tokens_per_sec: float | None = None
    latency_p95_ms: float | None = None
    peak_memory_mb: int | None = None
    passed: bool = False
    per_kind: dict[str, dict[str, int]] | None = None  # extraction only; not stored in the DB


def p95(values: list[float]) -> float | None:
    """Nearest-rank 95th percentile."""
    if not values:
        return None
    s = sorted(values)
    return s[max(0, math.ceil(0.95 * len(s)) - 1)]


def loaded_memory_mb(ollama_url: str, tag: str) -> int | None:
    """Resident size of the model, from /api/ps (None if it is not loaded)."""
    r = httpx.get(f"{ollama_url}/api/ps", timeout=10)
    r.raise_for_status()
    for m in r.json().get("models", []):
        if normalize_tag(m.get("name") or m.get("model", "")) == tag:
            return int(m["size"]) // (1024 * 1024)
    return None
