import datetime
import json
import re
import time
from decimal import Decimal, InvalidOperation
from typing import Any

import httpx
import jsonschema

from warden_model_serving.bench.common import SuiteResult, loaded_memory_mb, p95
from warden_model_serving.bench.extract_prompt import messages

_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_MIDNIGHT = re.compile(r"(\d{4}-\d{2}-\d{2})[T ]00:00(?::00(?:\.0+)?)?(?:Z|[+-]00:?00)?")


def coerce(kind: str, value: dict[str, Any]) -> dict[str, Any]:
    """Strict typed coercion. Raises ValueError when the value is not in an accepted form."""
    if kind == "email_address":
        return {"email": str(value["email"]).strip().lower()}
    if kind == "date":
        raw = str(value["date"]).strip()
        m = _DATE.fullmatch(raw) or _MIDNIGHT.fullmatch(raw)
        if not m:
            raise ValueError(f"bad date {raw!r}")
        iso = raw[:10]
        datetime.date.fromisoformat(iso)
        return {"date": iso}
    if kind == "amount":
        try:
            d = Decimal(str(value["value"]).strip())
        except InvalidOperation as e:
            raise ValueError("bad amount") from e
        if not d.is_finite():
            raise ValueError("bad amount")
        return {"value": f"{d:.2f}", "currency": str(value["currency"]).strip().upper()}
    return {k: str(v).strip() for k, v in value.items()}


def score(item: dict[str, Any], content: str) -> tuple[bool, bool]:
    """-> (schema_valid, exact_match). Invalid JSON or schema violation is a miss on both;
    a value that fails strict coercion is a miss but stays schema-valid."""
    try:
        parsed = json.loads(content)
        jsonschema.validate(parsed, item["schema"])
    except (ValueError, jsonschema.ValidationError):
        return False, False
    try:
        return True, coerce(item["kind"], parsed) == coerce(item["kind"], item["expected"])
    except (KeyError, TypeError, ValueError):
        return True, False


def run(
    ollama_url: str, tag: str, items: list[dict[str, Any]], *, limit: int | None = None
) -> SuiteResult:
    chosen = items[:limit] if limit else items
    valid = exact = 0
    kinds: dict[str, list[int]] = {}
    lat_ms: list[float] = []
    tokens = 0
    eval_ns = 0
    with httpx.Client(timeout=httpx.Timeout(300, connect=5)) as c:

        def call(it: dict[str, Any]) -> httpx.Response:
            r = c.post(
                f"{ollama_url}/api/chat",
                json={
                    "model": tag,
                    "messages": messages(it),
                    "format": it["schema"],
                    "options": {"temperature": 0, "seed": 0},
                    "stream": False,
                    "think": False,  # as served
                },
            )
            r.raise_for_status()
            return r

        if chosen:
            call(chosen[0])  # warm-up (model load), not scored or timed
        for it in chosen:
            t0 = time.perf_counter()
            r = call(it)
            lat_ms.append((time.perf_counter() - t0) * 1000)
            body = r.json()
            v, e = score(it, (body.get("message") or {}).get("content", ""))
            valid += v
            exact += e
            k = kinds.setdefault(it["kind"], [0, 0])
            k[0] += e
            k[1] += 1
            tokens += int(body.get("eval_count") or 0)
            eval_ns += int(body.get("eval_duration") or 0)
    n = len(chosen)
    return SuiteResult(
        suite="extraction_v1",
        per_kind={k: {"exact": a, "n": b} for k, (a, b) in sorted(kinds.items())},
        exact_match=exact / n if n else 0.0,
        schema_valid_rate=valid / n if n else 0.0,
        tokens_per_sec=tokens / (eval_ns / 1e9) if eval_ns else None,
        latency_p95_ms=p95(lat_ms),
        peak_memory_mb=loaded_memory_mb(ollama_url, tag),
    )
