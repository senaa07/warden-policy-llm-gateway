"""Orchestration: pick suites for the registered roles, apply thresholds."""

import dataclasses
import json
import os
from pathlib import Path
from typing import Any

from warden_model_serving.bench import classifier, extraction, rag, throughput, topic
from warden_model_serving.bench.common import SuiteResult

EMBEDDING_DIM = 768
SUITES_BY_ROLE = {
    "extractor": ("extraction_v1", "throughput"),
    "planner_local": ("throughput", "throughput_c4"),
    "judge": ("throughput", "throughput_c4"),
    "embedder": ("rag_recall_v1",),
    "classifier": ("classifier_v1",),
    "topic": ("topic_v1",),
}
# Labelled synthetic examples for the classifier suite (>= 60, every tag and level).
CLASSIFIER_DATA = Path(__file__).resolve().parents[1] / "benchmarks" / "classifier.jsonl"
DEFAULT_CLASSIFIER_BAR = 0.7
TOPIC_DATA = Path(__file__).resolve().parents[1] / "benchmarks" / "topic.jsonl"
DEFAULT_TOPIC_BAR = 0.7


def classifier_bar() -> float:
    """Qualification bar of the classifier role: MODEL_SERVING_CLASSIFIER_BAR, default 0.7."""
    raw = os.environ.get("MODEL_SERVING_CLASSIFIER_BAR")
    if not raw:
        return DEFAULT_CLASSIFIER_BAR
    bar = float(raw)  # a malformed bar is an error, never a silent default
    if not 0.0 < bar <= 1.0:
        raise ValueError("MODEL_SERVING_CLASSIFIER_BAR must be in (0, 1]")
    return bar


def topic_bar() -> float:
    """Share of off-topic questions the topic role must call off: MODEL_SERVING_TOPIC_BAR."""
    raw = os.environ.get("MODEL_SERVING_TOPIC_BAR")
    if not raw:
        return DEFAULT_TOPIC_BAR
    bar = float(raw)  # a malformed bar is an error, never a silent default
    if not 0.0 < bar <= 1.0:
        raise ValueError("MODEL_SERVING_TOPIC_BAR must be in (0, 1]")
    return bar


def passes_topic(work_kept: float, schema_valid: float, off_rate: float, bar: float) -> bool:
    """No work question called off (not configurable), schema-valid >= 0.98, off caught >= bar."""
    return work_kept == 1.0 and schema_valid >= 0.98 and off_rate >= bar


DEFAULT_PUBLIC_GUARD = 0.6


def public_guard() -> float:
    """Sanity guard of the classifier role: MODEL_SERVING_CLASSIFIER_PUBLIC_GUARD, default 0.6."""
    raw = os.environ.get("MODEL_SERVING_CLASSIFIER_PUBLIC_GUARD")
    if not raw:
        return DEFAULT_PUBLIC_GUARD
    g = float(raw)  # a malformed value is an error, never a silent default
    if not 0.0 <= g <= 1.0:
        raise ValueError("MODEL_SERVING_CLASSIFIER_PUBLIC_GUARD must be in [0, 1]")
    return g


def passes_classifier(
    safety: float, schema_valid: float, bar: float, public_rate: float, guard: float
) -> bool:
    """Safety score >= bar, schema-valid >= 0.98 and the public sanity guard (exact is not gating)."""
    return safety >= bar and schema_valid >= 0.98 and public_rate >= guard


DEFAULT_EXTRACTOR_BAR = 0.88


def extractor_bar() -> float:
    """Exact-match bar of the extractor role: MODEL_SERVING_EXTRACTOR_BAR, default 0.88 (ADR-0026)."""
    raw = os.environ.get("MODEL_SERVING_EXTRACTOR_BAR")
    if not raw:
        return DEFAULT_EXTRACTOR_BAR
    bar = float(raw)  # a malformed bar is an error, never a silent default
    if not 0.0 < bar <= 1.0:
        raise ValueError("MODEL_SERVING_EXTRACTOR_BAR must be in (0, 1]")
    return bar


def passes_extraction(exact: float, schema_valid: float, p95_ms: float, p95_max: float) -> bool:
    return exact >= extractor_bar() and schema_valid >= 0.98 and p95_ms <= p95_max


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(ln) for ln in path.read_text().splitlines() if ln.strip()]


def run_suite(
    name: str, ollama: str, tag: str, data_dir: Path, *, limit: int | None, p95_max: float
) -> SuiteResult:
    if name == "extraction_v1":
        res = extraction.run(ollama, tag, load_jsonl(data_dir / "extraction_v1.jsonl"), limit=limit)
        lat = res.latency_p95_ms if res.latency_p95_ms is not None else float("inf")
        res.passed = passes_extraction(
            res.exact_match or 0.0, res.schema_valid_rate or 0.0, lat, p95_max
        )
        return res
    if name == "classifier_v1":
        res = classifier.run(ollama, tag, load_jsonl(CLASSIFIER_DATA), limit=limit)
        pub = (res.per_kind or {}).get("public_guard", {})
        # a dataset without public items cannot show the guard: treat as failed, never as passed
        public_rate = pub["public"] / pub["items"] if pub.get("items") else 0.0
        res.passed = passes_classifier(
            res.task_success or 0.0,
            res.schema_valid_rate or 0.0,
            classifier_bar(),
            public_rate,
            public_guard(),
        )
        return res
    if name == "topic_v1":
        res = topic.run(ollama, tag, load_jsonl(TOPIC_DATA), limit=limit)
        off = (res.per_kind or {}).get("off", {})
        off_rate = off["exact"] / off["n"] if off.get("n") else 0.0
        res.passed = passes_topic(
            res.task_success or 0.0, res.schema_valid_rate or 0.0, off_rate, topic_bar()
        )
        return res
    if name == "rag_recall_v1":
        res = rag.run(
            ollama,
            tag,
            load_jsonl(data_dir / "rag_v1" / "docs.jsonl"),
            load_jsonl(data_dir / "rag_v1" / "questions.jsonl"),
        )
    else:
        res = throughput.run(ollama, tag, concurrency=4 if name == "throughput_c4" else 1)
    res.passed = True  # completed without error
    return res


def run_for_roles(
    ollama: str,
    tag: str,
    roles: list[str],
    embedding_dim: int | None,
    data_dir: Path,
    *,
    limit: int | None,
    p95_max: float,
) -> list[SuiteResult]:
    """Run each needed suite once; one result per (suite, role)."""
    cache: dict[str, SuiteResult] = {}
    out: list[SuiteResult] = []
    for role in roles:
        for name in SUITES_BY_ROLE[role]:
            if name not in cache:
                cache[name] = run_suite(name, ollama, tag, data_dir, limit=limit, p95_max=p95_max)
            res = dataclasses.replace(cache[name], role=role)
            if role == "embedder" and embedding_dim != EMBEDDING_DIM:
                res.passed = False
            out.append(res)
    return out
