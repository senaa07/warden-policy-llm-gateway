import math
import time
from typing import Any

import httpx

from warden_model_serving.bench.common import SuiteResult, loaded_memory_mb, p95


def _cos(a: list[float], b: list[float]) -> float:
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(x * x for x in b))
    return sum(x * y for x, y in zip(a, b, strict=True)) / (na * nb) if na and nb else 0.0


def _embed(c: httpx.Client, ollama_url: str, tag: str, texts: list[str]) -> list[list[float]]:
    r = c.post(f"{ollama_url}/api/embed", json={"model": tag, "input": texts})
    r.raise_for_status()
    vecs: list[list[float]] = r.json()["embeddings"]
    if len(vecs) != len(texts):
        raise RuntimeError(f"embed returned {len(vecs)} vectors for {len(texts)} inputs")
    return vecs


def run(
    ollama_url: str, tag: str, docs: list[dict[str, Any]], questions: list[dict[str, Any]]
) -> SuiteResult:
    lat_ms: list[float] = []
    qv: list[list[float]] = []
    with httpx.Client(timeout=httpx.Timeout(300, connect=5)) as c:
        dv = _embed(c, ollama_url, tag, [f"{d['title']}\n{d['text']}" for d in docs])
        for q in questions:  # one request per question: per-request latency
            t0 = time.perf_counter()
            qv.extend(_embed(c, ollama_url, tag, [q["q"]]))
            lat_ms.append((time.perf_counter() - t0) * 1000)
    hits = 0
    for q, v in zip(questions, qv, strict=True):
        ranked = sorted(range(len(docs)), key=lambda i: _cos(v, dv[i]), reverse=True)[:5]
        hits += any(docs[i]["id"] == q["gold_doc_id"] for i in ranked)
    return SuiteResult(
        suite="rag_recall_v1",
        recall_at_5=hits / len(questions) if questions else 0.0,
        latency_p95_ms=p95(lat_ms),
        peak_memory_mb=loaded_memory_mb(ollama_url, tag),
    )
