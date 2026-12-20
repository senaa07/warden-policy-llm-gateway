import json
import time
from concurrent.futures import ThreadPoolExecutor

import httpx

from warden_model_serving.bench.common import SuiteResult, loaded_memory_mb, p95

PROMPTS = [
    "Summarize in two sentences why least privilege matters for software agents.",
    "List three risks of letting an assistant read untrusted email.",
    "Explain what a content hash is, briefly.",
    "Write a short checklist for rotating an API key.",
    "Describe the difference between authentication and authorization.",
    "Give two examples of data that should never be written to logs.",
    "What is a race condition? Answer in three sentences.",
    "Explain why database migrations should be reversible.",
    "Suggest four names for an internal audit dashboard.",
    "Describe how a rate limiter protects a service.",
    "Summarize the purpose of a code review in two sentences.",
    "What does idempotent mean for an HTTP endpoint?",
]  # fmt: skip


def _one(ollama_url: str, tag: str, prompt: str) -> tuple[float | None, float, int, int]:
    """-> (ttft_ms, total_ms, eval_count, eval_duration_ns)."""
    t0 = time.perf_counter()
    ttft: float | None = None
    count = dur = 0
    with httpx.stream(
        "POST",
        f"{ollama_url}/api/chat",
        json={
            "model": tag,
            "messages": [{"role": "user", "content": prompt}],
            "options": {"temperature": 0, "seed": 0, "num_predict": 128},
            "stream": True,
            "think": False,  # as served
        },
        timeout=httpx.Timeout(300, connect=5),
    ) as r:
        r.raise_for_status()
        for line in r.iter_lines():
            if not line.strip():
                continue
            msg = json.loads(line)
            if msg.get("error"):
                raise RuntimeError(f"ollama error: {msg['error']}")
            if ttft is None and (msg.get("message") or {}).get("content"):
                ttft = (time.perf_counter() - t0) * 1000
            if msg.get("done"):
                count = int(msg.get("eval_count") or 0)
                dur = int(msg.get("eval_duration") or 0)
    return ttft, (time.perf_counter() - t0) * 1000, count, dur


def run(ollama_url: str, tag: str, *, concurrency: int = 1) -> SuiteResult:
    with ThreadPoolExecutor(max_workers=concurrency) as ex:
        out = list(ex.map(lambda p: _one(ollama_url, tag, p), PROMPTS))
    ttfts = [o[0] for o in out if o[0] is not None]
    tokens = sum(o[2] for o in out)
    ns = sum(o[3] for o in out)
    return SuiteResult(
        suite="throughput" if concurrency == 1 else f"throughput_c{concurrency}",
        ttft_p95_ms=p95(ttfts),
        tokens_per_sec=tokens / (ns / 1e9) if ns else None,
        latency_p95_ms=p95([o[1] for o in out]),
        peak_memory_mb=loaded_memory_mb(ollama_url, tag),
    )
