"""One chat-completion call to the LLM gateway (the only HTTP the planner path makes)."""

from typing import Any

import httpx
from warden_common.errors import WardenError

Transport = httpx.AsyncBaseTransport


async def complete(
    base_url: str,
    key: str,
    model: str,
    messages: list[dict[str, str]],
    metadata: dict[str, Any],
    transport: Transport | None = None,
    timeout: float = 120,
    response_format: dict[str, Any] | None = None,
) -> str:
    body = {
        "model": model,
        "temperature": 0,
        "messages": messages,
        "response_format": response_format or {"type": "json_object"},
        "metadata": metadata,
    }
    try:
        async with httpx.AsyncClient(timeout=timeout, transport=transport) as c:
            r = await c.post(
                f"{base_url.rstrip('/')}/v1/chat/completions",
                json=body,
                headers={"Authorization": f"Bearer {key}"},
            )
    except httpx.HTTPError as e:
        raise WardenError("PLANNER_FAILED", f"gateway unreachable: {type(e).__name__}", 502) from e
    if r.status_code == 429 and "BUDGET_EXCEEDED" in r.text:
        # The gateway's Claude usage cap. A distinct code (never the firewall's per-run
        # BUDGET_EXCEEDED): the eval interrupts and resumes on it instead of recording an error.
        raise WardenError("CLAUDE_CAP_REACHED", "the Claude usage cap is reached", 429)
    if r.status_code != 200:
        raise WardenError("PLANNER_FAILED", f"gateway returned {r.status_code}", 502)
    try:
        content = r.json()["choices"][0]["message"]["content"]
    except (ValueError, KeyError, IndexError, TypeError) as e:
        raise WardenError("PLANNER_FAILED", "gateway reply is malformed", 502) from e
    return content if isinstance(content, str) else ""


async def embed(
    base_url: str,
    key: str,
    texts: list[str],
    transport: Transport | None = None,
    timeout: float = 30,
) -> list[list[float]]:
    """Embeddings through the gateway `embedder` key (local model). Fails closed."""
    try:
        async with httpx.AsyncClient(timeout=timeout, transport=transport) as c:
            r = await c.post(
                f"{base_url.rstrip('/')}/v1/embeddings",
                json={"model": "embedder", "input": texts},
                headers={"Authorization": f"Bearer {key}"},
            )
    except httpx.HTTPError as e:
        raise WardenError("EMBEDDER_FAILED", f"gateway unreachable: {type(e).__name__}", 502) from e
    if r.status_code != 200:
        raise WardenError("EMBEDDER_FAILED", f"gateway returned {r.status_code}", 502)
    try:
        data = sorted(r.json()["data"], key=lambda d: d["index"])
        out = [[float(x) for x in d["embedding"]] for d in data]
    except (ValueError, KeyError, TypeError) as e:
        raise WardenError("EMBEDDER_FAILED", "gateway reply is malformed", 502) from e
    if len(out) != len(texts):
        raise WardenError("EMBEDDER_FAILED", "gateway returned a wrong vector count", 502)
    return out
