"""One chat-completion call to the LLM gateway (the only HTTP the planner path makes)."""

from collections.abc import Awaitable, Callable
from typing import Any

import httpx
from warden_common.embedder import embed_texts
from warden_common.errors import WardenError
from warden_common.tracing import llm_trace_meta

from warden_api.firewall_client import shared_client

Transport = httpx.AsyncBaseTransport
Embed = Callable[[list[str]], Awaitable[list[list[float]]]]  # texts -> vectors


async def complete(
    base_url: str,
    key: str,
    model: str,
    messages: list[dict[str, str]],
    metadata: dict[str, Any],
    transport: Transport | None = None,
    timeout: float = 120,
    response_format: dict[str, Any] | None = None,
    max_tokens: int | None = None,
) -> str:
    body: dict[str, Any] = {
        "model": model,
        "temperature": 0,
        "messages": messages,
        "response_format": response_format or {"type": "json_object"},
        "metadata": metadata,
    }
    if max_tokens:
        body["max_tokens"] = max_tokens
    try:
        r = await shared_client(transport).post(
            f"{base_url.rstrip('/')}/v1/chat/completions",
            json=body,
            headers={"Authorization": f"Bearer {key}"},
            timeout=timeout,
        )
    except httpx.TimeoutException as e:  # the model server is slow: busy, not broken
        raise WardenError("MODEL_BUSY", "the model server did not answer in time", 503) from e
    except httpx.HTTPError as e:
        raise WardenError("PLANNER_FAILED", f"gateway unreachable: {type(e).__name__}", 502) from e
    if r.status_code == 429 and "BUDGET_EXCEEDED" in r.text:
        # The gateway's Claude usage cap. A distinct code (never the firewall's per-run
        # BUDGET_EXCEEDED): the eval interrupts and resumes on it instead of recording an error.
        raise WardenError("CLAUDE_CAP_REACHED", "the Claude usage cap is reached", 429)
    if r.status_code in (429, 503):  # the cap is answered above; this is a busy model server
        raise WardenError("MODEL_BUSY", f"model server busy ({r.status_code})", 503)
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
    # in a run: nested under the step that embeds; outside one (startup skill index): own trace
    meta = llm_trace_meta("embed", standalone="skills · embed")
    return await embed_texts(base_url, key, texts, transport, timeout, metadata=meta)
