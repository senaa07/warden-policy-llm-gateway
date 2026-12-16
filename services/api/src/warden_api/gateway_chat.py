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
) -> str:
    body = {
        "model": model,
        "temperature": 0,
        "messages": messages,
        "response_format": {"type": "json_object"},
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
    if r.status_code != 200:
        raise WardenError("PLANNER_FAILED", f"gateway returned {r.status_code}", 502)
    try:
        content = r.json()["choices"][0]["message"]["content"]
    except (ValueError, KeyError, IndexError, TypeError) as e:
        raise WardenError("PLANNER_FAILED", "gateway reply is malformed", 502) from e
    return content if isinstance(content, str) else ""
