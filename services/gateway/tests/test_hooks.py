from types import SimpleNamespace
from typing import Any

import fakeredis.aioredis
import pytest
from fastapi import HTTPException
from warden_gateway.hooks import WardenHooks
from warden_gateway.usage_cap import UsageCap


def hooks(cap: UsageCap | None = None) -> WardenHooks:
    h = WardenHooks()
    h.cap = cap or UsageCap(fakeredis.aioredis.FakeRedis(), 50, 10**9)
    return h


def key(alias: str) -> Any:
    return SimpleNamespace(key_alias=alias)


async def run(h: WardenHooks, alias: str, data: dict[str, Any]) -> Any:
    return await h.async_pre_call_hook(key(alias), None, data, "acompletion")


async def expect(h: WardenHooks, alias: str, data: dict[str, Any], status: int, code: str) -> None:
    with pytest.raises(HTTPException) as e:
        await run(h, alias, data)
    assert e.value.status_code == status
    assert e.value.detail["code"] == code  # type: ignore[index]


async def test_extractor_tools_forbidden() -> None:
    d = {"model": "extractor", "tools": [{}], "metadata": {"max_conf": "public"}}
    await expect(hooks(), "extractor", d, 403, "TOOLS_NOT_ALLOWED")
    await expect(hooks(), "embedder", d, 403, "TOOLS_NOT_ALLOWED")


@pytest.mark.parametrize("model", ["claude-max/claude-sonnet-5-5", "planner", "judge", "baseline"])
@pytest.mark.parametrize("conf", ["confidential", "restricted"])
async def test_confidential_to_cloud(model: str, conf: str) -> None:
    d = {"model": model, "metadata": {"max_conf": conf}}
    await expect(hooks(), "planner", d, 403, "CONFIDENTIAL_TO_CLOUD")


async def test_local_model_passes() -> None:
    d = {"model": "planner_local", "metadata": {"max_conf": "confidential"}}
    assert (await run(hooks(), "planner", d)) == d


async def test_missing_max_conf_on_claude_route_fails_closed() -> None:
    await expect(hooks(), "planner", {"model": "planner"}, 403, "CONFIDENTIAL_TO_CLOUD")
    d = {"model": "claude-max/x", "metadata": {}}
    await expect(hooks(), "planner", d, 403, "CONFIDENTIAL_TO_CLOUD")


async def test_public_claude_passes_then_cap_exhausted() -> None:
    cap = UsageCap(fakeredis.aioredis.FakeRedis(), 1, 10**9)
    h = hooks(cap)
    d = {"model": "planner", "metadata": {"max_conf": "internal"}}
    await run(h, "planner", d)
    await cap.record(1)
    await expect(h, "planner", d, 429, "BUDGET_EXCEEDED")


async def test_success_event_records_and_inserts(monkeypatch: pytest.MonkeyPatch) -> None:
    from warden_gateway import llm_calls as lc

    inserted: list[dict[str, Any]] = []

    async def fake_insert(pool: Any, **kw: Any) -> None:
        inserted.append(kw)

    monkeypatch.setattr(lc, "insert", fake_insert)
    r = fakeredis.aioredis.FakeRedis()
    h = hooks(UsageCap(r, 50, 10**9))
    h.pool = object()  # type: ignore[assignment]
    kwargs = {
        "model": "claude-max/claude-sonnet-5-5",
        "litellm_params": {"metadata": {"run_id": "r1", "user_api_key_alias": "planner"}},
    }
    resp = SimpleNamespace(usage=SimpleNamespace(prompt_tokens=7, completion_tokens=3))
    await h.async_log_success_event(kwargs, resp, 0.0, 0.5)
    assert inserted[0]["provider"] == "claude-max"
    assert inserted[0]["input_tokens"] == 7 and inserted[0]["latency_ms"] == 500
    assert inserted[0]["run_id"] == "r1" and inserted[0]["role"] == "planner"
    assert await r.zcard("warden:claude:calls") == 1
