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


async def test_forbidden_tools_and_message() -> None:
    # was test_extractor_tools_forbidden
    d: dict[str, Any] = {
        "model": "extractor", "tools": [{}], "metadata": {"max_conf": "public"},
    }  # fmt: skip
    await expect(hooks(), "extractor", d, 403, "TOOLS_NOT_ALLOWED")
    await expect(hooks(), "embedder", d, 403, "TOOLS_NOT_ALLOWED")

    # was test_extractor_legacy_functions_forbidden
    for k, v in [("functions", [{}]), ("tool_choice", "auto"), ("function_call", {"name": "x"})]:
        d = {"model": "extractor", k: v}
        await expect(hooks(), "extractor", d, 403, "TOOLS_NOT_ALLOWED")

    # was test_prehook_rejection_message_is_bare
    with pytest.raises(HTTPException) as e:
        await run(hooks(), "extractor", {"model": "extractor", "tools": [{}]})
    assert e.value.detail["message"] == "extractor may not use tools"  # type: ignore[index]


@pytest.mark.parametrize("model", ["claude-max/claude-sonnet-5-5", "planner", "judge", "baseline"])
@pytest.mark.parametrize("conf", ["confidential", "restricted"])
async def test_confidential_to_cloud(model: str, conf: str) -> None:
    d = {"model": model, "metadata": {"max_conf": conf}}
    await expect(hooks(), "planner", d, 403, "CONFIDENTIAL_TO_CLOUD")


async def test_local_routes_and_missing_max_conf_fail_closed() -> None:
    # was test_local_model_passes
    d: dict[str, Any] = {"model": "planner_local", "metadata": {"max_conf": "confidential"}}
    assert (await run(hooks(), "planner", d)) == d

    # was test_missing_max_conf_on_claude_route_fails_closed
    await expect(hooks(), "planner", {"model": "planner"}, 403, "CONFIDENTIAL_TO_CLOUD")
    d = {"model": "claude-max/x", "metadata": {}}
    await expect(hooks(), "planner", d, 403, "CONFIDENTIAL_TO_CLOUD")

    # was test_classifier_is_local_only_and_toolless
    from pathlib import Path

    import yaml
    from warden_gateway.hooks import is_claude_route

    d = {"model": "classifier", "tools": [{}], "metadata": {"max_conf": "restricted"}}
    await expect(hooks(), "classifier", d, 403, "TOOLS_NOT_ALLOWED")
    # confidential text may be sent to it: it is a local model, never a Claude route
    assert not is_claude_route("classifier")
    ok = {"model": "classifier", "metadata": {"max_conf": "restricted"}}
    assert (await run(hooks(), "classifier", ok)) == ok
    cfg = yaml.safe_load((Path(__file__).parents[1] / "config.yaml").read_text())
    (entry,) = [m for m in cfg["model_list"] if m["model_name"] == "classifier"]
    assert entry["litellm_params"]["model"] == "openai/classifier"
    assert entry["litellm_params"]["api_base"] == "http://model-serving:8090/v1"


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

    # cache tokens: prompt_tokens includes them; input is stored fresh, cap counts reads at 1/10
    usage = SimpleNamespace(
        prompt_tokens=2000, completion_tokens=3,
        cache_creation_input_tokens=1500, cache_read_input_tokens="bad",
    )  # fmt: skip
    await h.async_log_success_event(kwargs, SimpleNamespace(usage=usage), 0.0, 0.5)
    assert inserted[1]["input_tokens"] == 500
    [key] = [k async for k in r.scan_iter("warden:claude:tokens:*")]
    assert int(await r.get(key)) == (7 + 3) + (500 + 3 + 1500)


async def test_failure_hook_reshapes() -> None:
    from warden_gateway.errors import GatewayError

    h = hooks()
    r = await h.async_post_call_failure_hook(
        {}, GatewayError(503, "CLAUDE_AUTH_MISSING", "no"), None
    )
    assert r is not None and r.status_code == 503
    assert r.detail == {"code": "CLAUDE_AUTH_MISSING", "message": "no"}  # type: ignore[comparison-overlap]
    wrapped = Exception("litellm.APIConnectionError: CLAUDE_BAD_ENVELOPE: bad")
    wrapped.status_code = 502  # type: ignore[attr-defined]
    r2 = await h.async_post_call_failure_hook({"model": "planner"}, wrapped, None)
    assert r2 is not None and r2.status_code == 502
    assert r2.detail["code"] == "CLAUDE_BAD_ENVELOPE"  # type: ignore[index]
    assert await h.async_post_call_failure_hook({}, ValueError("x"), None) is None


async def _failure(
    exc: Exception, monkeypatch: pytest.MonkeyPatch, model: str = "claude-max/x"
) -> tuple[int, list[Any]]:
    from datetime import datetime

    from warden_gateway import hooks as hk
    from warden_gateway import llm_calls as lc

    inserted: list[Any] = []

    async def fake_insert(pool: Any, **kw: Any) -> None:
        inserted.append(kw)

    monkeypatch.setattr(lc, "insert", fake_insert)
    r = fakeredis.aioredis.FakeRedis()
    h = hooks(UsageCap(r, 50, 10**9))
    h.pool = object()  # type: ignore[assignment]
    kw = {"model": model, "exception": exc, "litellm_params": {"metadata": {}}}
    now = datetime.now()
    await h.async_log_failure_event(kw, None, now, now)
    assert hk is not None
    return await r.zcard("warden:claude:calls"), inserted


async def test_failure_recording(monkeypatch: pytest.MonkeyPatch) -> None:
    # was test_rejection_not_counted
    calls, ins = await _failure(HTTPException(403, {"code": "CONFIDENTIAL_TO_CLOUD"}), monkeypatch)
    assert calls == 0 and ins == []

    # was test_upstream_failure_counted
    calls, ins = await _failure(RuntimeError("boom"), monkeypatch)
    assert calls == 1 and len(ins) == 1

    # was test_upstream_rate_limit_is_recorded
    from warden_gateway.errors import GatewayError

    calls, ins = await _failure(GatewayError(429, "BUDGET_EXCEEDED", "rl"), monkeypatch)
    assert calls == 1 and len(ins) == 1

    # was test_predispatch_refusal_not_recorded_even_when_wrapped
    from warden_gateway.errors import GatewayError

    inner = GatewayError(429, "BUDGET_EXCEEDED", "cap", dispatched=False)
    outer = RuntimeError("wrapped")
    outer.__cause__ = inner
    calls, ins = await _failure(outer, monkeypatch)
    assert calls == 0 and ins == []

    # was test_ollama_error_text_not_reshaped_and_recorded
    exc = RuntimeError("BUDGET_EXCEEDED: from ollama")
    exc.status_code = 500  # type: ignore[attr-defined]
    r = await hooks().async_post_call_failure_hook({"model": "extractor"}, exc, None)
    assert r is not None and r.status_code == 500
    assert r.detail["code"] == "UPSTREAM_ERROR"  # type: ignore[index]
    calls, ins = await _failure(exc, monkeypatch, model="ollama/qwen")
    assert calls == 0 and len(ins) == 1 and ins[0]["provider"] == "ollama"


async def test_traces_nest_and_show_real_models() -> None:
    """Gateway calls join the run trace under their step (ids from metadata or a traceparent),
    and the logged model is the served one; the route model is kept for llm_calls."""
    t, p = "ab" * 16, "cd" * 8
    h = hooks()
    # api call: ids in metadata -> existing trace + parent, a generation id for model-serving
    d: dict[str, Any] = {
        "model": "extractor",
        "metadata": {
            "existing_trace_id": t,
            "parent_observation_id": p,
            "generation_name": "extract",
        },
    }
    await run(h, "extractor", d)
    assert d["metadata"]["existing_trace_id"] == t and "trace_name" not in d["metadata"]
    gen = d["metadata"]["generation_id"]
    assert d["extra_headers"]["traceparent"] == f"00-{t}-{gen}-01"
    # firewall call: a traceparent header only
    d = {
        "model": "classifier",
        "metadata": {},
        "proxy_server_request": {"headers": {"traceparent": f"00-{t}-{p}-01"}},
    }
    await run(h, "classifier", d)
    assert d["metadata"]["parent_observation_id"] == p
    assert d["metadata"]["generation_name"] == "firewall · classify"
    # outside a run (or bad ids): its own trace with a clear name, no content, no nesting
    d = {"model": "embedder", "metadata": {"existing_trace_id": "junk"}}
    await run(h, "embedder", d)
    assert d["metadata"]["trace_name"] == "gateway · embed"
    assert "existing_trace_id" not in d["metadata"] and "extra_headers" not in d
    # trust boundary: caller-set warden_model and Langfuse control keys never survive
    d = {
        "model": "extractor",
        "metadata": {
            "warden_model": "evil",
            "tags": ["x"],
            "trace_id": "t",
            "session_id": "s",
            "generation_name": "x\nbad" * 20,
            "run_id": "r1",
        },
    }
    await run(h, "extractor", d)
    assert not {"warden_model", "tags", "trace_id", "session_id"} & set(d["metadata"])
    assert d["metadata"]["generation_name"] == "extract" and d["metadata"]["run_id"] == "r1"
    # Claude: no model-serving hop, so no traceparent is forwarded
    d = {"model": "planner", "metadata": {"max_conf": "public", "existing_trace_id": t}}
    await run(h, "planner", d)
    assert "extra_headers" not in d

    # langfuse_* request headers (any case) never reach LiteLLM's own header merge: run the real one
    from litellm.integrations.langfuse.langfuse import LangFuseLogger

    hdr = {
        "langfuse_existing_trace_id": "ff" * 16, "Langfuse_Trace_User_Id": "alice",
        "langfuse_update_trace_keys": "trace_user_id", "user-agent": "x",
    }  # fmt: skip
    d = {
        "model": "extractor",
        "metadata": {"existing_trace_id": t, "headers": dict(hdr)},
        "proxy_server_request": {"headers": dict(hdr)},
    }
    await run(h, "extractor", d)
    merged = LangFuseLogger.add_metadata_from_header(
        {"proxy_server_request": d["proxy_server_request"]}, dict(d["metadata"])
    )
    assert not {"trace_user_id", "Trace_User_Id", "update_trace_keys"} & set(merged)
    assert merged["existing_trace_id"] == t  # the api's own value, not the header's
    assert d["proxy_server_request"]["headers"] == {"user-agent": "x"}
    assert d["metadata"]["headers"] == {"user-agent": "x"}

    local = SimpleNamespace(
        _hidden_params={
            "additional_headers": {"llm_provider-x-warden-served-model": "llama3.1:latest"}
        }
    )
    kw: dict[str, Any] = {
        "model": "openai/extractor",
        "litellm_params": {"metadata": {"deployment": "openai/extractor"}},
    }
    kw, _ = await h.async_logging_hook(kw, local, "acompletion")
    # only the Langfuse-facing deployment name changes; model (spend log, llm_calls) is untouched
    assert kw["model"] == "openai/extractor"
    assert kw["litellm_params"]["metadata"]["deployment"] == "local/llama3.1:latest (extractor)"
    bad = SimpleNamespace(_hidden_params={"additional_headers": {"x-warden-served-model": "a\nb"}})
    kw = {"model": "openai/extractor", "litellm_params": {"metadata": {}}}
    kw, _ = await h.async_logging_hook(kw, bad, "acompletion")
    assert "deployment" not in kw["litellm_params"]["metadata"]  # bad header: the alias stays
    kw = {"model": "claude-max/claude-sonnet-5-5", "litellm_params": {"metadata": {}}}
    kw, _ = await h.async_logging_hook(kw, SimpleNamespace(), "acompletion")
    assert kw["model"] == "claude-max/claude-sonnet-5-5"
    assert kw["litellm_params"]["metadata"]["deployment"] == (
        "claude-max/claude-sonnet-5-5 (Claude Max)"
    )
    kw = {"model": "openai/extractor", "litellm_params": {"metadata": {}}}
    kw, _ = await h.async_logging_hook(kw, SimpleNamespace(), "acompletion")
    assert "deployment" not in kw["litellm_params"]["metadata"]  # served model unknown
