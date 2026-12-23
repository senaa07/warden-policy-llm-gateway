import asyncio
import json
from collections.abc import Mapping
from typing import Any

import asyncpg
import httpx
import pytest
import respx
from warden_common.errors import WardenError
from warden_model_serving.main import create_app
from warden_model_serving.ollama import OllamaClient
from warden_model_serving.refresh import ReadyState, refresh_once, run_refresh_loop
from warden_model_serving.registry import LazyPool, Registry, RegistryUnavailable, ServedModel
from warden_model_serving.tags import registry_id

OLLAMA = "http://ollama:11434"
ROLES = {"extractor", "embedder"}


def row(tag: str, roles: list[str], digest: str = "sha256:aaa", status: str = "approved") -> Any:
    return {
        "id": registry_id(tag, digest), "model_tag": tag, "pinned_digest": digest,
        "roles": roles, "status": status, "max_concurrency": 1, "keep_alive": "30m",
        "embedding_dim": 768 if "embedder" in roles else None,
    }  # fmt: skip


class FakeDb:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self.rows = rows
        self.written: list[tuple[ServedModel, str | None]] = []

    async def fetch(self) -> list[Mapping[str, Any]]:
        return [dict(r) for r in self.rows]

    async def write(self, m: ServedModel, observed: str | None) -> None:
        self.written.append((m, observed))
        for r in self.rows:
            if r["id"] == m.id:
                r["status"] = "quarantined"


def setup(rows: list[dict[str, Any]]) -> tuple[Registry, FakeDb, OllamaClient]:
    db = FakeDb(rows)
    return Registry(db.fetch, db.write), db, OllamaClient(OLLAMA)


def ps(*tags: str) -> dict[str, Any]:
    return {"models": [{"name": t, "model": t, "digest": "x"} for t in tags]}


def tags_body(**m: str) -> dict[str, Any]:
    return {"models": [{"name": k.replace("__", ":"), "digest": v} for k, v in m.items()]}


async def test_pin_drift_quarantines() -> None:
    # was test_digest_mismatch_quarantines
    reg, db, ol = setup([row("a:latest", ["extractor"])])
    with respx.mock:
        respx.get(f"{OLLAMA}/api/tags").respond(200, json=tags_body(a__latest="evil"))
        respx.get(f"{OLLAMA}/api/ps").respond(200, json=ps())
        state = await refresh_once(reg, ol, {"extractor"})
    assert [(m.model_tag, o) for m, o in db.written] == [("a:latest", "evil")]
    assert not state.ok
    with pytest.raises(Exception) as e:
        reg.resolve_role("extractor")
    assert getattr(e.value, "code", "") == "MODEL_QUARANTINED"

    # was test_sha256_prefix_is_not_drift
    reg, db, ol = setup([row("a:latest", ["planner_local"], "sha256:aaa")])
    with respx.mock:
        respx.get(f"{OLLAMA}/api/tags").respond(200, json=tags_body(a__latest="aaa"))
        respx.get(f"{OLLAMA}/api/ps").respond(200, json=ps())
        await refresh_once(reg, ol, set())
    assert db.written == []

    # was test_missing_tag_quarantined_with_none
    reg, db, ol = setup([row("a:latest", ["extractor"])])
    with respx.mock:
        respx.get(f"{OLLAMA}/api/tags").respond(200, json={"models": []})
        respx.get(f"{OLLAMA}/api/ps").respond(200, json=ps())
        await refresh_once(reg, ol, set())
    assert [o for _, o in db.written] == [None]


async def test_warm_routes_and_ready() -> None:
    reg, _, ol = setup(
        [
            row("ex:latest", ["extractor"]),
            row("emb:latest", ["embedder"]),
            row("pl:latest", ["planner_local"]),
        ]
    )
    loaded: list[str] = []

    def ps_cb(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=ps(*loaded))

    def gen(request: httpx.Request) -> httpx.Response:
        loaded.append("ex:latest")
        return httpx.Response(200, json={})

    def emb(request: httpx.Request) -> httpx.Response:
        loaded.append("emb:latest")
        return httpx.Response(200, json={})

    with respx.mock:
        respx.get(f"{OLLAMA}/api/tags").respond(
            200, json=tags_body(ex__latest="aaa", emb__latest="aaa", pl__latest="aaa")
        )
        respx.get(f"{OLLAMA}/api/ps").mock(side_effect=ps_cb)
        g = respx.post(f"{OLLAMA}/api/generate").mock(side_effect=gen)
        e = respx.post(f"{OLLAMA}/api/embed").mock(side_effect=emb)
        state = await refresh_once(reg, ol, ROLES)
    assert g.call_count == 1 and e.call_count == 1  # planner_local-only not warmed
    assert json.loads(g.calls.last.request.content) == {"model": "ex:latest", "keep_alive": "30m"}
    assert json.loads(e.calls.last.request.content) == {
        "model": "emb:latest", "input": "warm", "keep_alive": "30m",
    }  # fmt: skip
    assert state.ok and state.loaded == {"ex:latest", "emb:latest"}


async def test_only_the_selected_local_model_is_warmed_and_counts() -> None:
    db = FakeDb([row("a:latest", ["extractor"]), row("b:latest", ["extractor"])])
    with respx.mock:
        respx.get(f"{OLLAMA}/api/tags").respond(
            200, json=tags_body(a__latest="aaa", b__latest="aaa")
        )
        respx.get(f"{OLLAMA}/api/ps").respond(200, json=ps("a:latest"))  # b never gets loaded
        g = respx.post(f"{OLLAMA}/api/generate").respond(200, json={})
        reg = Registry(db.fetch, db.write, "b")
        state = await refresh_once(reg, OllamaClient(OLLAMA), {"extractor"})
        assert json.loads(g.calls.last.request.content)["model"] == "b:latest"
        assert state.reasons == ["no loaded model for role extractor"]
        reg = Registry(db.fetch, db.write, "a")
        assert (await refresh_once(reg, OllamaClient(OLLAMA), {"extractor"})).ok
    assert g.call_count == 1  # a was loaded already, and b is not selected


async def test_not_ready_without_embedder() -> None:
    reg, _, ol = setup([row("ex:latest", ["extractor"])])
    with respx.mock:
        respx.get(f"{OLLAMA}/api/tags").respond(200, json=tags_body(ex__latest="aaa"))
        respx.get(f"{OLLAMA}/api/ps").respond(200, json=ps("ex:latest"))
        state = await refresh_once(reg, ol, ROLES)
    assert not state.ok
    assert state.reasons == ["no approved model for role embedder"]


async def test_loop_survives_and_recovers() -> None:
    # was test_loop_survives_error_and_stops
    reg, _, ol = setup([row("ex:latest", ["extractor"])])
    states: list[ReadyState] = []
    stop = asyncio.Event()
    with respx.mock:
        respx.get(f"{OLLAMA}/api/tags").mock(
            side_effect=[
                httpx.Response(503),
                httpx.Response(200, json=tags_body(ex__latest="aaa")),
            ]
        )
        respx.get(f"{OLLAMA}/api/ps").respond(200, json=ps("ex:latest"))
        task = asyncio.create_task(
            run_refresh_loop(reg, ol, {"extractor"}, 0.05, stop, states.append)
        )
        for _ in range(100):
            await asyncio.sleep(0.02)
            if len(states) >= 2:
                break
        assert not task.done()
        stop.set()
        await asyncio.wait_for(task, 1)
    assert not states[0].ok and states[0].reasons == ["OLLAMA_ERROR"]
    assert states[1].ok

    # was test_loop_recovers_when_db_returns_after_boot
    down = [True]
    rows = [row("ex:latest", ["extractor"])]

    async def fetch() -> list[Mapping[str, Any]]:
        if down:
            raise OSError("db down")
        return rows

    async def write(m: ServedModel, o: str | None) -> None:
        return None

    reg = Registry(fetch, write)
    states = []
    stop = asyncio.Event()
    with respx.mock:
        respx.get(f"{OLLAMA}/api/tags").respond(200, json=tags_body(ex__latest="aaa"))
        respx.get(f"{OLLAMA}/api/ps").respond(200, json=ps("ex:latest"))
        task = asyncio.create_task(
            run_refresh_loop(reg, OllamaClient(OLLAMA), {"extractor"}, 0.05, stop, states.append)
        )
        await asyncio.sleep(0.12)
        assert not reg.ready and not states[-1].ok
        down.clear()
        await asyncio.sleep(0.15)
        stop.set()
        await task
    assert reg.ready and states[-1].ok


async def _app_client(state: ReadyState | None) -> tuple[Any, httpx.AsyncClient]:
    reg, _, _ = setup([])
    app = create_app(ollama_url=OLLAMA, token="t", registry=reg)
    if state is not None:
        app.state.ready_state = state
    return app, httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://s")


async def test_readyz_states() -> None:
    # was test_readyz_ready
    _, c = await _app_client(ReadyState(True, [], {"a:latest"}))
    async with c:
        r = await c.get("/readyz")
    assert r.status_code == 200
    assert r.json() == {"status": "ready", "loaded": ["a:latest"]}

    # was test_readyz_not_ready_and_healthz_ok
    _, c = await _app_client(ReadyState(False, ["x", "y"], set()))
    async with c:
        r = await c.get("/readyz")
        h = await c.get("/healthz")
    assert r.status_code == 503
    assert r.json() == {"code": "MODELS_NOT_READY", "message": "x; y"}
    assert h.status_code == 200

    # was test_readyz_before_first_refresh_is_503
    _, c = await _app_client(None)
    async with c:
        r = await c.get("/readyz")
    assert r.status_code == 503
    assert r.json()["code"] == "MODELS_NOT_READY"


async def test_lazypool_concurrent_first_use_creates_one_pool(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created: list[object] = []

    async def fake_create_pool(*a: Any, **k: Any) -> object:
        await asyncio.sleep(0.05)
        p = object()
        created.append(p)
        return p

    monkeypatch.setattr(asyncpg, "create_pool", fake_create_pool)
    lazy = LazyPool("postgres://x")
    pools = await asyncio.gather(*(lazy.get() for _ in range(5)))
    assert len(created) == 1
    assert all(p is created[0] for p in pools)


async def test_quarantine_write_failure_blocks_and_is_sticky() -> None:
    # was test_quarantine_write_failure_still_blocks_serving
    async def boom(m: ServedModel, o: str | None) -> None:
        raise OSError("db down")

    db = FakeDb([row("a:latest", ["extractor"])])
    reg = Registry(db.fetch, boom)
    with respx.mock:
        respx.get(f"{OLLAMA}/api/tags").respond(200, json=tags_body(a__latest="evil"))
        respx.get(f"{OLLAMA}/api/ps").respond(200, json=ps())
        with pytest.raises(RegistryUnavailable):
            await refresh_once(reg, OllamaClient(OLLAMA), {"extractor"})
    with pytest.raises(WardenError) as e:
        reg.resolve_role("extractor")
    assert e.value.code == "MODEL_QUARANTINED"

    # was test_failed_quarantine_write_is_sticky_across_reload
    fail = [True]
    db = FakeDb([row("a:latest", ["extractor"])])

    async def write(m: ServedModel, o: str | None) -> None:
        if fail:
            raise OSError("db write down")
        await db.write(m, o)

    reg = Registry(db.fetch, write)  # fetch keeps returning the row as approved
    await reg.reload()
    with pytest.raises(RegistryUnavailable):
        await reg.quarantine(reg.resolve_role("extractor"), "evil")
    await reg.reload()
    with pytest.raises(WardenError) as e:
        reg.resolve_role("extractor")
    assert e.value.code == "MODEL_QUARANTINED"
    assert reg._pending_quarantine == {"a:latest@aaa"}
    assert await reg.retry_pending() != []
    fail.clear()
    assert await reg.retry_pending() == []
    assert reg._pending_quarantine == set()
    assert len(db.written) == 1

    # was test_all_drifted_models_quarantined_despite_write_failure
    db = FakeDb([row("a:latest", ["extractor"]), row("b:latest", ["embedder"])])

    async def boom2(m: ServedModel, o: str | None) -> None:
        raise OSError("db write down")

    reg = Registry(db.fetch, boom2)
    with respx.mock:
        respx.get(f"{OLLAMA}/api/tags").respond(200, json=tags_body(a__latest="x", b__latest="y"))
        respx.get(f"{OLLAMA}/api/ps").respond(200, json=ps())
        with pytest.raises(RegistryUnavailable):
            await refresh_once(reg, OllamaClient(OLLAMA), set())
    for role in ("extractor", "embedder"):
        with pytest.raises(WardenError) as e:
            reg.resolve_role(role)
        assert e.value.code == "MODEL_QUARANTINED"

    # was test_reload_failure_still_runs_pin_check
    db = FakeDb([row("a:latest", ["extractor"])])
    down: list[bool] = []

    async def fetch() -> list[Mapping[str, Any]]:
        if down:
            raise OSError("db down")
        return await db.fetch()

    async def write2(m: ServedModel, o: str | None) -> None:
        raise OSError("db down")

    reg = Registry(fetch, write2)
    await reg.reload()
    down.append(True)
    with respx.mock:
        respx.get(f"{OLLAMA}/api/tags").respond(200, json=tags_body(a__latest="evil"))
        respx.get(f"{OLLAMA}/api/ps").respond(200, json=ps())
        with pytest.raises(RegistryUnavailable):
            await refresh_once(reg, OllamaClient(OLLAMA), {"extractor"})
    with pytest.raises(WardenError) as e:
        reg.resolve_role("extractor")
    assert e.value.code == "MODEL_QUARANTINED"


async def test_lifespan_boot_refresh_and_clean_shutdown() -> None:
    reg, _, _ = setup([row("ex:latest", ["extractor"]), row("emb:latest", ["embedder"])])
    app = create_app(ollama_url=OLLAMA, token="t", registry=reg)
    with respx.mock:
        respx.get(f"{OLLAMA}/api/tags").respond(
            200, json=tags_body(ex__latest="aaa", emb__latest="aaa")
        )
        respx.get(f"{OLLAMA}/api/ps").respond(200, json=ps("ex:latest", "emb:latest"))
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://s") as c,
        ):
            r = await c.get("/readyz")
    assert r.status_code == 200


async def test_shutdown_does_not_wait_for_inflight_warm(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reg, _, _ = setup([row("ex:latest", ["extractor"])])
    app = create_app(ollama_url=OLLAMA, token="t", registry=reg)

    async def hang(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(30)
        return httpx.Response(200, json={})

    calls = {"n": 0}

    def ps_cb(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(200, json=ps())

    with respx.mock:
        respx.get(f"{OLLAMA}/api/tags").respond(200, json=tags_body(ex__latest="aaa"))
        respx.get(f"{OLLAMA}/api/ps").mock(side_effect=ps_cb)
        respx.post(f"{OLLAMA}/api/generate").mock(side_effect=hang)
        t = asyncio.get_running_loop().time()
        # boot refresh would hang on warm; bound it so this test only exercises shutdown
        import warden_model_serving.refresh as refresh_mod

        monkeypatch.setattr(refresh_mod, "WARM_TIMEOUT_S", 0.05)
        async with app.router.lifespan_context(app):
            pass
    assert asyncio.get_running_loop().time() - t < 2


async def test_warm_timeout_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    import warden_model_serving.refresh as refresh_mod

    monkeypatch.setattr(refresh_mod, "WARM_TIMEOUT_S", 0.05)
    reg, _, ol = setup([row("ex:latest", ["extractor"])])

    async def hang(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(30)
        return httpx.Response(200, json={})

    with respx.mock:
        respx.get(f"{OLLAMA}/api/tags").respond(200, json=tags_body(ex__latest="aaa"))
        respx.get(f"{OLLAMA}/api/ps").respond(200, json=ps())
        respx.post(f"{OLLAMA}/api/generate").mock(side_effect=hang)
        state = await refresh_once(reg, ol, {"extractor"})
    assert state.reasons == ["no loaded model for role extractor"]
