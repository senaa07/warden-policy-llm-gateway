# ruff: noqa: F811, F401
import asyncio
import json
import uuid
from collections.abc import AsyncIterator
from typing import Any

import asyncpg
import httpx
import pytest
from test_runs_integration import agent, make_user
from test_sessions_integration import (
    COOKIE,
    ORIGIN,
    PW,
    Noclose,
    login,
    pool,
    pw_hash,
    redis,
)
from warden_api.web import sse
from warden_api.web.app import WebSettings, create_browser_app
from warden_api.web.run_events import RunEvents

pytestmark = pytest.mark.integration


class Env:
    def __init__(self, pool: asyncpg.Pool, redis: Any, agent: str, pw_hash: str) -> None:
        self.pool, self.redis, self.agent, self.pw_hash = pool, redis, agent, pw_hash
        self.clients: list[httpx.AsyncClient] = []
        self.events = RunEvents(pool, Noclose(redis))

        async def get_pool() -> asyncpg.Pool:
            return pool

        self.app = create_browser_app(get_pool, Noclose(redis), object(), WebSettings(ORIGIN))

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app, client=("10.0.0.7", 1234)),
            base_url=ORIGIN,
            headers={"Origin": ORIGIN},
        )

    async def user(self, roles: list[str] | None = None) -> tuple[str, httpx.AsyncClient]:
        uid = f"zz-sse-{uuid.uuid4().hex[:8]}"
        await make_user(self.pool, self.pw_hash, uid)
        if roles:
            await self.pool.execute(
                "UPDATE principals SET attributes = $2::jsonb WHERE id = $1",
                uid,
                json.dumps({"roles": roles}),
            )
        c = self.client()
        self.clients.append(c)
        assert (await login(c, uid)).status_code == 200
        return uid, c

    async def run(self, owner: str, source: str = "web") -> str:
        rid = f"zz-sse-run-{uuid.uuid4().hex[:10]}"
        await self.pool.execute(
            "INSERT INTO runs (id, agent_id, user_id, policy_bundle_sha, source)"
            " VALUES ($1, $2, $3, '\\x00', $4)",
            rid,
            self.agent,
            owner,
            source,
        )
        return rid

    async def emit(self, rid: str, kind: str = "step_result", **kw: Any) -> int:
        return await self.events.emit(rid, kind, **kw)

    def raw(self, c: httpx.AsyncClient, rid: str, headers: dict[str, str] | None = None) -> "Raw":
        cookie = c.cookies.get(COOKIE)
        assert cookie
        h = {"cookie": f"{COOKIE}={cookie}", **(headers or {})}
        return Raw(self.app, f"/api/v1/runs/{rid}/events", h)


class Raw:
    """Drive the ASGI app directly: httpx's transport buffers, so it cannot show a live stream
    or a client disconnect."""

    def __init__(self, app: Any, path: str, headers: dict[str, str]) -> None:
        self.q: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self.gone = asyncio.Event()
        self.buf = ""
        scope = {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.3"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "https",
            "path": path,
            "raw_path": path.encode(),
            "query_string": b"",
            "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
            "client": ("10.0.0.7", 1234),
            "server": ("testserver", 443),
        }

        async def receive() -> dict[str, Any]:
            await self.gone.wait()
            return {"type": "http.disconnect"}

        async def send(m: dict[str, Any]) -> None:
            await self.q.put(m)

        self.task = asyncio.create_task(app(scope, receive, send))
        self.status = 0
        self.headers: dict[str, str] = {}

    async def start(self) -> "Raw":
        m = await asyncio.wait_for(self.q.get(), 5)
        assert m["type"] == "http.response.start"
        self.status = m["status"]
        self.headers = {k.decode(): v.decode() for k, v in m["headers"]}
        return self

    async def read(self, until: int, timeout: float = 5) -> list[dict[str, Any]]:
        """Frames (id, event, data) until `until` event frames were seen or the body ended."""
        out: list[dict[str, Any]] = []
        while len(out) < until:
            m = await asyncio.wait_for(self.q.get(), timeout)
            if m["type"] == "http.response.body":
                self.buf += m.get("body", b"").decode()
                while "\n\n" in self.buf:
                    f, self.buf = self.buf.split("\n\n", 1)
                    if f.startswith(":"):
                        out.append({"comment": f})
                    else:
                        fields = dict(line.split(": ", 1) for line in f.split("\n"))
                        out.append({**fields, "data": json.loads(fields["data"])})
                if not m.get("more_body", False):
                    break
        return out

    async def finish(self) -> None:
        await asyncio.wait_for(self.task, 5)

    async def disconnect(self) -> None:
        self.gone.set()
        await asyncio.wait_for(self.task, 5)


@pytest.fixture
async def env(pool: asyncpg.Pool, redis: Any, agent: str, pw_hash: str) -> AsyncIterator[Env]:
    e = Env(pool, redis, agent, pw_hash)
    yield e
    for c in e.clients:
        await c.aclose()


def seqs(frames: list[dict[str, Any]]) -> list[int]:
    return [f["data"]["seq"] for f in frames if "data" in f]


async def test_replay_finished_run_then_close(env: Env) -> None:
    uid, c = await env.user()
    rid = await env.run(uid)
    await env.emit(rid, "plan", message="p")
    await env.emit(rid, "step_decided", tool="mail.search", decision="allow", code="OK")
    await env.emit(
        rid,
        "approval_requested",
        approval_id="ap1",
        refs=[{"value_id": "v1", "label": "q", "integrity": "high", "secret": "NO"}],
    )
    await env.emit(rid, "run_ended", code="DONE")
    r = await c.get(f"/api/v1/runs/{rid}/events")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/event-stream")
    assert r.headers["cache-control"] == "no-store"
    frames = [f for f in r.text.split("\n\n") if f]
    assert [f.split("\n")[0] for f in frames] == ["id: 1", "id: 2", "id: 3", "id: 4"]
    assert [f.split("\n")[1] for f in frames][::3] == ["event: plan", "event: run_ended"]
    third = json.loads(frames[2].split("data: ", 1)[1])
    assert set(third) == {
        "seq",
        "at",
        "kind",
        "tool",
        "decision",
        "code",
        "message",
        "refs",
        "approval_id",
    }
    assert third["approval_id"] == "ap1"
    assert third["refs"] == [{"value_id": "v1", "label": "q", "integrity": "high"}]


async def test_reconnect_last_event_id(env: Env) -> None:
    uid, c = await env.user()
    rid = await env.run(uid)
    for _ in range(5):
        await env.emit(rid)
    await env.emit(rid, "run_ended")
    r = await c.get(f"/api/v1/runs/{rid}/events", headers={"Last-Event-ID": "3"})
    q = await c.get(f"/api/v1/runs/{rid}/events?last_event_id=3")
    bad = await c.get(f"/api/v1/runs/{rid}/events", headers={"Last-Event-ID": "x"})
    ids = [ln for ln in r.text.split("\n") if ln.startswith("id: ")]
    assert ids == ["id: 4", "id: 5", "id: 6"]
    assert q.text == r.text
    assert bad.status_code == 422 and bad.json()["code"] == "BAD_REQUEST"
    # reconnect to a run that is still live: the missed events once, then the new ones, no gap
    live = await env.run(uid)
    for _ in range(3):
        await env.emit(live)
    s = await env.raw(c, live, {"last-event-id": "1"}).start()
    assert seqs(await s.read(2)) == [2, 3]
    await env.emit(live)
    assert seqs(await s.read(1)) == [4]
    await env.emit(live, "run_ended")
    assert seqs(await s.read(1)) == [5]
    await s.finish()


async def test_live_events_no_gap_no_duplicate(env: Env) -> None:
    uid, c = await env.user()
    rid = await env.run(uid)
    await env.emit(rid, "plan")
    # emit while the replay query is running: slow the first fetch, emit from a task meanwhile
    real_fetch = asyncpg.Pool.fetch
    gate = asyncio.Event()
    first = True

    async def slow_fetch(self: Any, query: str, *a: Any, **k: Any) -> Any:
        nonlocal first
        rows = await real_fetch(self, query, *a, **k)
        if first and "run_events" in query:
            first = False
            gate.set()
            await asyncio.sleep(0.3)  # events land after the read, before the next read
        return rows

    asyncpg.Pool.fetch = slow_fetch  # type: ignore[method-assign]
    try:
        s = await env.raw(c, rid).start()

        async def late() -> None:
            await gate.wait()
            await env.emit(rid, "step_decided")
            await env.emit(rid, "answer")
            await asyncio.sleep(0.5)
            await env.emit(rid, "run_ended")

        t = asyncio.create_task(late())
        got = await s.read(4)
        await t
        await s.finish()
    finally:
        asyncpg.Pool.fetch = real_fetch  # type: ignore[method-assign]
    assert seqs(got) == [1, 2, 3, 4]


async def test_heartbeat_and_session_revoked_ends_stream(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sse, "HEARTBEAT_S", 0.2)
    uid, c = await env.user()
    rid = await env.run(uid)
    s = await env.raw(c, rid).start()
    assert (await s.read(1))[0]["comment"].startswith(": keepalive")
    await env.pool.execute(
        "UPDATE user_sessions SET revoked_at = now() WHERE principal_id = $1", uid
    )
    await s.read(10)  # body ends after the next heartbeat check
    await s.finish()

    # the session is re-checked on a clock, not only after silence: events keep flowing, and the
    # stream still ends (it would never end without the clock check)
    uid, c = await env.user()
    rid = await env.run(uid)
    s = await env.raw(c, rid).start()
    await env.pool.execute(
        "UPDATE user_sessions SET revoked_at = now() WHERE principal_id = $1", uid
    )
    for _ in range(300):
        await env.emit(rid)
        await asyncio.sleep(0.02)
        if s.task.done():
            break
    else:
        raise AssertionError("a busy stream outlived its revoked session")
    await s.finish()

    # a run that has ended (no run_ended event) closes the stream at the next heartbeat although
    # the session is fine: without the run check this stream would never end
    uid, c = await env.user()
    rid = await env.run(uid)
    await env.pool.execute("UPDATE runs SET ended_at = now() WHERE id = $1", rid)
    s = await env.raw(c, rid).start()
    await s.finish()


async def test_other_users_run_is_404_same_as_missing(env: Env) -> None:
    owner, _ = await env.user()
    _, other = await env.user()
    rid = await env.run(owner)
    mine = await other.get(f"/api/v1/runs/{rid}/events")
    gone = await other.get("/api/v1/runs/zz-nope/events")
    assert (mine.status_code, mine.content) == (gone.status_code, gone.content)
    assert mine.status_code == 404 and mine.json()["code"] == "NOT_FOUND"


async def test_admin_sees_any_run_and_visible_run(env: Env) -> None:
    owner, _ = await env.user()
    _, admin = await env.user(["admin"])
    rid = await env.run(owner)
    await env.emit(rid, "run_ended")
    r = await admin.get(f"/api/v1/runs/{rid}/events")
    assert r.status_code == 200 and "event: run_ended" in r.text


async def test_requires_login(env: Env) -> None:
    async with env.client() as c:
        r = await c.get("/api/v1/runs/x/events")
    assert r.status_code == 401 and r.json()["code"] == "SESSION_INVALID"


async def test_stream_cap_and_release_on_disconnect(env: Env) -> None:
    env.app.state.streams = sse.StreamCounter(limit=2)
    uid, c = await env.user()
    rid = await env.run(uid)
    a = await env.raw(c, rid).start()
    b = await env.raw(c, rid).start()
    assert env.app.state.streams.open(uid) == 2
    r = await c.get(f"/api/v1/runs/{rid}/events")
    assert r.status_code == 429 and r.json()["code"] == "TOO_MANY_STREAMS"
    await a.disconnect()
    assert env.app.state.streams.open(uid) == 1
    again = await env.raw(c, rid).start()  # a slot is free again
    assert again.status == 200
    await again.disconnect()
    await b.disconnect()
    assert env.app.state.streams.open(uid) == 0


async def test_slot_released_when_stream_finishes(env: Env) -> None:
    uid, c = await env.user()
    rid = await env.run(uid)
    await env.emit(rid, "run_ended")
    s = await env.raw(c, rid).start()
    await s.read(10)
    await s.finish()
    assert env.app.state.streams.open(uid) == 0
