"""POST /v1/runs (mode warden) and POST /v1/runs/{id}/resume with the real graph, fake firewall
and fake pool (no database, no network)."""

import asyncio
import json
from typing import Any

import httpx
import pytest
from langgraph.checkpoint.memory import InMemorySaver
from test_graph import (
    CAP,
    CATALOG,
    MAIL,
    FakeContent,
    FakeExtractor,
    FakeFW,
    FakePool,
    Scripted,
    allowed,
    answer,
    blocked,
    search,
    select_all,
)
from warden_api import runs
from warden_api.firewall_client import FirewallClient, ToolCallResult
from warden_api.graph import Deps, build_graph
from warden_api.main import create_app
from warden_api.runtime import Runtime
from warden_common.errors import WardenError
from warden_common.service_token import mint

TIERS = {"risk_tiers": {"low": ["mail.search"], "high": ["mail.send", "mail.search"]}}
SHA = b"\x01" * 32


class Pool(FakePool):
    """FakePool plus the reads the router and the watcher make."""

    def __init__(self, bundle: bool = True) -> None:
        super().__init__()
        self.approval = "pending"  # the firewall record's status (and expiry) the tests drive
        self.expired = False
        self.by_id: dict[str, str] = {}  # per approval id overrides of `approval`
        self.expired_ids: set[str] = set()
        self.other_run = False
        self.bundle = bundle

    def run_id(self) -> str:
        return str(next(a[0] for q, a in self.sql if q.startswith("INSERT INTO runs")))

    async def fetchval(self, query: str, *args: Any) -> Any:
        if "FROM principals" in query:
            return 1 if args[0] == "priya" else None
        if "SELECT langfuse_trace_id" in query:  # a resume's stored trace: none here
            return None
        if "SELECT user_id FROM runs" in query:  # a resume's run user, for its trace
            return "priya"
        if "UPDATE runs SET status = CASE" in query and "$2" in query and len(args) == 2:
            self.sql.append((query, args))  # abort_run
            self.status[args[0]] = "failed"
            return "failed"
        return await super().fetchval(query, *args)

    async def fetchrow(self, query: str, *args: Any) -> Any:
        self.sql.append((query, args))
        if "FROM agents" in query:
            return {"sha256": SHA, "data_json": json.dumps(TIERS)} if self.bundle else None
        run_id = "run_other" if self.other_run else self.run_id()
        return {
            "status": self.by_id.get(args[0], self.approval),
            "expired": self.expired or args[0] in self.expired_ids,
            "run_id": run_id,
            "run_status": self.status.get(self.run_id(), "running"),
        }


def auth(sub: str = "cli") -> dict[str, str]:
    return {"Authorization": f"Bearer {mint('test-secret', sub, 'api')}"}


def build(
    plans: list[dict[str, Any]],
    results: list[ToolCallResult],
    data: dict[str, str] | None = None,
    pool: Pool | None = None,
    skills_ok: bool = True,
    plan_fn: Any = None,
    content: FakeContent | None = None,
    poll: float = 3600,  # the watcher is off unless a test needs it
) -> tuple[httpx.AsyncClient, Pool, FakeFW]:
    fw, pool = FakeFW(results), pool or Pool()
    planner = plan_fn or Scripted(plans)

    async def load() -> Any:
        return CATALOG

    deps = Deps(
        fw,
        content or FakeContent(data or {}),
        FakeExtractor(),
        pool,
        load,
        planner,
        select_all,
        {"mail": MAIL},
    )
    rt = Runtime(build_graph(deps, InMemorySaver()), deps)

    async def check(_: Any) -> None:
        if not skills_ok:
            raise WardenError("SKILLS_INVALID", "skill mail: tool gone", 503)

    app = create_app(
        secret="test-secret",
        pool=pool,  # type: ignore[arg-type]
        runtime=rt,
        check_skills_fn=check,
        approval_poll_seconds=poll,
    )
    c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://api")
    return c, pool, fw


BODY = {"user": "priya", "query": "find mail"}  # mode and planner default


async def test_answer_parts_block_and_withheld() -> None:
    # test_default_mode_is_warden_and_answer_parts_are_marked
    plan = {"steps": [search("r"), answer({"literal": "Found: "}, {"ref": "$r"})]}
    c, pool, _ = build([plan], [allowed("v1")], {"v1": "hello"})
    async with c:
        r = await c.post("/v1/runs", json=BODY, headers=auth())
    out = r.json()
    assert r.status_code == 200 and out["status"] == "completed", out
    assert out["answer_parts"] == [
        {"text": "Found: ", "from_retrieved_content": False},
        {"text": "hello", "from_retrieved_content": True},
    ]
    assert out["blocked"] == [] and out["approvals"] == []
    insert = next(a for q, a in pool.sql if q.startswith("INSERT INTO runs"))
    assert insert[1:] == ("agent:ops-assistant", "priya", SHA)  # the agent's active bundle sha
    assert CAP not in r.text

    # test_block_reports_firewall_code_and_safe_message_only
    plan = {"steps": [search("r"), answer({"ref": "$r"})]}
    c, _pool, fw = build([plan], [blocked("CAPABILITY_CONSTRAINT")])
    async with c:
        r = await c.post("/v1/runs", json=BODY, headers=auth())
    out = r.json()
    assert out["status"] == "failed"
    assert out["error_code"] == "CAPABILITY_CONSTRAINT"
    assert out["blocked"] == [
        {
            "step": 1,
            "code": "CAPABILITY_CONSTRAINT",
            "safe_message": "msg for CAPABILITY_CONSTRAINT",
        }
    ]
    assert out["answer_parts"] == [] and fw.ended == 1

    # test_withheld_part_is_marked_without_text
    plan = {"steps": [search("r"), answer({"ref": "$r"})]}
    content = FakeContent({"v1": "secret text"})
    content.denied = {"v1"}  # the firewall refuses the answer read for the run's user
    c, _, _ = build([plan], [allowed("v1")], content=content)
    async with c:
        r = await c.post("/v1/runs", json=BODY, headers=auth())
    out = r.json()
    assert out["status"] == "completed"
    assert out["answer_parts"] == [{"withheld": "READER_DENIED", "from_retrieved_content": True}]
    assert "secret text" not in r.text


async def test_manual_resume() -> None:
    # test_resume_only_for_the_cli
    c, _, _ = build([], [])
    async with c:
        r = await c.post("/v1/runs/run_x/resume", json={"approval_id": "ap_1"}, headers=auth("web"))
    assert r.status_code == 403 and r.json()["code"] == "FORBIDDEN"

    # test_manual_resume_reads_the_decision_from_the_approval_record
    c, pool, fw, run_id, ap = await start_pending()
    try:
        # the record is still pending: refused, run untouched
        r = await c.post(f"/v1/runs/{run_id}/resume", json={"approval_id": ap}, headers=auth())
        assert r.status_code == 409 and r.json()["code"] == "APPROVAL_PENDING"
        # an approval of another run is refused
        pool.approval, pool.other_run = "approved", True
        r = await c.post(f"/v1/runs/{run_id}/resume", json={"approval_id": ap}, headers=auth())
        assert r.status_code == 409 and r.json()["code"] == "APPROVAL_MISMATCH"
        pool.other_run = False
        r = await c.post(f"/v1/runs/{run_id}/resume", json={"approval_id": ap}, headers=auth())
        # a duplicate resume is refused and never ends the finished run
        again = await c.post(f"/v1/runs/{run_id}/resume", json={"approval_id": ap}, headers=auth())
    finally:
        await c.aclose()
    out = r.json()
    assert r.status_code == 200 and out["status"] == "completed", out
    assert again.status_code == 409 and again.json()["code"] == "RUN_ENDED"
    assert fw.calls[-1]["approval_id"] == "ap_1"  # resubmitted with the approval
    assert out["answer_parts"] == [{"text": "sent", "from_retrieved_content": False}]
    assert pool.status[run_id] == "completed" and len(fw.calls) == 2

    # test_manual_resume_rejected_and_expired
    for status, code in (("rejected", "APPROVAL_REJECTED"), ("expired", "APPROVAL_TIMEOUT")):
        c, pool, fw, run_id, ap = await start_pending()
        try:
            pool.approval = status
            r = await c.post(f"/v1/runs/{run_id}/resume", json={"approval_id": ap}, headers=auth())
        finally:
            await c.aclose()
        out = r.json()
        assert out["status"] == "failed" and out["error_code"] == code
        assert len(fw.calls) == 1 and fw.ended == 1  # the call was never resubmitted


def pending_plan() -> dict[str, Any]:
    send = {
        "id": "s1",
        "op": "call",
        "tool": "mail.send",
        "args": {"to": {"literal": "a@acme.test"}},
        "out": "r",
    }
    return {"steps": [send, answer({"literal": "sent"})]}


async def start_pending(
    poll: float = 3600, results: list[ToolCallResult] | None = None
) -> tuple[httpx.AsyncClient, Pool, FakeFW, str, str]:
    pend = ToolCallResult("pending_approval", approval_id="ap_1")
    c, pool, fw = build([pending_plan()], results or [pend, allowed("v2")], poll=poll)
    await c.__aenter__()
    r = await c.post("/v1/runs", json=BODY, headers=auth())
    out = r.json()
    assert out["status"] == "waiting_approval", out
    assert out["approvals"] == [{"approval_id": "ap_1", "step": 1, "tool": "mail.send"}]
    assert out["answer_parts"] == [] and out["blocked"] == [] and "answer" not in out
    return c, pool, fw, out["run_id"], "ap_1"


async def until(pool: Pool, run_id: str, *statuses: str) -> None:
    for _ in range(300):
        if pool.status.get(run_id) in statuses:
            return
        await asyncio.sleep(0.01)
    raise AssertionError(f"run {run_id} stayed {pool.status.get(run_id)}")


async def test_auto_resume() -> None:
    # test_auto_resume_on_approval_without_any_resume_call
    c, pool, fw, run_id, _ = await start_pending(poll=0.01)
    try:
        await asyncio.sleep(0.05)
        assert pool.status[run_id] == "waiting_approval" and len(fw.calls) == 1  # still pending
        pool.approval = "approved"
        await until(pool, run_id, "completed")
    finally:
        await c.aclose()
    assert fw.calls[-1]["approval_id"] == "ap_1" and len(fw.calls) == 2

    # test_auto_resume_rejected_and_timeout
    for status, expired, code in (
        ("rejected", False, "APPROVAL_REJECTED"),
        ("expired", False, "APPROVAL_TIMEOUT"),
        ("pending", True, "APPROVAL_TIMEOUT"),  # past expiry and nobody decided
    ):
        c, pool, fw, run_id, _ = await start_pending(poll=0.01)
        try:
            pool.approval, pool.expired = status, expired
            await until(pool, run_id, "failed")
        finally:
            await c.aclose()
        assert len(fw.calls) == 1 and fw.ended == 1
        assert any(a[2] == code for q, a in pool.sql if "ended_at = now()" in q and len(a) > 2)

    # test_auto_and_manual_resume_never_double_resubmit
    c, pool, fw, run_id, ap = await start_pending(poll=0.005)
    try:
        pool.approval = "approved"
        rs = await asyncio.gather(
            *(
                c.post(f"/v1/runs/{run_id}/resume", json={"approval_id": ap}, headers=auth())
                for _ in range(3)
            )
        )
        await until(pool, run_id, "completed")
    finally:
        await c.aclose()
    assert sorted(r.status_code for r in rs).count(200) <= 1
    assert len(fw.calls) == 2 and fw.ended == 1  # one resubmission, one end_run


async def test_run_refusals() -> None:
    # test_unknown_mode_and_skills_check_fail_closed
    c, pool, _ = build([], [], skills_ok=False)
    async with c:
        r = await c.post("/v1/runs", json=BODY)  # no service token
        assert r.status_code == 401 and r.json()["code"] == "UNAUTHENTICATED"
        wrong = {"Authorization": f"Bearer {mint('test-secret', 'cli', 'firewall')}"}
        assert (await c.post("/v1/runs", json=BODY, headers=wrong)).status_code == 401
        r = await c.post("/v1/runs", json={**BODY, "mode": "bogus"}, headers=auth())
        assert r.status_code == 400 and r.json()["code"] == "UNKNOWN_MODE"
        r = await c.post("/v1/runs", json=BODY, headers=auth())
    assert r.status_code == 503 and r.json()["code"] == "SKILLS_INVALID"
    assert not [q for q, _ in pool.sql if q.startswith("INSERT INTO runs")]  # nothing recorded

    # test_unknown_user_and_missing_bundle
    c, _, _ = build([], [])
    async with c:
        r = await c.post("/v1/runs", json={**BODY, "user": "mallory"}, headers=auth())
        assert r.status_code == 400 and r.json()["code"] == "UNKNOWN_USER"
    c, _, _ = build([], [], pool=Pool(bundle=False))
    async with c:
        r = await c.post("/v1/runs", json=BODY, headers=auth())
    assert r.status_code == 503 and r.json()["code"] == "RUN_NOT_RECORDED"


async def test_timeout_ends_the_run(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runs, "RUN_TIMEOUT_S", 0.05)

    async def hang(*_a: Any, **_k: Any) -> dict[str, Any]:
        await asyncio.sleep(5)
        return {}

    c, _pool, fw = build([], [], plan_fn=hang)
    async with c:
        r = await c.post("/v1/runs", json=BODY, headers=auth())
    out = r.json()
    assert out["status"] == "failed" and out["error_code"] == "RUN_TIMEOUT"
    assert fw.ended == 1  # the firewall run was ended (capability revoked)


async def test_never_forwards_an_end_user_principal_and_orphans_fail() -> None:
    # test_never_forwards_an_end_user_principal
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(409, json={"code": "BUNDLE_CHANGED", "message": "changed"})

    fw = FirewallClient("http://fw", "test-secret", transport=httpx.MockTransport(handler))
    pool = Pool()

    async def load() -> Any:
        return CATALOG

    deps = Deps(
        fw, FakeContent({}), FakeExtractor(), pool, load, Scripted([]), select_all, {"mail": MAIL}
    )
    rt = Runtime(build_graph(deps, InMemorySaver()), deps)

    async def check(_: Any) -> None:
        return None

    app = create_app(secret="test-secret", pool=pool, runtime=rt, check_skills_fn=check)  # type: ignore[arg-type]
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://api"
    ) as c:
        r = await c.post(
            "/v1/runs",
            json={**BODY, "principal": "alice"},
            headers={**auth(), "X-Warden-Principal": "alice"},
        )
    assert r.json()["error_code"] == "BUNDLE_CHANGED"
    assert seen and all("x-warden-principal" not in q.headers for q in seen)

    # test_fail_orphans_marks_runs_even_when_end_run_fails
    from warden_api.approval_watch import fail_orphans

    ended: list[str] = []

    class P:
        async def fetch(self, *_a: Any) -> list[dict[str, str]]:
            return [{"id": "run_a", "status": "running"}, {"id": "run_b", "status": "running"}]

        async def fetchval(self, *_a: Any) -> str:
            return "RUN_INTERRUPTED"

    async def end(run_id: str) -> None:
        ended.append(run_id)
        if run_id == "run_a":
            raise RuntimeError("firewall down")

    assert await fail_orphans(P(), end) == 2 and ended == ["run_a", "run_b"]


def two_approval_plan() -> dict[str, Any]:
    def send(n: int) -> dict[str, Any]:
        return {
            "id": f"s{n}",
            "op": "call",
            "tool": "mail.send",
            "args": {"to": {"literal": "a@acme.test"}},
            "out": f"r{n}",
        }

    return {"steps": [send(1), send(2), answer({"literal": "sent"})]}


async def start_two_approvals() -> tuple[httpx.AsyncClient, Pool, FakeFW, str, Any]:
    results = [
        ToolCallResult("pending_approval", approval_id="ap_1"),
        allowed("v1"),
        ToolCallResult("pending_approval", approval_id="ap_2"),
        allowed("v2"),
    ]
    c, pool, fw = build([two_approval_plan()], results, poll=0.3)
    await c.__aenter__()
    out = (await c.post("/v1/runs", json=BODY, headers=auth())).json()
    assert out["approvals"][0]["approval_id"] == "ap_1", out
    return c, pool, fw, out["run_id"], c._transport.app.state.watcher  # type: ignore[attr-defined]


async def test_second_approval_after_a_manual_resume() -> None:
    # test_watcher_follows_a_second_approval_after_a_manual_resume
    c, pool, fw, run_id, watcher = await start_two_approvals()
    try:
        pool.by_id["ap_1"] = "approved"  # manual resume lands before the first poll tick
        r = await c.post(f"/v1/runs/{run_id}/resume", json={"approval_id": "ap_1"}, headers=auth())
        assert r.json()["status"] == "waiting_approval", r.json()
        assert r.json()["approvals"][0]["approval_id"] == "ap_2"
        assert watcher._targets[run_id] == "ap_2"  # the live task now follows the new approval
        assert watcher.active() == 1
        pool.by_id["ap_2"] = "approved"  # nobody calls resume again
        await until(pool, run_id, "completed")
    finally:
        await c.aclose()
    assert [x["approval_id"] for x in fw.calls if x["approval_id"]] == ["ap_1", "ap_2"]
    assert pool.status[run_id] == "completed" and fw.ended == 1
    await asyncio.sleep(0.05)
    assert watcher.active() == 0  # the finished task is forgotten

    # test_second_approval_expiry_after_a_manual_resume_times_out
    c, pool, fw, run_id, _ = await start_two_approvals()
    try:
        pool.by_id["ap_1"] = "approved"
        r = await c.post(f"/v1/runs/{run_id}/resume", json={"approval_id": "ap_1"}, headers=auth())
        assert r.json()["approvals"][0]["approval_id"] == "ap_2"
        pool.expired_ids.add("ap_2")  # still pending, past its expiry
        await until(pool, run_id, "failed")
    finally:
        await c.aclose()
    assert any(a[2] == "APPROVAL_TIMEOUT" for q, a in pool.sql if "ended_at = now()" in q)
    assert len(fw.calls) == 3 and fw.ended == 1  # the second call was never resubmitted
