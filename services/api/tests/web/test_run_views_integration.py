# ruff: noqa: F811, F401
import json
import uuid
from typing import Any

import pytest
from run_fakes import seed_approval
from test_runs_integration import agent, make_user
from test_sessions_integration import ORIGIN, Noclose, login, pool, pw_hash, redis
from test_sse_integration import Env, env
from warden_api.web.app import WebSettings
from warden_common.errors import WardenError

pytestmark = pytest.mark.integration


class FakeView:
    """What the firewall's purpose=view does, for the api tests: readers per value (the Go tests
    cover the real decision). Records every read so the viewer can be checked."""

    def __init__(self, readers: dict[str, set[str] | str], text: str) -> None:
        self.readers, self.text = readers, text
        self.calls: list[tuple[str, str]] = []

    async def view(self, value_id: str, viewer: str) -> str:
        self.calls.append((value_id, viewer))
        r = self.readers[value_id]
        if r == "expired":
            raise WardenError("VALUE_EXPIRED", "gone", 410)
        if r != "public" and viewer not in r:
            raise WardenError("READER_DENIED", "no", 403)
        return self.text


class FakeAudit:
    ok: bool | None = True

    async def audit_ok(self, run_id: str, principal: str) -> bool:
        if self.ok is None:
            raise WardenError("AUDIT_UNAVAILABLE", "down", 503)
        return self.ok


async def test_run_views_trace_and_reveal(env: Env) -> None:
    owner, mine = await env.user()
    _, bob = await env.user()
    sec, sec_c = await env.user(["admin"])
    lena, lena_c = await env.user(["admin"])
    rid = await env.run(owner)

    def ref(v: str, label: str = "answer") -> dict[str, str]:
        return {"value_id": v, "label": label, "integrity": "trusted"}

    fin, pub, old, other, lit = (
        f"v_{k}_{uuid.uuid4().hex[:6]}" for k in ("fin", "pub", "old", "oth", "lit")
    )
    await env.emit(rid, "plan")
    plan = {"steps": [{"tool": "rag.search", "args": {"q": "SECRET-ARG"}}, {"tool": "mail.send"}]}
    await env.pool.execute(
        "INSERT INTO plans (id, run_id, revision, plan_json, planner_model, valid)"
        " VALUES ($1, $2, 1, $3::jsonb, 'fake-planner', true)",
        f"pl_{rid}",
        rid,
        json.dumps(plan),
    )
    await env.emit(rid, "step_result", refs=[ref(old, "out")])
    await env.emit(
        rid, "answer", refs=[{**ref(x), "field": None} for x in (lit, fin, pub, old)]
    )  # whole values
    await env.emit(rid, "run_ended", code="DONE")
    await seed_approval(env.pool, rid, f"ap_{rid}", "pending")
    await env.pool.execute("UPDATE runs SET langfuse_trace_id = 'abc123' WHERE id = $1", rid)
    audit, view = (
        FakeAudit(),
        FakeView(
            {fin: {owner, sec}, pub: "public", old: "expired", other: "public", lit: {owner}},
            "the text",
        ),
    )
    env.app.state.firewall, env.app.state.viewer = audit, view
    env.app.state.settings = WebSettings((ORIGIN,), langfuse_public_url="https://lf.test")

    await env.pool.execute(  # a later revision that failed validation is not shown
        "INSERT INTO plans (id, run_id, revision, plan_json, planner_model, valid)"
        " VALUES ($1, $2, 2, $3::jsonb, 'bad-planner', false)",
        f"pl2_{rid}",
        rid,
        json.dumps({"steps": [{"tool": "evil.tool"}]}),
    )

    # lists: own runs for an employee, everything for an admin; paging and bounds
    assert rid in [r["run_id"] for r in (await mine.get("/api/v1/runs")).json()["runs"]]
    assert rid not in [r["run_id"] for r in (await bob.get("/api/v1/runs")).json()["runs"]]
    assert rid in [r["run_id"] for r in (await sec_c.get("/api/v1/runs?limit=100")).json()["runs"]]
    started = (await mine.get("/api/v1/runs")).json()["runs"][0]["started_at"]
    older = await mine.get("/api/v1/runs", params={"before": started})
    assert older.status_code == 200 and rid not in [r["run_id"] for r in older.json()["runs"]]
    # runs that share a started_at page by id: none is skipped at the boundary
    twin = await env.run(owner)
    await env.pool.execute(
        "UPDATE runs SET started_at = (SELECT started_at FROM runs WHERE id = $1) WHERE id = $2",
        rid,
        twin,
    )
    big, small = max(rid, twin), min(rid, twin)
    page = await mine.get("/api/v1/runs", params={"before": started, "before_id": big})
    ids = [r["run_id"] for r in page.json()["runs"]]
    assert small in ids and big not in ids
    assert (await mine.get("/api/v1/runs?limit=101")).status_code == 422

    # one run: the owner and an admin see it, anyone else gets the missing run's 404
    got = (await mine.get(f"/api/v1/runs/{rid}")).json()
    assert got["status"] == "running" and got["user_id"] == owner  # the runs row, as inserted
    assert [p["value_id"] for p in got["answer_parts"]] == [lit, fin, pub, old]
    assert got["error_code"] == "DONE" and "content" not in str(got)
    assert got["planner_model"] == "fake-planner" and got["plan_tools"] == [
        "rag.search",
        "mail.send",
    ]
    assert "args" not in got and "SECRET-ARG" not in str(got)
    assert [(a["status"], a["tool"]) for a in got["approvals"]] == [("pending", "mail.send")]
    assert (await sec_c.get(f"/api/v1/runs/{rid}")).status_code == 200
    hidden, missing = await bob.get(f"/api/v1/runs/{rid}"), await bob.get("/api/v1/runs/zz-nope")
    assert (hidden.status_code, hidden.content) == (missing.status_code, missing.content)
    assert hidden.status_code == 404

    # trace: admin only
    for c in (mine, bob):
        r = await c.get(f"/api/v1/runs/{rid}/trace")
        assert r.status_code == 403 and r.json()["code"] == "ROLE_REQUIRED"
    t = (await sec_c.get(f"/api/v1/runs/{rid}/trace")).json()
    assert [e["kind"] for e in t["run_events"]] == ["plan", "step_result", "answer", "run_ended"]
    assert [c["tool"] for c in t["tool_calls"]] == ["mail.send"]
    assert [d["stage"] for d in t["policy_decisions"]] == ["S6"]
    assert [a["status"] for a in t["approvals"]] == ["pending"]
    assert t["audit_chain_ok"] is True
    assert t["langfuse_url"] == "https://lf.test/project/warden/traces/abc123"
    audit.ok = None  # the firewall cannot say: unknown, never "ok"
    assert (await sec_c.get(f"/api/v1/runs/{rid}/trace")).json()["audit_chain_ok"] is None
    await env.pool.execute("UPDATE runs SET langfuse_trace_id = NULL WHERE id = $1", rid)
    assert "langfuse_url" not in (await sec_c.get(f"/api/v1/runs/{rid}/trace")).json()

    # reveal: the viewer is the session user; a reader sees it, an admin who is not one does not
    def url(v: str) -> str:
        return f"/api/v1/runs/{rid}/values/{v}"

    shown = await mine.get(url(fin))
    assert shown.json() == {"state": "shown", "content": "the text"}
    # the planner's literal answer text is a value too: the owner reads it, an admin who is not a reader cannot
    assert (await mine.get(url(lit))).json() == {"state": "shown", "content": "the text"}
    assert (await lena_c.get(url(lit))).json() == {"state": "withheld"}
    assert (await sec_c.get(url(fin))).json()["state"] == "shown"
    withheld = await lena_c.get(url(fin))
    assert withheld.status_code == 200 and withheld.json() == {"state": "withheld"}
    assert (await lena_c.get(url(pub))).json()["state"] == "shown"
    assert (await mine.get(url(old))).json() == {"state": "expired"}
    assert [c[1] for c in view.calls] == [
        owner,
        owner,
        lena,
        sec,
        lena,
        lena,
        owner,
    ]  # the session user
    # not the owner of the run: 404 (same as missing); a value the run never referenced: 404
    before = len(view.calls)
    assert (await bob.get(url(fin))).status_code == 404
    assert (await mine.get(url(other))).status_code == 404
    assert (await mine.get(f"/api/v1/runs/zz-nope/values/{fin}")).status_code == 404
    assert len(view.calls) == before  # the firewall was never asked


class FakeContent:
    """Text per value id, bytes per file id; every read is reader-checked like FakeView."""

    def __init__(self, texts: dict[str, str], blobs: dict[str, bytes]) -> None:
        self.texts, self.blobs = texts, blobs

    async def view(self, value_id: str, viewer: str) -> str:
        return self.texts[value_id]

    async def view_bytes(self, value_id: str, viewer: str) -> bytes:
        return self.blobs[value_id]


async def test_reveal_field_python_and_comment(env: Env) -> None:
    owner, mine = await env.user()
    rid = await env.run(owner)
    hr, py = f"v_hr_{uuid.uuid4().hex[:6]}", f"v_py_{uuid.uuid4().hex[:6]}"
    out, err, png, svg = (f"v_{k}_{uuid.uuid4().hex[:6]}" for k in ("o", "e", "png", "svg"))
    plan = {
        "steps": [
            {
                "op": "answer",
                "parts": [
                    {"ref": "$me", "field": "salary"},
                    {"ref": "$me", "field": "home"},
                    {"ref": "$p"},
                ],
            }
        ]
    }
    await env.pool.execute(
        "INSERT INTO plans (id, run_id, revision, plan_json, planner_model, valid)"
        " VALUES ($1, $2, 1, $3::jsonb, 'm', true)",
        f"pl_{rid}",
        rid,
        json.dumps(plan),
    )

    def ref(v: str, *field: str | None) -> dict[str, Any]:  # the field recorded with the part
        return {
            "value_id": v,
            "label": "answer",
            "integrity": "trusted",
            **({"field": field[0]} if field else {}),
        }

    unk = f"v_unk_{uuid.uuid4().hex[:6]}"
    await env.emit(
        rid,
        "answer",
        refs=[ref(hr, "salary"), ref(hr, "home"), ref(py, None), ref(unk)],  # `unk`: no field known
    )
    manifest = {
        "exit_code": 1,
        "stdout": out,
        "stderr": err,
        "files": [{"name": "c.png", "value": png}, {"name": "c.svg", "value": svg}],
    }
    env.app.state.viewer = FakeContent(
        {
            hr: json.dumps({"salary": 90000, "home": "SECRET-ADDRESS"}),
            py: json.dumps(manifest),
            out: "hi",
        },
        {png: b"\x89PNG\r\n\x1a\n" + b"x" * 20, svg: b"<svg onload=alert(1)>"},
    )
    fake, evil = f"v_fake_{uuid.uuid4().hex[:6]}", f"v_evil_{uuid.uuid4().hex[:6]}"
    # the firewall's records: pyexec.run's output and what it stored for it (a lookalike has none)
    await env.pool.execute(
        "INSERT INTO tool_servers (id, name, transport, image_digest, sandbox_profile_id, owner_id)"
        " VALUES ('zz-web-srv', 'zz-web-srv', 'streamable_http', 'sha256:x', 'tool-readonly', 'sec')"
        " ON CONFLICT DO NOTHING"
    )
    await env.pool.execute(
        "INSERT INTO tool_definitions (id, server_id, tool_name, version, description, input_schema,"
        " definition_sha256, risk) VALUES ('zz-web-pydef', 'zz-web-srv', 'pyexec.run', 1, 'd', '{}',"
        " '\\x02', 'high') ON CONFLICT DO NOTHING"
    )
    tc = f"tc_py_{uuid.uuid4().hex[:8]}"
    await env.pool.execute(
        "INSERT INTO tool_calls (id, run_id, step_index, tool_definition_id, args_refs, status,"
        " output_value_id) VALUES ($1, $2, 1, 'zz-web-pydef', '{}', 'succeeded', NULL)",
        tc,
        rid,
    )
    for vid, ref_ in (
        (py, tc),
        (out, f"{tc}:stdout"),
        (err, f"{tc}:stderr"),
        (png, f"{tc}:file:c.png"),
        (svg, f"{tc}:file:c.svg"),
        (fake, "mail.read#other"),
    ):
        await env.pool.execute(
            'INSERT INTO "values" (id, run_id, producer_kind, producer_ref, integrity, confidentiality,'
            " readers, value_type, inline_content, content_sha256, content_len, expires_at) VALUES ($1, $2,"
            " 'tool_output', $3, 'trusted', 'internal', '{}', 'text', '\\x00', '\\x00', 1,"
            " now() + interval '1 day')",
            vid,
            rid,
            ref_ if vid == fake else f"pyexec.run#{ref_}",
        )
    await env.pool.execute("UPDATE tool_calls SET output_value_id = $2 WHERE id = $1", tc, py)
    url = f"/api/v1/runs/{rid}/values/{hr}"
    one, two = await mine.get(url, params={"part": 0}), await mine.get(url, params={"part": 1})
    assert one.json()["content"] == "90000" and two.json()["content"] == "SECRET-ADDRESS"
    assert "SECRET" not in one.text
    env.app.state.viewer.texts[unk] = "WHOLE-VALUE-SECRET"
    unk_r = await mine.get(f"/api/v1/runs/{rid}/values/{unk}")
    assert unk_r.json() == {"state": "withheld"} and "SECRET" not in unk_r.text  # field unknown
    for q in ({}, {"part": 2}, {"part": 99}):  # no or wrong position: withheld, never whole
        w = await mine.get(url, params=q)
        assert w.json() == {"state": "withheld"} and "SECRET" not in w.text
    r = (await mine.get(f"/api/v1/runs/{rid}/values/{py}", params={"part": 2})).json()
    assert r["content"] == "hi" and r["python"]["failed"] is True
    assert [i["file_id"] for i in r["python"]["images"]] == [png]  # no svg
    # a lookalike manifest from another tool is plain text: its ids reach no URL and no file route
    env.app.state.viewer.texts[fake] = json.dumps(
        {
            **manifest,
            "stdout": "../runs/run_other/steps/3/outcome#",
            "files": [{"name": "a.png", "value": evil}],
        }
    )
    await env.emit(rid, "step_result", refs=[ref(fake)])
    lk = (await mine.get(f"/api/v1/runs/{rid}/values/{fake}")).json()
    assert lk["state"] == "shown" and "python" not in lk and "../runs" in lk["content"]
    assert (await mine.get(f"/api/v1/runs/{rid}/values/{fake}/files/{evil}")).status_code == 404
    img = await mine.get(f"/api/v1/runs/{rid}/values/{py}/files/{png}")
    assert img.status_code == 200 and img.headers["content-type"] == "image/png"
    assert img.headers["x-content-type-options"] == "nosniff"
    assert (await mine.get(f"/api/v1/runs/{rid}/values/{py}/files/{svg}")).status_code == 404
    env.app.state.viewer.blobs[png] = b"<html>"  # not a PNG: never served
    assert (await mine.get(f"/api/v1/runs/{rid}/values/{py}/files/{png}")).status_code == 404

    await seed_approval(env.pool, rid, f"ap_{rid}", "rejected")
    await env.pool.execute(
        "UPDATE approvals SET comment = 'wrong amount' WHERE id = $1", f"ap_{rid}"
    )
    got = (await mine.get(f"/api/v1/runs/{rid}")).json()
    assert got["approvals"][0]["comment"] == "wrong amount"
