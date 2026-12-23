"""Run views for the browser: the list, one run, a value reveal and the admin trace.

Visibility is `visible_run` everywhere: own runs, or any run for an admin, and a run the user may
not see is the same 404 as a missing one. Nothing here returns value content except the reveal
route, which asks the firewall with the session user as viewer (purpose view): a viewer who is
not a reader of the value gets `{"state": "withheld"}`, with no content, length or hash.
"""

import json
import logging
from datetime import datetime
from decimal import Decimal
from typing import Annotated, Any
from urllib.parse import quote

from fastapi import APIRouter, Depends, Query, Request, Response
from warden_common.errors import WardenError

from warden_api.plan.ask import label_of, question_of
from warden_api.rag_manifest import parse_manifest
from warden_api.results import result_of
from warden_api.web.app_state import pool_of, settings_of, viewer_of
from warden_api.web.deps import current_user, require_role
from warden_api.web.run_events import REF_KEYS
from warden_api.web.sessions import SessionUser
from warden_api.web.visibility import run_not_found, visible_run

log = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1")

LIST_MAX = 100
_EVENT_COLS = "seq, at, kind, tool, decision, code, message, refs, approval_id"


PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
PNG_MAX = 2_000_000  # bytes; a bigger file is not drawn
_PY_KEYS = {"exit_code", "stdout", "stderr", "files"}


def _iso(v: Any) -> str | None:
    return v.isoformat() if v is not None else None


def _refs(raw: Any) -> list[dict[str, Any]]:
    items = json.loads(raw) if isinstance(raw, str) else raw
    return [{k: r[k] for k in REF_KEYS if k in r} for r in items or []]


def _event(row: Any) -> dict[str, Any]:
    return {
        "seq": row["seq"],
        "at": _iso(row["at"]),
        "kind": row["kind"],
        "tool": row["tool"],
        "decision": row["decision"],
        "code": row["code"],
        "message": row["message"],
        "refs": _refs(row["refs"]),
        "approval_id": row["approval_id"],
    }


@router.get("/runs")
async def list_runs(
    request: Request,
    user: Annotated[SessionUser, Depends(current_user)],
    limit: Annotated[int, Query(ge=1, le=LIST_MAX)] = 50,
    before: datetime | None = None,
    before_id: Annotated[str | None, Query(max_length=100)] = None,
) -> dict[str, Any]:
    """Newest first; the next page is `before` (the last run's `started_at`) with `before_id` (its
    run id): runs that share that timestamp are ordered by id, so none is skipped. Admins see
    every run, everyone else their own."""
    rows = await (await pool_of(request)).fetch(
        "SELECT id, user_id, status::text AS status, source, started_at, ended_at,"
        " cached_from IS NOT NULL AS cached, error = 'RUN_CANCELLED' AS cancelled FROM runs"
        " WHERE ($1 OR user_id = $2) AND ($3::timestamptz IS NULL OR started_at < $3"
        " OR ($5::text IS NOT NULL AND started_at = $3 AND id < $5))"
        " ORDER BY started_at DESC, id DESC LIMIT $4",
        "admin" in user.roles,
        user.principal_id,
        before,
        limit,
        before_id,
    )
    return {
        "runs": [
            {
                "run_id": r["id"],
                "user_id": r["user_id"],
                "status": r["status"],
                "source": r["source"],
                "started_at": _iso(r["started_at"]),
                "ended_at": _iso(r["ended_at"]),
                "cached": r["cached"],
                "cancelled": bool(r["cancelled"]),
            }
            for r in rows
        ]
    }


def _plan_tools(plan_json: Any) -> list[str]:
    """Tool names of the plan's steps, in order. Never arguments."""
    if isinstance(plan_json, str):
        plan_json = json.loads(plan_json)
    steps = plan_json.get("steps", []) if isinstance(plan_json, dict) else []
    return [s["tool"] for s in steps if isinstance(s, dict) and isinstance(s.get("tool"), str)]


def _result(row: Any) -> dict[str, Any] | None:
    """`runs.result` for the browser: each missing value gets its fixed label and question. A run that
    was ended outside the graph (a time limit, a cancel) or before guided actions has none stored."""
    if row is None or row["ended_at"] is None:
        return None
    if row["result"] is None:
        return result_of(row["status"], row["error"]).to_json()
    result: dict[str, Any] = json.loads(row["result"])
    result.pop("sources", None)  # applied by the reveal route
    missing = [
        {**m, "label": label_of(m["tool"], m["arg"]), "question": question_of(m["tool"], m["arg"])}
        for m in result.get("missing") or []
    ]
    return {**result, "missing": missing}


async def _confirmation(request: Request, user: SessionUser, approvals: Any) -> Any:
    """The call the run's user has to confirm, with its exact arguments from the firewall. When they
    cannot be read there is nothing to confirm yet: the page asks again."""
    waiting = [a for a in approvals if a["kind"] == "user_confirm" and a["status"] == "pending"]
    if not waiting:
        return None
    a = waiting[-1]
    try:
        got = await request.app.state.firewall.approvals_call(
            "GET", f"/v1/approvals/{quote(a['id'], safe='')}", user.principal_id
        )
        args = got["args"]
        shown = {
            "recipient_iban": str(args["recipient_iban"]),
            "amount": f"{Decimal(str(args['amount'])):.2f}",
            "currency": str(args["currency"]),
            "memo": str(args.get("memo") or ""),
        }
    except (WardenError, KeyError, TypeError, ArithmeticError) as e:
        log.warning("confirmation %s not readable: %s", a["id"], type(e).__name__)
        return None
    return {
        "approval_id": a["id"],
        "tool": a["tool_name"],
        "args": shown,
        "expires_at": _iso(a["expires_at"]),
    }


@router.get("/runs/{run_id}")
async def get_run(
    run_id: str, request: Request, user: Annotated[SessionUser, Depends(current_user)]
) -> dict[str, Any]:
    """Status, the answer's parts as references (reveal each with the values route) and the
    run's approvals with their status. Seeing one's own approval status needs no approver role."""
    pool = await pool_of(request)
    run = await visible_run(pool, user, run_id)
    if run is None:
        raise run_not_found()
    answer = await pool.fetchrow(
        f"SELECT {_EVENT_COLS} FROM run_events WHERE run_id = $1 AND kind = 'answer'"
        " ORDER BY seq DESC LIMIT 1",
        run_id,
    )
    ended = await pool.fetchrow(
        "SELECT code FROM run_events WHERE run_id = $1 AND kind = 'run_ended'", run_id
    )
    approvals = await pool.fetch(
        "SELECT a.id, a.status::text AS status, a.expires_at, a.decided_at, a.comment, a.kind, td.tool_name"
        " FROM approvals a JOIN tool_calls tc ON tc.id = a.tool_call_id"
        " JOIN tool_definitions td ON td.id = tc.tool_definition_id"
        " WHERE tc.run_id = $1 ORDER BY a.expires_at, a.id",
        run_id,
    )
    plan = await pool.fetchrow(
        "SELECT planner_model, plan_json FROM plans WHERE run_id = $1 AND valid"
        " ORDER BY revision DESC LIMIT 1",
        run_id,
    )
    # when the saved answer was made (the origin run's end); the origin run itself is never returned
    cached_at = await pool.fetchval(
        "SELECT o.ended_at FROM runs r JOIN runs o ON o.id = r.cached_from WHERE r.id = $1", run_id
    )
    # the owner of a run that stopped on LLM_CONFIDENTIALITY_EXCEEDED may ask again with the local model
    # reading restricted data; never for another user's run, nor for a run that was itself confirmed
    confirm = run["user_id"] == user.principal_id and bool(
        await pool.fetchval(
            "SELECT status = 'failed' AND error = 'LLM_CONFIDENTIALITY_EXCEEDED'"
            " AND source = 'web' AND restricted_from IS NULL FROM runs WHERE id = $1",
            run_id,
        )
    )
    own = run["user_id"] == user.principal_id
    return {
        "run_id": run["id"],
        "user_id": run["user_id"],
        "status": run["status"],
        "result": _result(
            await pool.fetchrow(
                "SELECT result::text AS result, status::text AS status, error, ended_at"
                " FROM runs WHERE id = $1",
                run_id,
            )
        ),
        "confirmation": await _confirmation(request, user, approvals)
        if own and run["ended_at"] is None
        else None,
        "planner_model": plan["planner_model"] if plan else None,
        "plan_tools": _plan_tools(plan["plan_json"]) if plan else [],
        "source": run["source"],
        "cached": cached_at is not None,
        "cached_at": _iso(cached_at),
        "started_at": _iso(run["started_at"]),
        "ended_at": _iso(run["ended_at"]),
        "error_code": ended["code"] if ended else None,
        "can_confirm_restricted": confirm,
        "answer_parts": _refs(answer["refs"]) if answer else [],
        "approvals": [
            {
                "approval_id": a["id"],
                "tool": a["tool_name"],
                "kind": a["kind"],
                "status": a["status"],
                "expires_at": _iso(a["expires_at"]),
                "decided_at": _iso(a["decided_at"]),
                "comment": a["comment"] or None,  # the approver's words, shown as text
            }
            for a in approvals
        ],
    }


def _answer_steps(node: Any) -> list[dict[str, Any]]:
    """Every answer step of a plan, also inside branches and loops."""
    if isinstance(node, list):
        return [a for x in node for a in _answer_steps(x)]
    if not isinstance(node, dict):
        return []
    if node.get("op") == "answer":
        return [node]
    return [a for x in node.values() for a in _answer_steps(x)]


def _legacy_fields(plan: Any, n: int) -> list[str | None]:
    """The fields of an answer made before its event recorded them: from the plan, when that is
    certain (no part names a field, or one answer step with as many parts). Otherwise withheld."""
    answers = _answer_steps(plan.get("steps") if isinstance(plan, dict) else None)
    parts = [p if isinstance(p, dict) else {} for a in answers for p in a.get("parts") or []]
    if answers and not any("field" in p for p in parts):
        return [None] * n
    if len(answers) == 1 and len(parts) == n:
        return [p.get("field") for p in parts]
    return [""] * n


async def _answer_fields(pool: Any, run_id: str) -> tuple[list[str], list[str | None]]:
    """The answer's value ids and, by position, the field each part shows. The field was recorded
    with the part when the answer was made (the event's reference); an older event has none, see
    `_legacy_fields`. "": withheld, never shown whole. None: the part shows the whole value."""
    row = await pool.fetchrow(
        "SELECT e.refs::text AS refs, (SELECT p.plan_json::text FROM plans p"
        " WHERE p.run_id = COALESCE(r.cached_from, r.id) AND p.valid"
        " ORDER BY p.revision DESC LIMIT 1) AS plan"
        " FROM run_events e JOIN runs r ON r.id = e.run_id"
        " WHERE e.run_id = $1 AND e.kind = 'answer' ORDER BY e.seq DESC LIMIT 1",
        run_id,
    )
    if row is None or row["refs"] is None:
        return [], []
    items = _refs(row["refs"])
    ids = [r["value_id"] for r in items]
    if items and all("field" not in r for r in items):
        return ids, _legacy_fields(json.loads(row["plan"]) if row["plan"] else None, len(ids))
    return ids, [r.get("field", "") for r in items]


def _field_for(
    ids: list[str], fields: list[str | None], value_id: str, part: int | None
) -> str | None:
    """The field to show for this value: None = the whole value. The browser names the position;
    the value id there must be the requested one. Without a right position, a value that has any
    named field is withheld (""), never shown whole."""
    if part is not None and 0 <= part < len(ids) and ids[part] == value_id:
        return fields[part]
    named = [f for i, f in zip(ids, fields, strict=True) if i == value_id and f is not None]
    return "" if named else None


def _field_text(text: str, field: str) -> str | None:
    """The text of one field of a JSON object, or None when it is not there."""
    try:
        obj = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if not isinstance(obj, dict) or field not in obj:
        return None
    v = obj[field]
    return v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)


def _python_manifest(text: str) -> dict[str, Any] | None:
    """The output of a python run (exit code, stdout, stderr, files), or None for any other value."""
    try:
        m = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if not isinstance(m, dict) or not _PY_KEYS <= set(m):
        return None
    files = m["files"]
    if (
        not isinstance(m["exit_code"], int)
        or not isinstance(m["stdout"], str)
        or not isinstance(m["stderr"], str)
        or not isinstance(files, list)
        or not all(isinstance(f, dict) and isinstance(f.get("value"), str) for f in files)
    ):
        return None
    return m


async def _referenced(pool: Any, run_id: str, value_id: str) -> bool:
    return bool(
        await pool.fetchval(
            "SELECT EXISTS (SELECT 1 FROM run_events WHERE run_id = $1 AND refs @> $2::jsonb)",
            run_id,
            json.dumps([{"value_id": value_id}]),
        )
    )


PYEXEC_TOOL = "pyexec.run"


async def _pyexec_call(pool: Any, run_id: str, value_id: str) -> tuple[str, list[str]] | None:
    """(tool call id, runs to look in) when `value_id` is the output of a pyexec.run call of this run
    (or of the run a saved answer came from): judged from the database, never from the content."""
    runs = [
        r
        for r in (run_id, await pool.fetchval("SELECT cached_from FROM runs WHERE id = $1", run_id))
        if r
    ]
    tc = await pool.fetchval(
        "SELECT tc.id FROM tool_calls tc JOIN tool_definitions td ON td.id = tc.tool_definition_id"
        " WHERE tc.run_id = ANY($1::text[]) AND tc.output_value_id = $2 AND td.tool_name = $3"
        " AND tc.status IN ('succeeded', 'failed') LIMIT 1",
        runs,
        value_id,
        PYEXEC_TOOL,
    )
    return (tc, runs) if tc else None


async def _pyexec_child(pool: Any, call: tuple[str, list[str]], value_id: str) -> bool:
    """A stdout, stderr or file value that this call made (the firewall named it so when it stored it)."""
    tc, runs = call
    return bool(
        await pool.fetchval(
            'SELECT EXISTS (SELECT 1 FROM "values" v WHERE v.id = $1 AND v.run_id = ANY($2::text[])'
            " AND starts_with(v.producer_ref, $3))",
            value_id,
            runs,
            f"{PYEXEC_TOOL}#{tc}:",
        )
    )


async def _quoted(pool: Any, run_id: str, items: list[dict[str, str]]) -> list[dict[str, str]]:
    """The search hits whose document the answer quoted (a saved answer: its origin's). All of them
    when the run recorded none."""
    raw = await pool.fetchval(
        "SELECT (coalesce(o.result, r.result) -> 'sources')::text FROM runs r"
        " LEFT JOIN runs o ON o.id = r.cached_from WHERE r.id = $1",
        run_id,
    )
    used = set(json.loads(raw) or []) if raw else set()
    return [i for i in items if i["uri"] in used] or items


@router.get("/runs/{run_id}/values/{value_id}")
async def reveal_value(
    run_id: str,
    value_id: str,
    request: Request,
    user: Annotated[SessionUser, Depends(current_user)],
    part: Annotated[int | None, Query(ge=0, le=1000)] = None,
) -> dict[str, Any]:
    """Reveal one value the run references (in its events), to the session user as viewer.

    The run in the path makes the visibility check one lookup; a value the run never referenced
    is the same 404 as a missing one. The firewall decides `shown`/`withheld` from the value's
    effective readers (an admin who is not a reader is withheld too)."""
    pool = await pool_of(request)
    if await visible_run(pool, user, run_id) is None:
        raise run_not_found()
    if not await _referenced(pool, run_id, value_id):
        raise WardenError("NOT_FOUND", "value not found", 404)
    content = viewer_of(request)
    if content is None:
        raise WardenError("CONTENT_UNAVAILABLE", "content reveal is not configured", 503)
    try:
        text = await content.view(value_id, user.principal_id)
    except WardenError as e:
        if e.code == "READER_DENIED":
            return {"state": "withheld"}  # no content, no length, no hash
        if e.code == "VALUE_EXPIRED":
            return {"state": "expired"}
        raise
    if part is not None and (items := parse_manifest(text)) is not None:
        text = json.dumps(await _quoted(pool, run_id, items))
    field = _field_for(*await _answer_fields(pool, run_id), value_id, part)
    if field is not None:  # the part names one field: the rest of the value stays on the server
        picked = _field_text(text, field) if field else None
        return (
            {"state": "shown", "content": picked} if picked is not None else {"state": "withheld"}
        )
    py = _python_manifest(text)
    call = await _pyexec_call(pool, run_id, value_id) if py is not None else None
    if py is None or call is None:  # a lookalike from any other tool is plain text
        return {"state": "shown", "content": text}
    if not await _pyexec_child(pool, call, py["stdout"]):
        return {"state": "withheld"}
    py["files"] = [f for f in py["files"] if await _pyexec_child(pool, call, f["value"])]

    async def stream(vid: str) -> str:  # stdout/stderr go through the same reader check
        try:
            return await content.view(vid, user.principal_id)
        except WardenError:
            return ""

    images = [
        {"name": str(f.get("name", "")), "file_id": f["value"]}
        for f in py["files"]
        if str(f.get("name", "")).lower().endswith(".png")
    ]
    return {
        "state": "shown",
        "content": await stream(py["stdout"]),
        "python": {"failed": py["exit_code"] != 0, "images": images},
    }


@router.get("/runs/{run_id}/values/{value_id}/files/{file_id}")
async def reveal_file(
    run_id: str,
    value_id: str,
    file_id: str,
    request: Request,
    user: Annotated[SessionUser, Depends(current_user)],
) -> Response:
    """A PNG a python run made: only when the run references the output (`value_id`), the output
    names the file, the viewer may read both, and the bytes are a PNG of a sane size."""
    pool = await pool_of(request)
    content = viewer_of(request)
    if (
        await visible_run(pool, user, run_id) is None
        or not await _referenced(pool, run_id, value_id)
        or content is None
    ):
        raise WardenError("NOT_FOUND", "file not found", 404)
    try:
        ids, fields = await _answer_fields(pool, run_id)
        if _field_for(ids, fields, value_id, None) is not None:  # the answer shows one field only
            raise WardenError("NOT_FOUND", "file not found", 404)
        py = _python_manifest(await content.view(value_id, user.principal_id))
        call = await _pyexec_call(pool, run_id, value_id) if py is not None else None
        if (
            py is None
            or call is None
            or not await _pyexec_child(pool, call, file_id)
            or not any(
                f["value"] == file_id and str(f.get("name", "")).lower().endswith(".png")
                for f in py["files"]
            )
        ):
            raise WardenError("NOT_FOUND", "file not found", 404)
        data = await content.view_bytes(file_id, user.principal_id)
    except WardenError as e:
        if e.code in ("READER_DENIED", "VALUE_EXPIRED", "NOT_FOUND"):
            raise WardenError("NOT_FOUND", "file not found", 404) from e
        raise
    if not data.startswith(PNG_MAGIC) or len(data) > PNG_MAX:
        raise WardenError("NOT_FOUND", "file not found", 404)
    return Response(
        data,
        media_type="image/png",
        headers={
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; sandbox",
            "Cache-Control": "private, no-store",
        },
    )


@router.get("/runs/{run_id}/trace")
async def run_trace(
    run_id: str,
    request: Request,
    admin: Annotated[SessionUser, Depends(require_role("admin"))],
) -> dict[str, Any]:
    """Admin only: the run's events, tool calls, policy decisions and approvals, whether its audit
    chain verifies, and the Langfuse link. References, codes and labels only: no argument values
    and no `input_redacted`."""
    pool = await pool_of(request)
    run = await visible_run(pool, admin, run_id)
    if run is None:
        raise run_not_found()
    full = await pool.fetchrow("SELECT langfuse_trace_id FROM runs WHERE id = $1", run_id)
    events = await pool.fetch(
        f"SELECT {_EVENT_COLS} FROM run_events WHERE run_id = $1 ORDER BY seq", run_id
    )
    calls = await pool.fetch(
        "SELECT tc.id, tc.step_index, td.tool_name, tc.status, tc.error_code, tc.executor,"
        " tc.approval_id, tc.output_value_id, tc.created_at, tc.finished_at,"
        " CASE WHEN jsonb_typeof(tc.args_refs) = 'object'"
        "  THEN ARRAY(SELECT jsonb_object_keys(tc.args_refs) ORDER BY 1) ELSE '{}' END AS arg_names"
        " FROM tool_calls tc JOIN tool_definitions td ON td.id = tc.tool_definition_id"
        " WHERE tc.run_id = $1 ORDER BY tc.step_index, tc.created_at",
        run_id,
    )
    decisions = await pool.fetch(
        "SELECT id, tool_call_id, stage, effect::text AS effect, reasons, decided_at, chain_seq,"
        " encode(row_hash, 'hex') AS row_hash FROM policy_decisions"
        " WHERE run_id = $1 ORDER BY chain_seq",
        run_id,
    )
    approvals = await pool.fetch(
        "SELECT a.id, a.tool_call_id, a.status::text AS status, a.requested_from, a.decided_by,"
        " a.decided_at, a.expires_at FROM approvals a JOIN tool_calls tc ON tc.id = a.tool_call_id"
        " WHERE tc.run_id = $1 ORDER BY a.expires_at, a.id",
        run_id,
    )
    try:
        chain_ok: bool | None = await request.app.state.firewall.audit_ok(
            run_id, admin.principal_id
        )
    except WardenError as e:  # unknown is not "ok": the trace says null and why in the log
        log.warning("audit verify for %s unavailable: %s", run_id, e.code)
        chain_ok = None
    out: dict[str, Any] = {
        "run_id": run_id,
        "user_id": run["user_id"],
        "status": run["status"],
        "run_events": [_event(e) for e in events],
        "tool_calls": [
            {
                "tool_call_id": c["id"],
                "step": c["step_index"],
                "tool": c["tool_name"],
                "status": c["status"],
                "error_code": c["error_code"],
                "executor": c["executor"],
                "approval_id": c["approval_id"],
                "output_value_id": c["output_value_id"],
                "arg_names": list(c["arg_names"]),
                "created_at": _iso(c["created_at"]),
                "finished_at": _iso(c["finished_at"]),
            }
            for c in calls
        ],
        "policy_decisions": [
            {
                "id": d["id"],
                "tool_call_id": d["tool_call_id"],
                "stage": d["stage"],
                "effect": d["effect"],
                "reasons": list(d["reasons"]),
                "decided_at": _iso(d["decided_at"]),
                "chain_seq": d["chain_seq"],
                "row_hash": d["row_hash"],
            }
            for d in decisions
        ],
        "approvals": [
            {
                "approval_id": a["id"],
                "tool_call_id": a["tool_call_id"],
                "status": a["status"],
                "requested_from": a["requested_from"],
                "decided_by": a["decided_by"],
                "decided_at": _iso(a["decided_at"]),
                "expires_at": _iso(a["expires_at"]),
            }
            for a in approvals
        ],
        "audit_chain_ok": chain_ok,
    }
    base = settings_of(request).langfuse_public_url
    if base and full is not None and full["langfuse_trace_id"]:
        out["langfuse_url"] = (
            f"{base}/project/warden/traces/{quote(full['langfuse_trace_id'], safe='')}"
        )
    return out
