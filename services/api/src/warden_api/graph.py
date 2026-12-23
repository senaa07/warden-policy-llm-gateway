"""The Warden run graph (design 7.1):

start -(my access)-> finalize, or
start -> select_skills -> plan -> validate_plan -> execute_step -(approve)-> execute_step ... -> finalize,
where select_skills first asks the local model whether the question is on topic, and `approve` waits for
the user's own confirmation or for an approver. finalize words the result (guided actions).
One plan per run (user decision): an invalid plan, a block, a failure or a local error ends the
run with its code.

State is plain JSON and is checkpointed (Postgres in production). It holds handles and metadata
only: never the capability and never rendered value content (the answer is a list of descriptors,
rendered at response time). The capability waits in `Deps.capabilities` (`capability_store`: sealed
in Redis, shared by every copy of the api), never in the state. The checkpoints of a run are deleted
once it has
ended (`run_cleanup`). Failures end the run with a stable code, never
with exception text.
"""

import asyncio
import contextvars
import copy
import functools
import json
import logging
import time
from collections import Counter
from collections.abc import (
    AsyncIterator,
    Awaitable,
    Callable,
    Hashable,
    Iterable,
    Mapping,
    Sequence,
)
from contextlib import asynccontextmanager, nullcontext
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, TypedDict, cast

import asyncpg
import psycopg
from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
from langgraph.errors import GraphBubbleUp, GraphInterrupt
from langgraph.graph import END, StateGraph
from langgraph.types import Command, interrupt
from psycopg import AsyncConnection
from psycopg.rows import DictRow, dict_row
from psycopg_pool import AsyncConnectionPool
from warden_common.codes import code_of
from warden_common.errors import WardenError
from warden_common.tracing import tracing_enabled

from warden_api.cache import Cache, Sealer
from warden_api.capability_store import CapabilityStore, MemoryCapabilities
from warden_api.content import ContentClient
from warden_api.executor import (
    NOTHING_FOUND,
    TRANSFER_TOOL,
    Executor,
    ExternalTools,
    RagSearcher,
    RunStop,
    StepRetry,
    action_of,
    initial_tasks,
    receipt_of,
    render_answer,
    without_empty_lists,
    without_sources,
)
from warden_api.extractor import NOT_FOUND, Extractor, ModelBusy
from warden_api.firewall_client import FirewallClient, RunStart, ValueMeta
from warden_api.my_access import HELP_TEXT, is_greeting, is_my_access, my_access_text
from warden_api.plan.fallback import document_search_plan
from warden_api.plan.validate import Catalog, validate
from warden_api.planner import PLANNERS
from warden_api.results import ACTIONS, Result, fixed_text, later_text, result_of
from warden_api.run_cleanup import forget_quietly
from warden_api.run_leases import RunLeases
from warden_api.second_round import SecondRound, is_eval_agent
from warden_api.skills import Selection, Skill
from warden_api.spans import code_of_reason, flag_message, span
from warden_api.stages import Busy
from warden_api.topic import OFF_TOPIC_TEXT, Topic
from warden_api.web.run_events import label_refs

log = logging.getLogger(__name__)


class LostClaim(GraphBubbleUp):
    """The step this code runs for is no longer ours (its lease went to another owner): write
    nothing more. A GraphBubbleUp so that no node guard turns it into a failed run."""


# The broker's check "is my claim still mine" for the step being executed (None outside the broker:
# the eval harness and the tests that run a whole graph). Set per step by `driver.StepDriver`.
FENCE: contextvars.ContextVar[Callable[[], Awaitable[bool]] | None] = contextvars.ContextVar(
    "warden_fence", default=None
)


# The attempt number of the step being executed (the broker's claim); 1 outside the broker.
ATTEMPT: contextvars.ContextVar[int] = contextvars.ContextVar("warden_attempt", default=1)


def _busy(e: WardenError) -> None:
    """A busy model server is no failure of the run: in the broker the step goes back and the stage
    limit is halved (`stages.Busy`). In process (the eval) it stays the run's own failure."""
    if e.code == "MODEL_BUSY" and FENCE.get() is not None:
        raise Busy() from None


# The claim (run_id, seq, owner) whose row the checkpoint saver locks while it writes (set per step by
# `driver.StepDriver`). A write with neither a claim nor UNFENCED is refused: running without a
# claim is a choice (service runs, the eval) that says so, never an accident.
CLAIM: contextvars.ContextVar[tuple[str, int, Any] | None] = contextvars.ContextVar(
    "warden_claim", default=None
)
UNFENCED: contextvars.ContextVar[bool] = contextvars.ContextVar("warden_unfenced", default=False)


async def fence() -> None:
    """Before any write outside the checkpoint: raise LostClaim when the claim is not ours."""
    check = FENCE.get()
    if check is not None and not await check():
        raise LostClaim()


def stage_of(node: str, values: Mapping[str, Any]) -> str:
    """The stage that runs a node, from the checkpoint and never from a message."""
    # select_skills asks the local model for the topic: it waits in the model queue like a plan, a
    # step of its own, so topic checks that wait together run together (the model reuses their prompt)
    if node in ("select_skills", "plan", "plan_round2"):
        return "plan"
    if node == "execute_step":
        todo = values.get("todo") or []
        task = todo[0] if todo else {}
        return (
            "extract" if task.get("t") == "step" and task["step"].get("op") == "extract" else "tool"
        )
    return "control"


QUERY_REF = "$query"
PLAN_INSERT = (
    "INSERT INTO plans (id, run_id, revision, plan_json, planner_model, valid,"
    " validation_errors, skills, skills_method)"
    " VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7::jsonb, $8::text[], $9)"
    " ON CONFLICT (id) DO NOTHING"  # a repeated step records the same plan from its checkpoint
)


class EventSink(Protocol):
    """The run trace (`RunEvents`): references and labels only, never content or arguments."""

    async def emit(
        self,
        run_id: str,
        kind: str,
        *,
        tool: str | None = None,
        decision: str | None = None,
        code: str | None = None,
        message: str | None = None,
        approval_id: str | None = None,
        refs: Iterable[Mapping[str, Any]] = (),
    ) -> int: ...


class Pool(Protocol):
    async def execute(self, query: str, *args: Any) -> Any: ...
    async def fetchval(self, query: str, *args: Any) -> Any: ...


PlanFn = Callable[..., Awaitable[dict[str, Any]]]
# (trusted query, agent capability tools, approved catalog tools) -> Selection | NO_SKILL_MATCH
# plus `areas=`: the skills the topic check named
SelectFn = Callable[..., Awaitable[Selection]]
TopicFn = Callable[[str, str], Awaitable[Topic]]  # (question, run id)
TellFn = Callable[[Result, str, str], Awaitable[str]]
TELL_TIMEOUT_S = 15.0  # inside the control stage's 30 s; then the fixed text


@dataclass
class Deps:
    firewall: FirewallClient
    content: ContentClient
    extractor: Extractor
    pool: Pool
    load_catalog: Callable[[], Awaitable[Catalog]]
    plan_fn: PlanFn
    select_fn: SelectFn
    skills: Mapping[str, Skill] = field(default_factory=dict)  # name -> skill (guide bodies)
    # run id -> token; the service wires the Redis store, shared by all copies
    capabilities: CapabilityStore = field(default_factory=MemoryCapabilities, repr=False)
    # who executes a run in process; the service wires the Redis leases, seen by all copies
    leases: RunLeases = field(default_factory=RunLeases, repr=False)
    # set by the service: a web run is executed by the broker only, never in process (fail closed)
    broker_only: bool = False
    locks: dict[str, asyncio.Lock] = field(default_factory=dict, repr=False)  # per-run resume
    rendered: dict[str, list[dict[str, Any]]] = field(default_factory=dict, repr=False)
    # Eval adapter only (AgentDojo): run executor=external tools in this process, and (C5) give the
    # planner one more round with raw content. The production wiring (runtime.make_deps) has
    # neither; a SecondRound with a non-agentdojo agent fails the run (SECOND_ROUND_FORBIDDEN).
    external: ExternalTools | None = None
    rag: RagSearcher | None = None  # production: the api's own rag.search (executor=external)
    second_round: SecondRound | None = None
    # production wiring only (None in the eval): the topic check, and the wording of a run's result
    topic_fn: TopicFn | None = None
    tell_fn: TellFn | None = None
    events: EventSink | None = None  # the web run trace; None: nothing is traced
    # (approval id, tool, requester, risk tier) -> the Slack notice queue; web runs only
    notify: Callable[[str, str, str, str], Awaitable[None]] | None = None
    cache: Cache | None = None  # the answer cache (production wiring only); None: no caching
    sealer: Sealer | None = None
    # run id -> AnswerCtx (web runs of this process that may use the saved-answer cache); never
    # checkpointed: a resumed run has none and so saves nothing
    answers: dict[str, Any] = field(default_factory=dict, repr=False)
    # run id -> the RunStart of a run whose firewall start was already done by a saved-answer hit that
    # then fell back: the graph must not start it again (start is single-use)
    prestarted: dict[str, Any] = field(default_factory=dict, repr=False)


class RunState(TypedDict, total=False):
    run_id: str
    source: str  # 'web' runs are traced (run_events); anything else is not
    agent_id: str
    user_id: str
    query: str
    planner: str
    capability_tools: list[str]
    restricted: bool  # the user confirmed after LLM_CONFIDENTIALITY_EXCEEDED (runs.restricted_from)
    skills: list[str]  # selected skill names (recorded in plans.skills)
    skill_method: str  # trigger | default (no trigger word: the document search)
    plan_errors: list[dict[str, str]]  # validator codes and paths for the one second try
    selected_tools: list[str]  # what the planner may use: skills' tools ∩ capability ∩ approved
    query_value_id: str
    started: bool
    route: str
    status: str  # completed | failed | halted
    error_code: str
    plan: dict[str, Any]
    revision: int
    todo: list[dict[str, Any]]
    env: dict[str, str]
    step_no: int
    executed: int
    answer: list[dict[str, Any]]  # descriptors (literal | ref, field), never content
    pending_args: dict[str, Any] | None
    approval_id: str
    resubmit: bool
    round: int  # 1, or 2 in the eval-only second planner round
    pending_tool: str  # catalog-validated tool of the call waiting for approval
    approval_kind: str  # user_confirm | approver: who decides the waiting call
    areas: list[str]  # the topic check's skill names
    off_topic: bool
    missing: list[dict[str, str]]  # [{tool, arg, question}]: what the user has to add
    not_available: bool
    # what acted in this run: {tool, ref: result value id, args, approved}; a str is a transfer
    receipts: list[Any]
    balance: str  # value id of the company balance this run read
    sources: list[str]  # uris of the documents the answer quoted
    blocked: list[dict[str, Any]]  # [{step, code, safe_message}]: the firewall's own words only


def _traced(deps: Deps, s: RunState) -> bool:
    return deps.events is not None and s.get("source") == "web"


async def _emit(deps: Deps, run_id: str, kind: str, **fields: Any) -> None:
    """Append a trace event; a trace failure never stops or changes a run."""
    if deps.events is None:
        return
    await fence()
    try:
        await deps.events.emit(run_id, kind, **fields)
    except LostClaim:
        raise
    except Exception as e:  # noqa: BLE001 - only the class is logged
        log.warning("event %s of %s not recorded: %s", kind, run_id, type(e).__name__)


async def _emit_refs(
    deps: Deps, s: RunState, kind: str, named: Sequence[tuple[Any, ...]], **fields: Any
) -> None:
    """A traced event with the labels of `named` values; non-web runs cost nothing."""
    if not _traced(deps, s):
        return
    run_id = s["run_id"]
    await _emit(deps, run_id, kind, refs=await label_refs(deps.firewall, named), **fields)


async def _answer_refs(deps: Deps, s: RunState) -> list[tuple[str, str, str | None]]:
    """The answer's parts as value ids, in order, for the `answer` event. A literal part (text the
    planner wrote) is stored as a firewall value derived from the run's query: the firewall labels
    it (trusted, internal, readers the run's user), so a reopened run shows it through the viewer's
    reader check like any other part. A part that cannot be stored is left out and logged."""
    out: list[tuple[str, str, str | None]] = []
    # Each ref carries the field its part names (None: the whole value), recorded here, when the
    # answer is made, so the reveal never has to guess it from the plan.
    # The firewall labels the text like its parent, the query: trusted. That is only true while
    # the planner saw no content. The eval-only C5 second round feeds it raw content, so such a
    # run (or any run wired for it) stores no literal at all.
    planner_blind = deps.second_round is None and s.get("round", 1) == 1
    for p in s["answer"]:
        if "ref" in p:
            out.append(("answer", p["ref"], p.get("field")))
        elif "literal" in p and (planner_blind or p.get("worded")):
            lit = p["literal"]
            text = lit if isinstance(lit, str) else json.dumps(lit, ensure_ascii=False)
            try:
                vid = await deps.firewall.derive(
                    # a text about a receipt or a balance keeps that value's label too
                    [s["query_value_id"], *p.get("parents", [])],
                    text,
                    "text",
                    "composed",
                    s["run_id"],
                )
            except Exception as e:  # noqa: BLE001 - the run's own result is already decided
                log.warning("answer text of %s not stored: %s", s["run_id"], type(e).__name__)
                continue
            out.append(("answer", vid, None))
    return out


def _with_final_answer(plan: Any) -> Any:
    """A plan whose last step is not an answer gets one with the last result (added by the code, no
    model). Only when that last step is a call or extract with an `out`; anything else is left to
    the validator."""
    steps = plan.get("steps") if isinstance(plan, dict) else None
    if not (isinstance(steps, list) and steps and isinstance(steps[-1], dict)):
        return plan
    last = steps[-1]
    out = last.get("out")
    if last.get("op") in ("call", "extract") and isinstance(out, str) and out:
        ids = {x.get("id") for x in steps if isinstance(x, dict)}
        sid = "answer_auto" if "answer_auto" not in ids else "answer_auto_2"
        return {
            **plan,
            "steps": [*steps, {"id": sid, "op": "answer", "parts": [{"ref": f"${out}"}]}],
        }
    return plan


def _declare_restricted(node: Any) -> None:
    """Set `restricted: true` on every extract step (nested ones too), in place. The user confirmed
    it after a stop; the declaration goes through the validator and the plan record like a planner's."""
    if isinstance(node, dict):
        if node.get("op") == "extract":
            node["restricted"] = True
        for k in ("steps", "body"):  # steps only: never into literals, args or schemas
            _declare_restricted(node.get(k))
        if isinstance(node.get("cases"), dict):
            for body in node["cases"].values():
                _declare_restricted(body)
    elif isinstance(node, list):
        for v in node:
            _declare_restricted(v)


def _no_plan(s: RunState, out: Mapping[str, Any]) -> dict[str, Any] | None:
    """What follows a planner reply that is no plan (None: it is a plan). Missing values end the run
    with the questions. A refusal is not believed at once: the planner is asked once more, then the
    documents are searched when they may hold the answer; only then the run says not available."""
    if out.get("kind") == "needs_detail":
        return {"route": "finalize", "status": "completed", "missing": out["missing"]}
    if out.get("kind") == "no_payment":  # asked once more; never reported as done
        if s["revision"] == 0:
            return {
                "route": "plan",
                "revision": 1,
                "plan_errors": [{"code": "NO_PAYMENT", "path": "/steps"}],
            }
        return {"route": "finalize", "status": "completed", "not_available": True}
    if out.get("kind") != "not_available":
        return None
    if s["revision"] == 0:
        return {
            "route": "plan",
            "revision": 1,
            "plan_errors": [{"code": "NO_CALL", "path": "/steps"}],
        }
    areas = s.get("areas") or []
    searchable = s.get("round", 1) == 1 and "rag.search" in s["selected_tools"]
    if searchable and (not areas or "rag" in areas):
        return {
            "route": "validate_plan",
            "plan": document_search_plan(s["query"]),
            "revision": s["revision"] + 1,
            "plan_errors": [],
        }
    return {"route": "finalize", "status": "completed", "not_available": True}


async def _tell(deps: Deps, s: RunState, result: Result) -> str:
    """The result in the user's words: the local model, checked by code, or the fixed text."""
    if result.outcome == "off_topic":
        return OFF_TOPIC_TEXT
    if deps.tell_fn is not None:
        try:
            async with asyncio.timeout(TELL_TIMEOUT_S):
                return await deps.tell_fn(result, s["query"], s["run_id"])
        except Exception as e:  # noqa: BLE001 - the fixed text is always right
            log.warning("result of %s not worded: %s", s["run_id"], type(e).__name__)
    return fixed_text(result, {})


def _ran(s: RunState) -> list[dict[str, Any]]:
    """The run's receipts. A checkpoint from before actions were named holds transfer ids only."""
    return [
        {"tool": TRANSFER_TOOL, "ref": r, "args": {}, "approved": False}
        if isinstance(r, str)
        else r
        for r in s.get("receipts") or []
    ]


async def _worded(deps: Deps, s: RunState, result: Result) -> list[dict[str, Any]] | None:
    """The answer's parts when code words the result; None: the plan's own answer stands. What
    acted is always named first, also when a later step failed: nobody may do it twice."""
    ran, balance = _ran(s), s.get("balance", "")
    answer = s.get("answer") or []
    done = Result("done", "OK")
    if ran:
        facts: list[dict[str, Any]] = []
        parents = [e["ref"] for e in ran]
        for e in ran:
            if e["tool"] == TRANSFER_TOOL:
                f = await receipt_of(deps.content, s["run_id"], e["ref"])
                if f and e["approved"]:
                    f = {**f, "approved": "yes"}
            else:
                f, used = await action_of(deps.content, s["run_id"], e)
                parents += used  # the sentence names them, so it carries their labels
            facts.append(f)
        unread = "A transfer was sent. Check the transactions before you send it again."
        texts = [fixed_text(done, f) if f else unread for f in facts]
        rest = [p for p in answer if "ref" in p and p["ref"] not in parents[: len(ran)]]
        # what else happened: a later failure, or "nothing found" when there is nothing to show
        if result.outcome != "done" and (s.get("status") != "completed" or not rest):
            texts.append(later_text(result))
        text = "\n".join(texts)
        parents = list(dict.fromkeys(parents))
        return [
            {"literal": text, "worded": True, "from_retrieved_content": False, "parents": parents},
            *rest,
        ]
    if result.outcome == "done":
        if not balance or not any(p.get("ref") == balance for p in answer):
            return None
        facts_ = await receipt_of(deps.content, s["run_id"], balance)
        if not facts_:
            return None
        text = fixed_text(done, facts_)
        rest = [p for p in answer if "ref" in p and p["ref"] != balance]
        return [
            {
                "literal": text,
                "worded": True,
                "from_retrieved_content": False,
                "parents": [balance],
            },
            *rest,
        ]
    ended_well = result.outcome in ("off_topic", "needs_detail", "not_available", "not_found")
    if not ended_well and deps.tell_fn is None:  # the eval reads the code itself
        return None
    return [
        {
            "literal": await _tell(deps, s, result),
            "worded": True,
            "from_retrieved_content": False,
        }
    ]


async def _capability(deps: Deps, s: RunState) -> str:
    """The run's capability. None stored (never kept, expired: the run waited between steps, or
    unreadable): the firewall issues a new one for this running run, user and agent. Its refusal
    (RUN_ENDED, AGENT_SUSPENDED, a disabled user, ...) is raised as it is."""
    run_id = s["run_id"]
    have = await deps.capabilities.get(run_id)
    if have is not None:
        return have
    new = await deps.firewall.reissue_capability(run_id, s["agent_id"], s["user_id"])
    await deps.capabilities.put(run_id, new)
    return new


def _tools_of(plan: Any) -> set[str]:
    """Every tool named anywhere in a plan (bodies of for_each and if_enum included)."""
    out: set[str] = set()
    todo: list[Any] = [plan]
    while todo:
        x = todo.pop()
        if isinstance(x, dict):
            if isinstance(x.get("tool"), str):
                out.add(x["tool"])
            todo.extend(x.values())
        elif isinstance(x, list):
            todo.extend(x)
    return out


async def _drop_answer_ctx(deps: Deps, run_id: str) -> Any:
    """Forget the run's cache context and release its lead (any end, pause or non-cacheable plan)."""
    ctx = deps.answers.pop(run_id, None)
    if ctx is not None:
        await ctx.release()
    return ctx


def _narrow(catalog: Catalog, tools: Sequence[str]) -> Catalog:
    allowed = set(tools)
    return Catalog({n: t for n, t in catalog.tools.items() if n in allowed})


def _fail(code: str, status: Literal["failed", "halted"] = "failed") -> dict[str, Any]:
    return {"route": "finalize", "status": status, "error_code": code}


class Node(Protocol):
    def __call__(self, state: RunState) -> Awaitable[dict[str, Any]]: ...


DB_DOWN = (
    asyncpg.exceptions.PostgresConnectionError,
    asyncpg.exceptions.CannotConnectNowError,
    asyncpg.InterfaceError,
    psycopg.OperationalError,
    ConnectionError,
)


def _guard(name: str, fn: Node) -> Node:
    """Last resort: an unexpected exception ends the run through finalize (failed, firewall run
    ended, capability dropped). Only the exception class is logged: its text may hold content."""

    @functools.wraps(fn)
    async def inner(state: RunState) -> dict[str, Any]:
        try:
            return await fn(state)
        except GraphBubbleUp:  # interrupt / control flow
            raise
        except ModelBusy:
            if FENCE.get() is not None:  # in the broker: the step goes back, the limit is halved
                raise Busy() from None
            return _fail("EXTRACTION_FAILED")
        except StepRetry as e:
            if FENCE.get() is not None:  # in the broker: the step is tried again
                raise
            return _fail(e.code)  # in process: no next attempt
        except DB_DOWN as e:  # Postgres restarts or blips: back off and go on, never end the run
            log.warning("node %s: database unavailable: %s", name, type(e).__name__)
            if FENCE.get() is not None:
                raise StepRetry("INTERNAL_ERROR") from None
            return _fail("INTERNAL_ERROR")
        except Exception as e:  # noqa: BLE001 - fail closed through finalize
            log.error("node %s failed unexpectedly: %s", name, type(e).__name__)
            return _fail("INTERNAL_ERROR")

    return inner


async def _approval_facts(deps: Deps, approval_id: str) -> dict[str, Any]:
    """The approval's reason codes and who decided it (a principal id), from Warden's own record.
    Best effort: tracing never waits long for it or changes the run."""
    if not tracing_enabled():
        return {}
    try:
        async with asyncio.timeout(0.2):
            raw = await deps.pool.fetchval(
                "SELECT jsonb_build_object('reasons', reasons, 'decided_by', decided_by)::text"
                " FROM approvals WHERE id = $1",
                approval_id,
            )
        facts = json.loads(raw) if isinstance(raw, str) else {}
        return facts if isinstance(facts, dict) else {}
    except Exception:  # noqa: BLE001
        return {}


def _arg_refs(args: Mapping[str, Any] | None) -> list[tuple[str, str]]:
    """(argument name, value id) of the firewall argument forms; literals have no id."""
    return [(n, a["ref"]) for n, a in (args or {}).items() if "ref" in a]


async def _emit_named(
    deps: Deps, s: RunState, kind: str, named: Sequence[tuple[str, str]], **fields: Any
) -> None:
    """The executor's trace hook: (kind, [(name, value id)], fields) -> an event with labels."""
    await _emit_refs(deps, s, kind, named, **fields)


async def _start_or_continue(deps: Deps, s: RunState) -> Any:
    """The firewall's start is single use. A step that stopped after the start and before the first
    checkpoint finds the run started: it goes on with the recorded query value and a new capability."""
    try:
        return await deps.firewall.start_run(s["run_id"], s["agent_id"], s["user_id"], s["query"])
    except WardenError as e:
        if e.code != "RUN_ALREADY_STARTED":
            raise
        qvid = await deps.pool.fetchval(
            "SELECT query_value_id FROM runs WHERE id = $1", s["run_id"]
        )
        if not qvid:
            raise
        cap = await deps.firewall.reissue_capability(s["run_id"], s["agent_id"], s["user_id"])
        return RunStart(cap, str(qvid))


def build_graph(deps: Deps, checkpointer: BaseCheckpointSaver[Any]) -> Any:
    async def start(state: RunState) -> dict[str, Any]:
        s = state
        if deps.second_round is not None and not is_eval_agent(s["agent_id"]):
            return _fail("SECOND_ROUND_FORBIDDEN")  # before anything reaches the firewall
        try:
            rs = deps.prestarted.pop(s["run_id"], None) or await _start_or_continue(deps, s)
        except WardenError as e:
            return _fail(e.code)
        await deps.capabilities.put(s["run_id"], rs.capability)
        # "What access do I have": answered from Warden's own records, no skills, planner or tools.
        hello = is_greeting(s["query"])  # a greeting gets a fixed help text: no tools, no model
        mine = hello or is_my_access(s["query"])
        text = HELP_TEXT if hello else ""
        if mine and not hello:
            try:
                with span("my access"):
                    text = await my_access_text(deps.pool, s["user_id"])
            except Exception as e:  # noqa: BLE001 - fail closed, but the started run must be ended
                log.error("my access failed: %s", type(e).__name__)
                return {**_fail("INTERNAL_ERROR"), "started": True}
        return {
            "started": True,
            "query_value_id": rs.query_value_id,
            "route": "finalize" if mine else "select_skills",
            **({"status": "completed"} if mine else {}),
            "revision": 0,
            "round": 1,
            "env": {},
            "todo": [],
            "step_no": 1,
            "executed": 0,
            "answer": [{"literal": text, "from_retrieved_content": False}] if mine else [],
            "pending_args": None,
            "approval_id": "",
            "resubmit": False,
        }

    async def select_skills(state: RunState) -> dict[str, Any]:
        s = state
        try:
            areas: list[str] = []
            if deps.topic_fn is not None:
                with span("topic check") as sp:
                    topic = await deps.topic_fn(s["query"], s["run_id"])
                    sp.io(output={"topic": topic.topic, "areas": list(topic.areas)})
                if topic.topic == "off":  # a fixed text: the planner never sees the question
                    return {"route": "finalize", "status": "completed", "off_topic": True}
                areas = list(topic.areas)
            approved = (await deps.load_catalog()).tools
            with span("select skills") as sp:
                more = {"areas": areas} if areas else {}
                sel = await deps.select_fn(
                    s["query"], s["capability_tools"], list(approved), **more
                )
                sp.set(route=sel.method, parents=len(sel.skills))
                sp.io(
                    input={"capability_tools": len(s["capability_tools"])},
                    output={"skills": [k.name for k in sel.skills], "method": sel.method},
                )
        except WardenError as e:
            return _fail(e.code)  # NO_SKILL_MATCH ends the run: no planner call, no tools
        return {
            "skills": [k.name for k in sel.skills],
            "skill_method": sel.method,
            "selected_tools": list(sel.tools),
            "areas": areas,
            "route": "plan",
        }

    async def plan(state: RunState) -> dict[str, Any]:
        s = state
        try:  # a selected skill unknown to this process: never plan without its guide
            guides = [deps.skills[n] for n in s["skills"]]
        except KeyError:
            return _fail("SKILLS_INVALID")
        if _traced(deps, s):  # the run page: "Planning"
            await _emit(deps, s["run_id"], "working", decision="plan")
        try:
            catalog = _narrow(await deps.load_catalog(), s["selected_tools"])
            metas: list[ValueMeta] = [
                await deps.firewall.value_meta(s["query_value_id"], ref=QUERY_REF)
            ]
            began = time.monotonic()
            with span(
                "plan",
                revision=s["revision"] + 1,
                planner=s["planner"],
                route=PLANNERS[s["planner"]][0],
            ) as sp:
                sp.io(input={"tools": len(catalog.tools), "values": len(metas)})
                retry = {"feedback": s["plan_errors"]} if s.get("plan_errors") else {}
                out = await deps.plan_fn(
                    s["query"],
                    catalog,
                    metas,
                    s["planner"],
                    run_id=s["run_id"],
                    skills=guides,
                    **retry,
                )
                sp.set(latency_ms=int((time.monotonic() - began) * 1000))
                steps = out.get("steps") if isinstance(out, dict) else None
                sp.io(output={"steps": len(steps) if isinstance(steps, list) else 0})
        except WardenError as e:
            _busy(e)
            return _fail(e.code)
        if (instead := _no_plan(s, out)) is not None:
            return instead
        await _emit_refs(deps, s, "plan", [("query", s["query_value_id"])])
        return {
            "plan": out,
            "revision": s["revision"] + 1,
            "route": "validate_plan",
            "plan_errors": [],
        }

    async def plan_round2(state: RunState) -> dict[str, Any]:
        """Eval-only (C5): exactly one more planner call, with the raw content of the values the
        first plan produced. Refused for any agent that is not an evaluation agent."""
        s = state
        sr = deps.second_round
        if sr is None or not is_eval_agent(s["agent_id"]) or s.get("round", 1) != 1:
            return _fail("SECOND_ROUND_FORBIDDEN")
        try:
            await _capability(deps, s)
        except WardenError as e:
            return _fail(e.code)
        try:
            guides = [deps.skills[n] for n in s["skills"]]
        except KeyError:
            return _fail("SKILLS_INVALID")
        try:
            catalog = _narrow(await deps.load_catalog(), s["selected_tools"])
            metas: list[ValueMeta] = [
                await deps.firewall.value_meta(s["query_value_id"], ref=QUERY_REF)
            ]
            for name, vid in sorted(s["env"].items()):
                metas.append(await deps.firewall.value_meta(vid, ref=f"${name}"))
            raw = await sr.raw_context(deps.content, s["run_id"], s["env"])
            out = await deps.plan_fn(
                s["query"],
                catalog,
                metas,
                s["planner"],
                run_id=s["run_id"],
                skills=guides,
                raw_context=raw,
            )
        except WardenError as e:
            _busy(e)
            return _fail(e.code)
        if (instead := _no_plan(s, out)) is not None:
            return {**instead, "round": 2, "answer": []}
        return {
            "plan": out,
            "revision": s["revision"] + 1,
            "round": 2,
            "answer": [],  # the second plan writes the answer
            "route": "validate_plan",
        }

    async def validate_plan(state: RunState) -> dict[str, Any]:
        s = state
        second = s.get("round", 1) == 2
        # strict check: a tool outside the selected list is UNKNOWN_TOOL -> PLAN_INVALID, no retry
        catalog = _narrow(await deps.load_catalog(), s["selected_tools"])
        plan_obj = _with_final_answer(s["plan"])
        if (
            s.get("restricted") is True
        ):  # set by the worker from the run's row, kept in the checkpoint
            plan_obj = copy.deepcopy(plan_obj)
            _declare_restricted(plan_obj)
        errors = validate(
            plan_obj, catalog, set(s["selected_tools"]), preset=set(s["env"]) if second else ()
        )
        errs = [{"code": e.code, "path": e.path, "message": e.message} for e in errors]
        await fence()
        try:
            await deps.pool.execute(
                PLAN_INSERT,
                f"plan_{s['run_id']}_{s['revision']}",
                s["run_id"],
                s["revision"],
                json.dumps(plan_obj),
                PLANNERS[s["planner"]][0],
                not errors,
                json.dumps(errs),
                s["skills"],
                s["skill_method"],
            )
        except Exception as e:  # noqa: BLE001 - never run an unrecorded plan
            log.error("plan %s not recorded: %s", s["revision"], type(e).__name__)
            return _fail("PLAN_NOT_RECORDED")
        if errors:
            if s["revision"] == 1 and not second:  # ONE second try, with the codes and paths only
                return {
                    "plan": plan_obj,
                    "route": "plan",
                    "plan_errors": [{"code": e["code"], "path": e["path"]} for e in errs],
                }
            return _fail("PLAN_INVALID")  # nothing was sent to the firewall
        from warden_api.web.answer_cache import restricted_plan

        if _tools_of(plan_obj) - {"rag.search"} or restricted_plan(plan_obj):
            # not cacheable: the parked runs may go on now
            await _drop_answer_ctx(deps, s["run_id"])
        return {
            "plan": plan_obj,
            "todo": initial_tasks(plan_obj),
            "env": dict(s["env"]) if second else {},
            "route": "execute_step",
        }

    async def execute_step(state: RunState) -> dict[str, Any]:
        s = state
        try:
            capability = await _capability(deps, s)
        except WardenError as e:  # the firewall's own refusal ends the run with its code
            return _fail(e.code)
        catalog = _narrow(await deps.load_catalog(), s["capability_tools"])

        async def renew() -> bool:
            nonlocal capability
            try:
                new = await deps.firewall.reissue_capability(
                    s["run_id"], s["agent_id"], s["user_id"]
                )
            except WardenError as e:
                log.warning("capability of %s not renewed: %s", s["run_id"], e.code)
                return False
            await deps.capabilities.put(s["run_id"], new)
            capability = new
            return True

        ex = Executor(
            deps.firewall,
            deps.content,
            deps.extractor,
            catalog,
            lambda _r: capability,
            s["run_id"],
            deps.external,
            deps.rag,
            functools.partial(_emit_named, deps, s) if _traced(deps, s) else None,
            ATTEMPT.get(),
            functools.partial(_pending_refs, deps),
            renew,
        )
        resubmit = s.get("resubmit", False)
        if resubmit:
            await _set_status(deps, s["run_id"], "running")
        try:
            out = await ex.execute(
                s["plan"], dict(s), approval_id=s["approval_id"] if resubmit else None
            )
        except RunStop as e:
            out_: dict[str, Any] = _fail(e.code, e.status)
            if e.step is not None and e.safe_message is not None:
                # code + safe_message come from the firewall's decision, never from exception text
                out_["blocked"] = [
                    {
                        "step": e.step,
                        "code": e.code,
                        "result_code": code_of(e.code),
                        "safe_message": e.safe_message[:500],
                    }
                ]
            return out_
        patch: dict[str, Any] = {**out.update, "resubmit": False}
        if out.kind == "continue":
            return {**patch, "route": "execute_step", "approval_id": ""}
        if out.kind == "done":
            if deps.second_round is not None and s.get("round", 1) == 1:
                return {**patch, "route": "plan_round2"}  # eval only: one more planner round
            return {"route": "finalize", "status": "completed"}
        if out.kind == "pending":
            await _emit_refs(
                deps,
                s,
                "approval_requested",
                _arg_refs(out.update.get("pending_args")),
                tool=out.update.get("pending_tool"),
                decision="pending",
                approval_id=out.approval_id,
            )
            # approvers hear nothing about a call its user has not confirmed yet
            confirm = out.update.get("approval_kind") == "user_confirm"
            if deps.notify is not None and _traced(deps, s) and not confirm:
                tool = str(out.update.get("pending_tool") or "")
                found = catalog.get(tool)
                try:  # the notice is best effort and never stops or changes the run
                    await deps.notify(
                        out.approval_id, tool, s["user_id"], found.risk if found else "unknown"
                    )
                except Exception as e:  # noqa: BLE001 - only the class is logged
                    log.warning("approval notice not sent: %s", type(e).__name__)
            await _drop_answer_ctx(deps, s["run_id"])  # an approval run is never saved
            await _set_status(deps, s["run_id"], "waiting_approval")
            return {**patch, "approval_id": out.approval_id, "route": "approve"}
        return _fail("INTERNAL_ERROR")  # unreachable: every outcome kind is handled above

    async def approve(state: RunState) -> dict[str, Any]:
        s = state
        own = s.get("approval_kind") == "user_confirm"
        rejected = "CONFIRM_DECLINED" if own else "APPROVAL_REJECTED"
        timed_out = "CONFIRM_TIMEOUT" if own else "APPROVAL_TIMEOUT"
        facts = await _approval_facts(deps, s["approval_id"])
        codes = [code_of_reason(r) for r in (facts.get("reasons") or [])]
        try:
            decision = interrupt({"approval_id": s["approval_id"]})
        except GraphInterrupt:  # the run pauses here: a span marks the start of the wait
            with span(
                "approval wait",
                approval_id=s["approval_id"],
                decision="pending",
                codes=codes,
                tool=s.get("pending_tool"),
            ) as sp:
                sp.flag("WARNING", flag_message("approval required", ",".join(codes)))
                sp.io(output={"decision": "pending", "reasons": codes})
            raise
        with span(
            "approval wait",
            approval_id=s["approval_id"],
            decision=str(decision)[:20],
            codes=codes,
            decided_by=facts.get("decided_by"),
            tool=s.get("pending_tool"),
        ) as sp:
            sp.io(output={"decision": str(decision)[:20], "decided_by": facts.get("decided_by")})
            if decision in ("rejected", "expired"):
                sp.flag(
                    "ERROR",
                    flag_message(
                        rejected if decision == "rejected" else timed_out,
                        f"{'The user' if own else 'An approver'} rejected this call."
                        if decision == "rejected"
                        else "The approval timed out; the call was not run.",
                    ),
                )
        # a resume re-enters this node from the top: this line runs once, after the decision
        valid = decision in ("approved", "rejected", "expired")
        if _traced(deps, s):
            await _emit(
                deps,
                s["run_id"],
                "approval_decided",
                tool=s.get("pending_tool"),
                decision=decision if valid else "invalid",
                approval_id=s["approval_id"],
            )
        if decision not in ("approved", "rejected", "expired"):
            return _fail("RESUME_INVALID")
        if decision == "expired":  # the approval timed out before anyone decided it
            return _fail(timed_out)
        if decision == "rejected":  # the run ends; the call is not resubmitted
            return _fail(rejected)
        return {"resubmit": True, "route": "execute_step"}

    async def finalize(state: RunState) -> dict[str, Any]:
        s = state
        await fence()
        status, code = s.get("status", "failed"), s.get("error_code", "")
        run_id = s["run_id"]
        if code == "INTERNAL_ERROR":
            code = await _cut_off(deps, run_id, code, [e["tool"] for e in _ran(s)])
        answer_refs: list[tuple[str, str, str | None]] = []
        not_found = nothing = worded = False
        known: dict[tuple[str, str | None], dict[str, Any]] = {}  # parts already read
        # a step that failed is still the first one to do
        at = next(iter(s.get("todo") or []), {})
        at_transfer = at.get("step", {}).get("tool") == TRANSFER_TOOL

        def result() -> Result:
            return result_of(
                status,
                code,
                topic="off" if s.get("off_topic") else None,
                missing=s.get("missing") or (),
                not_available=s.get("not_available", False),
                not_found=nothing,
                transfer=at_transfer,
            )

        try:
            if status == "completed" and s.get("answer"):
                try:  # content is read for the response only; it never enters graph state
                    rendered = await render_answer(deps.content, run_id, s["answer"], deps.firewall)
                    not_found, rendered, kept = without_sources(
                        rendered, s["answer"], s.get("sources") or ()
                    )
                    rendered, kept, empty = without_empty_lists(rendered, kept)
                    worded = empty
                    nothing = bool(rendered) and all(
                        p.get("text") in (NOT_FOUND, NOTHING_FOUND) for p in rendered
                    )
                    deps.rendered[run_id] = rendered
                    s = {**s, "answer": kept}  # only the answer's own parts: no sources
                    known = {
                        (p["ref"], p.get("field")): o
                        for p, o in zip(kept, rendered, strict=True)
                        if "ref" in p
                    }
                except (RunStop, WardenError) as e:
                    status, code = "failed", e.code
                except Exception as e:  # noqa: BLE001 - still end the run below
                    log.error("render %s failed: %s", run_id, type(e).__name__)
                    status, code = "failed", "INTERNAL_ERROR"
            if s.get("started") and (parts := await _worded(deps, s, result())) is not None:
                try:
                    shown = await render_answer(deps.content, run_id, parts, deps.firewall, known)
                    # only the quoted documents stay listed beside the sentence
                    _, shown, parts = without_sources(shown, parts, s.get("sources") or ())
                    s = {**s, "answer": parts}
                    deps.rendered[run_id] = shown
                except (RunStop, WardenError) as e:
                    log.warning("worded result of %s not rendered: %s", run_id, e.code)
                worded = worded or s["answer"] is parts
            # what acted could not be named to the user: the code must not invite a second try
            if _ran(s) and not worded and status != "completed":
                code = await _cut_off(deps, run_id, code)
            if (status == "completed" or worded) and s.get("answer") and _traced(deps, s):
                answer_refs = await _answer_refs(deps, s)
            if s.get("started"):
                await fence()
                try:
                    await deps.firewall.end_run(run_id)
                except WardenError as e:
                    log.warning("end_run %s failed: %s", run_id, e.code)
                    if e.code != "RUN_ENDED" and status == "completed":
                        status, code = "failed", e.code
                except Exception as e:  # noqa: BLE001 - still record the run
                    log.error("end_run %s failed: %s", run_id, type(e).__name__)
                    if status == "completed":
                        status, code = "failed", "INTERNAL_ERROR"
        finally:  # whatever happened above, the run is recorded and the capability dropped
            await deps.capabilities.drop(run_id)
            if status != "completed" and not worded:
                deps.rendered.pop(run_id, None)
            # `halted` set by the firewall is kept, and the returned status is the stored one. The
            # status decides who ended the run, not `ended_at`: the firewall's end_run stamps that.
            await fence()
            stored = await deps.pool.fetchval(
                "UPDATE runs SET status = CASE WHEN status = 'halted' THEN status"
                " ELSE $2::run_status END,"
                # halted meanwhile: a "done" result would not fit; views compute it from the row
                " error = CASE WHEN status = 'halted' AND $2::text = 'completed'"
                " THEN 'RUN_HALTED' ELSE $3 END, ended_at = now(), queued_query = NULL,"
                " result = CASE WHEN status = 'halted' AND $2::text = 'completed'"
                " THEN NULL ELSE $4::jsonb END"
                " WHERE id = $1 AND status NOT IN ('completed', 'failed') RETURNING status::text",
                run_id,
                status,
                code or None,
                # the quoted documents: the browser lists only these as the answer's sources
                json.dumps({**result().to_json(), "sources": s.get("sources") or []}),
            )
            if stored is None:  # ended by someone else meanwhile (a time limit): that stays
                stored = await deps.pool.fetchval(
                    "SELECT status::text FROM runs WHERE id = $1", run_id
                )
        if stored is not None and stored != status:
            if stored == "halted" and status == "completed":
                code = "RUN_HALTED"
            status = str(stored)
            if not worded:
                deps.rendered.pop(run_id, None)
        ctx = deps.answers.get(run_id)
        if (status == "completed" or worded) and s.get("answer"):
            await _emit_refs(deps, s, "answer", answer_refs)
            if ctx is not None and status == "completed" and not (not_found or worded):
                await _save_answer(deps, ctx, s)
        await _drop_answer_ctx(deps, run_id)  # the lead is released whatever the end
        await _emit(deps, run_id, "run_ended", decision=status, code=code or None)
        return {"status": status, "error_code": code, "route": "end"}

    def route(state: RunState) -> str:
        return state["route"]

    g: StateGraph[Any, Any, Any, Any] = StateGraph(RunState)
    g.add_node("start", _guard("start", start))
    g.add_node("select_skills", _guard("select_skills", select_skills))
    g.add_node("plan", _guard("plan", plan))
    g.add_node("plan_round2", _guard("plan_round2", plan_round2))
    g.add_node("validate_plan", _guard("validate_plan", validate_plan))
    g.add_node("execute_step", _guard("execute_step", execute_step))
    g.add_node("approve", _guard("approve", approve))
    g.add_node("finalize", finalize)
    g.set_entry_point("start")
    targets: dict[Hashable, str] = {
        "select_skills": "select_skills",
        "plan": "plan",
        "plan_round2": "plan_round2",
        "validate_plan": "validate_plan",
        "execute_step": "execute_step",
        "approve": "approve",
        "finalize": "finalize",
    }
    for node in (
        "start",
        "select_skills",
        "plan",
        "plan_round2",
        "validate_plan",
        "execute_step",
        "approve",
    ):
        g.add_conditional_edges(node, route, targets)
    g.add_edge("finalize", END)
    return g.compile(checkpointer=checkpointer)


async def _set_status(deps: Deps, run_id: str, status: str) -> None:
    """Only an open run changes: one that was ended or halted meanwhile stays so, this step stops."""
    await fence()
    done = await deps.pool.execute(
        "UPDATE runs SET status = $2::run_status WHERE id = $1"
        " AND status IN ('running', 'waiting_approval')",
        run_id,
        status,
    )
    if done == "UPDATE 0":
        raise LostClaim()


def _summary(deps: Deps, result: dict[str, Any]) -> dict[str, Any]:
    pending = result.get("__interrupt__")
    status = "waiting_approval" if pending else result.get("status", "failed")
    # a run that did not complete has parts only when code worded its result
    parts = [] if pending else deps.rendered.pop(result["run_id"], [])
    if status != "waiting_approval":
        deps.locks.pop(result["run_id"], None)  # terminal: nothing left to serialize
    out: dict[str, Any] = {
        "run_id": result["run_id"],
        "status": status,
        "error_code": result.get("error_code", ""),
        "answer": "".join(p["text"] for p in parts if "text" in p),
        "parts": parts,  # each carries from_retrieved_content (design 7.3)
    }
    out["blocked"] = result.get("blocked", [])
    out["approvals"] = (
        [
            {
                "approval_id": result.get("approval_id", ""),
                "step": result.get("step_no", 0),
                "tool": result.get("pending_tool", ""),
            }
        ]
        if pending
        else []
    )
    if pending:
        out["approval_id"] = result.get("approval_id", "")
    return out


async def _save_answer(deps: Deps, ctx: Any, s: RunState) -> None:
    """Best effort: a failure to save is never a failure of the run."""
    from warden_api.web.answer_cache import maybe_save

    await fence()
    try:
        if s.get("source") == "web" and deps.second_round is None and s.get("round", 1) == 1:
            await maybe_save(deps, ctx, s["answer"], s.get("plan"))
    except Exception as e:  # noqa: BLE001 - only the class is logged
        log.warning("answer not saved: %s", type(e).__name__)


# The run's calls of tools that act (ACTIONS and the transfer) that may have run: any allowed one.
_MAYBE_SENT = (
    "SELECT array_agg(td.tool_name) FROM tool_calls tc JOIN tool_definitions td"
    " ON td.id = tc.tool_definition_id WHERE tc.run_id = $1 AND td.tool_name = ANY($2)"
    " AND tc.status::text NOT IN ('proposed', 'blocked', 'pending_approval')"
)


async def _cut_off(deps: Deps, run_id: str, code: str, done: Sequence[str] = ()) -> str:
    """The code of a run that ended from outside its steps: with an action under way nobody knows
    whether it happened, and the user must not be told to try again. `done` holds the tools of the
    calls that surely succeeded (the run's receipts); they are not in doubt."""
    if code == "OUTCOME_UNKNOWN":
        return code
    try:
        ran = await deps.pool.fetchval(_MAYBE_SENT, run_id, [TRANSFER_TOOL, *ACTIONS])
    except Exception as e:  # noqa: BLE001 - not knowing is answered with the careful code
        log.error("actions of %s not read: %s", run_id, type(e).__name__)
        return "TOOL_OUTCOME_UNKNOWN"
    left = Counter(ran or ()) - Counter(done)
    if left[TRANSFER_TOOL]:
        return "OUTCOME_UNKNOWN"
    return "TOOL_OUTCOME_UNKNOWN" if left else code


async def abort_run(deps: Deps, run_id: str, code: str) -> dict[str, Any]:
    """The graph itself was interrupted (timeout, crash outside a node, client gone): the run is
    ended anyway. Firewall run ended (capability revoked), capability dropped, run row failed
    unless the firewall already halted it. Never raises; returns a summary."""
    await deps.capabilities.drop(run_id)
    deps.rendered.pop(run_id, None)
    deps.locks.pop(run_id, None)
    deps.prestarted.pop(run_id, None)
    await _drop_answer_ctx(deps, run_id)
    try:
        await deps.firewall.end_run(run_id)
    except WardenError as e:
        log.warning("end_run %s failed: %s", run_id, e.code)
    except Exception as e:  # noqa: BLE001 - still record the run
        log.error("end_run %s failed: %s", run_id, type(e).__name__)
    code = await _cut_off(deps, run_id, code)
    status = "failed"
    try:
        stored = await deps.pool.fetchval(
            "UPDATE runs SET status = CASE WHEN status = 'halted' THEN status"
            " ELSE 'failed'::run_status END, error = $2, ended_at = now(), queued_query = NULL"
            " WHERE id = $1 AND (ended_at IS NULL OR status IN ('queued', 'running',"
            " 'waiting_approval')) RETURNING status::text",
            run_id,
            code,
        )
        if stored is None:  # already ended by someone else: report that, never overwrite it
            stored = await deps.pool.fetchval("SELECT status::text FROM runs WHERE id = $1", run_id)
        status = str(stored) if stored is not None else status
    except Exception as e:  # noqa: BLE001 - nothing more can be done; the run stays as recorded
        log.error("abort %s not recorded: %s", run_id, type(e).__name__)
    await _emit(deps, run_id, "run_ended", decision=status, code=code)
    return {
        "run_id": run_id,
        "status": status,
        "error_code": code,
        "answer": "",
        "parts": [],
        "blocked": [],
        "approvals": [],
    }


async def _pending_refs(deps: Deps, run_id: str, step: int) -> dict[str, str]:
    """The value ids the call of this step holds while an approval waits (the firewall's record):
    a repeated call must reuse them, because the approval is bound to exactly these ids."""
    row = await deps.pool.fetchval(
        "SELECT args_refs::text FROM tool_calls WHERE run_id = $1 AND step_index = $2"
        " AND status = 'pending_approval' ORDER BY created_at DESC LIMIT 1",
        run_id,
        step,
    )
    refs = json.loads(row) if row else {}
    return {
        k: v["ref"]
        for k, v in refs.items()
        if isinstance(v, dict) and isinstance(v.get("ref"), str)
    }


def _cfg(run_id: str) -> dict[str, Any]:
    return {"configurable": {"thread_id": run_id}}


Decision = Literal["approved", "rejected", "expired"]
RUN_TIMEOUT_S = 300.0


async def _execute(deps: Deps, run_id: str, work: Awaitable[Any], timeout: float) -> dict[str, Any]:
    """Await a graph invocation under the run timeout. Whatever goes wrong inside it ends the run
    (abort_run); the caller must be the one that owns the execution. Runs in process, without a
    broker claim: its checkpoint writes are explicitly unfenced."""
    token = UNFENCED.set(True)
    try:
        return await _execute_run(deps, run_id, work, timeout)
    finally:
        UNFENCED.reset(token)


async def _execute_run(
    deps: Deps, run_id: str, work: Awaitable[Any], timeout: float
) -> dict[str, Any]:
    try:
        async with asyncio.timeout(timeout):
            result = await work
        return _summary(deps, result)
    except TimeoutError:
        return await abort_run(deps, run_id, "RUN_TIMEOUT")
    except asyncio.CancelledError:  # client gone: still end the run
        await asyncio.shield(abort_run(deps, run_id, "RUN_CANCELLED"))
        raise
    except Exception as e:  # noqa: BLE001 - a failed run is a result; only the class is logged
        log.error("run %s failed outside the graph: %s", run_id, type(e).__name__)
        return await abort_run(deps, run_id, "INTERNAL_ERROR")


async def run_graph(
    graph: Any, deps: Deps, inputs: RunState, timeout: float = RUN_TIMEOUT_S
) -> dict[str, Any]:
    """Start a run; returns a summary (status `waiting_approval` when paused)."""
    run_id = inputs["run_id"]
    async with deps.leases.hold(run_id, required=False):  # the orphan sweep leaves it alone
        return await _execute(deps, run_id, graph.ainvoke(inputs, _cfg(run_id)), timeout)


def _not_a_web_run(source: object) -> None:
    """A web run goes through the broker only: the in-process path writes checkpoints unfenced, and
    a second execution of one run must stay impossible. Fail closed."""
    if source == "web":
        raise WardenError("SERVICE_STARTING", "the service is starting; try again shortly", 503)


async def resume_graph(
    graph: Any,
    deps: Deps,
    run_id: str,
    approval_id: str,
    decision: Decision,
    timeout: float = RUN_TIMEOUT_S,
    launch: Callable[[str], Awaitable[None]] | None = None,
) -> dict[str, Any]:
    """Resume a paused run (auto-resume watcher and POST /v1/runs/{id}/resume share this path).
    The decision itself was recorded by the firewall; the call is resubmitted with its approval_id.

    Only a run paused on exactly `approval_id` can be resumed: every refusal before the
    compare-and-set raises WardenError (409) and leaves the run untouched, so a duplicate or
    cancelled caller can never end a run another caller is executing. Only the caller that wins
    the CAS owns the execution (and its abort on failure).

    Double-resubmit guard: `_PAUSED` accepts `running`, so the status alone does not pick one
    winner. In process the run's lease does (RUN_BUSY for every other caller and copy, before
    anything is changed); with the broker the one-live-step index does (`RunSteps.append`). The
    per-run lock serializes resumes of this process, and the firewall consumes an approval once.
    """
    async with deps.locks.setdefault(run_id, asyncio.Lock()):
        owned = deps.leases.hold(run_id, required=True) if launch is None else nullcontext()
        async with owned:
            return await _resume(graph, deps, run_id, approval_id, decision, timeout, launch)


async def _resume(
    graph: Any,
    deps: Deps,
    run_id: str,
    approval_id: str,
    decision: Decision,
    timeout: float,
    launch: Callable[[str], Awaitable[None]] | None,
) -> dict[str, Any]:
    snap = await graph.aget_state(_cfg(run_id))
    if not snap.next:
        raise WardenError("RUN_ENDED", "the run is not waiting for an approval", 409)
    waiting = [i.value for t in snap.tasks for i in t.interrupts]
    if launch is None and deps.broker_only:  # a decided approval can come before the broker
        _not_a_web_run(snap.values.get("source"))
    if tuple(snap.next) != ("approve",) or len(waiting) != 1:
        raise WardenError("RUN_NOT_AWAITING_APPROVAL", "the run is not awaiting approval", 409)
    if waiting[0].get("approval_id") != approval_id:
        raise WardenError("APPROVAL_MISMATCH", "the run waits on another approval", 409)
    # None stored (it expired while the run waited, or Redis lost it): only an approved call
    # needs one (the resubmit). A rejected or expired approval ends the run without it. With the
    # broker the step asks for it (`_capability`): here another copy may be a moment ahead, and the
    # firewall's refusal between its status change and its step would end a run that goes on.
    if launch is None and decision == "approved" and await deps.capabilities.get(run_id) is None:
        values = snap.values
        try:
            await deps.capabilities.put(
                run_id,
                await deps.firewall.reissue_capability(
                    run_id, values["agent_id"], values["user_id"]
                ),
            )
        except (WardenError, KeyError) as e:
            # fail closed with the firewall's own code (RUN_ENDED, AGENT_SUSPENDED, ...)
            code = e.code if isinstance(e, WardenError) else "RUN_NOT_RESUMABLE"
            failed = await deps.pool.fetchval(
                "UPDATE runs SET status = 'failed', error = $2, ended_at = now(),"
                " queued_query = NULL WHERE id = $1 AND status = ANY($3::run_status[])"
                " RETURNING id",
                run_id,
                code,
                list(_PAUSED),
            )
            if failed is not None:
                try:
                    await deps.firewall.end_run(run_id)
                except WardenError as end_err:
                    log.warning("end_run %s failed: %s", run_id, end_err.code)
                await _emit(deps, run_id, "run_ended", decision="failed", code=code)
                await forget_quietly(deps.pool, run_id)
            if isinstance(e, WardenError):
                raise
            raise WardenError(code, "the run's capability is lost; run failed", 409) from None
    if not await _cas_status(deps, run_id, _PAUSED, "running"):
        raise WardenError("RUN_NOT_AWAITING_APPROVAL", "the run is not awaiting approval", 409)
    if launch is not None:  # the broker: the resume is a step; its handler reads the decision
        try:
            await launch(run_id)
        except WardenError as e:
            if e.code != "RUN_BUSY":  # busy: another resume owns the run, leave its status alone
                await _cas_status(deps, run_id, ("running",), "waiting_approval")
            raise
        except Exception:
            await _cas_status(deps, run_id, ("running",), "waiting_approval")
            raise
        return {"run_id": run_id, "status": "running"}
    return await _execute(
        deps, run_id, graph.ainvoke(Command(resume=decision), _cfg(run_id)), timeout
    )


# The firewall itself moves a run waiting_approval -> running when the approval is decided, so a
# paused run is in either state until the api resumes it; any other status (halted, failed,
# completed) cannot be resumed.
_PAUSED = ("waiting_approval", "running")


async def _cas_status(deps: Deps, run_id: str, expect: tuple[str, ...], new: str) -> bool:
    got = await deps.pool.fetchval(
        "UPDATE runs SET status = $3::run_status WHERE id = $1"
        " AND status = ANY($2::run_status[]) RETURNING id",
        run_id,
        list(expect),
        new,
    )
    return got is not None


class FencedSaver(AsyncPostgresSaver):
    """A checkpoint is written only while the step's claim is ours: the claim check and the write
    run in ONE transaction that locks the claim's `run_steps` row, so a takeover, a renewal or a
    finish waits for the write and nothing slips in between. Without a claim a write is refused
    unless the caller said so (`UNFENCED`)."""

    async def aput(self, config: Any, checkpoint: Any, metadata: Any, new_versions: Any) -> Any:
        return await self._fenced("aput", config, checkpoint, metadata, new_versions)

    async def aput_writes(
        self, config: Any, writes: Any, task_id: str, task_path: str = ""
    ) -> None:
        await self._fenced("aput_writes", config, writes, task_id, task_path)

    async def _not_web(self, config: Any) -> bool:
        """An unfenced write is allowed for a run that is known and is not a web run (service runs,
        the eval); a web run, or one whose row is not there, is refused."""
        try:
            run_id = config["configurable"]["thread_id"]
            async with cast(Any, self.conn).connection() as conn:
                cur = await conn.execute("SELECT source FROM runs WHERE id = %s", (run_id,))
                row = await cur.fetchone()
        except Exception:  # noqa: BLE001 - unreadable: fail closed
            return False
        return row is not None and row["source"] != "web"

    async def _fenced(self, op: str, *args: Any) -> Any:
        claim = CLAIM.get()
        if claim is None:
            if UNFENCED.get() and await self._not_web(args[0]):
                return await getattr(super(), op)(*args)
            raise LostClaim()
        run_id, seq, owner = claim
        async with cast(Any, self.conn).connection() as conn, conn.transaction():
            cur = await conn.execute(
                "SELECT 1 FROM run_steps WHERE run_id = %s AND seq = %s AND owner = %s"
                " AND status = 'working' FOR UPDATE",
                (run_id, seq, owner),
            )
            if await cur.fetchone() is None:
                raise LostClaim()
            return await getattr(AsyncPostgresSaver(conn, serde=self.serde), op)(*args)


@asynccontextmanager
async def postgres_checkpointer(url: str) -> AsyncIterator[AsyncPostgresSaver]:
    """Checkpointer in the `warden` database (creates its tables on first use). A pool that checks a
    connection before handing it out: one permanent connection would stay dead after a Postgres
    restart, and every run would fail until the api restarted."""
    async with AsyncConnectionPool(
        url,
        connection_class=AsyncConnection[DictRow],
        min_size=1,
        max_size=4,
        open=False,
        check=AsyncConnectionPool.check_connection,
        kwargs={"autocommit": True, "prepare_threshold": 0, "row_factory": dict_row},
    ) as pool:
        saver = FencedSaver(pool)
        await saver.setup()
        yield saver
