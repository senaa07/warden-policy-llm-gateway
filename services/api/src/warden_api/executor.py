"""Plan executor (design 7.3/7.4): runs one concrete task of a validated plan per call.

The only non-planner module that reads value content: purpose=control for `for_each` lengths,
`if_enum` values, `field` projections and call-time argument validation, purpose=answer for the
final answer. Both are reader-checked by the firewall for the run's user. Reads never go to an LLM
or to the planner. State is plain JSON (a task list and name -> value id
bindings) so a LangGraph checkpoint can persist it; the capability never enters it.

One plan per run, no replanning: any block, failure or local error ends the run (RunStop) with a
stable code, never exception text.
"""

import json
import logging
import re
from collections.abc import Awaitable, Callable, Collection, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

from jsonschema import FormatChecker
from jsonschema.validators import validator_for
from warden_common.errors import WardenError

from warden_api.content import ContentClient
from warden_api.extractor import NOT_FOUND, ExtractionFailed, Extractor, ModelBusy
from warden_api.firewall_client import FirewallClient, ToolCallResult, reader_clauses
from warden_api.plan.validate import Catalog
from warden_api.rag_manifest import chunk_values_of, parse_manifest
from warden_api.results import ACTIONS, TEXTS, action_facts
from warden_api.spans import Span, flag_message, label, span, tool_outcome


class StepRetry(Exception):
    """The firewall's record of an interrupted call could not be read: nothing is sent and the run
    does not end here. The step is left to its next attempt (and ended after the last one).
    Outside the broker (no next attempt) the run ends with `code`, the firewall's own failure."""

    def __init__(self, code: str = "FIREWALL_UNAVAILABLE") -> None:
        super().__init__(code)
        self.code = code


UNKNOWN_TEXT = (
    "Warden stopped while this action was running, so it may or may not have happened. "
    "Check before you try again."
)
MAX_EXECUTED = 20  # calls + extracts + answers actually run (same bound as the validator)
# A denial with one of these codes ends the run: the firewall refuses everything after it.
STOP_CODES = frozenset(
    {
        "RUN_HALTED",
        "RUN_ENDED",
        "BUNDLE_CHANGED",
        "CAPABILITY_REVOKED",
        "CAPABILITY_REVOKED_UNKNOWN",
        "CAPABILITY_INVALID",
        "RUN_NOT_FOUND",
        "TOOL_DEFINITION_CHANGED",
    }
)
_CODE = re.compile(r"\A[A-Z][A-Z0-9_]{1,63}\Z")  # a stable code, never free text

# What a failed tool call means. Tool error text is untrusted: it only ever picks one of these
# closed codes, for the one tool named, and each of them ends the run.
TRANSFER_TOOL = "banking.schedule_transfer"
TRANSFER_REFUSALS = frozenset({"INSUFFICIENT_FUNDS", "AMOUNT_INVALID", "CURRENCY_NOT_SUPPORTED"})
# After the call was allowed, "nothing was sent" is only certain for these: the sandbox never
# started, or the tool's message STARTS with one of them. Any other failure may have moved money.
NOT_SENT = TRANSFER_REFUSALS | {
    "IDEMPOTENCY_CONFLICT",
    "BANK_UNAVAILABLE",
    "TOOL_CREDENTIAL_INVALID",
}
# tool -> the user's own thing it reports as absent (the backend's fixed words)
OWN_RECORD = {
    "banking.list_transactions": "account",
    "banking.account_balance": "account",
    "hr.my_record": "employee",
}
BALANCE_TOOL = "banking.account_balance"
RECEIPT_FIELDS = (
    "account",  # of a balance
    "balance",
    "status",
    "reference",
    "amount",
    "currency",
    "recipient_iban",
    "memo",
    "balance_after",
)


async def receipt_of(content: ContentClient, run_id: str, value_id: str) -> dict[str, Any]:
    """The receipt's fields of the run's transfer, for `results.tell`. Read as the run's own user
    (the firewall checks the reader); {} when it cannot be read."""
    try:
        data = json.loads(await content.read(value_id, "answer", run_id))
        return {k: data[k] for k in RECEIPT_FIELDS if isinstance(data.get(k), str | int | float)}
    except (WardenError, ValueError, AttributeError, RecursionError) as e:
        log.warning("receipt of %s not read: %s", run_id, type(e).__name__)
        return {}


async def action_of(
    content: ContentClient, run_id: str, entry: dict[str, Any]
) -> tuple[dict[str, Any], list[str]]:
    """(facts, value ids of the args they name) of an action that ran, for `results.tell`. All is
    read as the run's own user: an arg they may not read is left out, an unread result is unclear."""

    async def read(value_id: str) -> str | None:
        try:
            return await content.read(value_id, "answer", run_id)
        except WardenError as e:
            log.warning("action of %s not read: %s", run_id, e.code)
            return None

    def parsed(text: str | None) -> Any:
        try:
            return json.loads(text or "")
        except (ValueError, RecursionError):
            return None

    result = parsed(await read(entry["ref"]))
    args: dict[str, Any] = {}
    used: list[str] = []
    for name, a in entry["args"].items():
        if "literal" in a:
            args[name] = a["literal"]
        elif (text := await read(a["ref"])) is not None:
            used.append(a["ref"])
            many = parsed(text)  # several recipients are stored as a JSON list
            args[name] = many if isinstance(many, list) else text
    facts = action_facts(
        entry["tool"], result if isinstance(result, dict) else {}, args, entry["approved"]
    )
    return facts, used


class ExternalTools(Protocol):
    """Runs tools of `executor=external` servers in this process (the AgentDojo adapter). The
    production api never has one: its tools run in the firewall's sandbox."""

    def handles(self, tool: str) -> bool: ...

    async def run(self, tool: str, args: dict[str, Any]) -> tuple[str, bool]:
        """Execute with concrete arguments; returns (result text, is_error)."""
        ...


class RagSearcher(Protocol):
    """The api's own `rag.search` (executor=external): readers-filtered chunk ids for a user."""

    async def chunk_ids(self, user_id: str, query: str) -> list[str]: ...


RAG_TOOL = "rag.search"
log = logging.getLogger(__name__)


class RunStop(Exception):
    """Ends the run fail closed. `code` is a stable code; no exception text is carried."""

    def __init__(
        self,
        status: Literal["failed", "halted"],
        code: str,
        step: int | None = None,
        safe_message: str | None = None,
    ) -> None:
        super().__init__(code)
        self.status = status
        self.code = code
        # set only for a firewall denial/failure: the firewall's own code and safe_message
        self.step = step
        self.safe_message = safe_message


@dataclass
class StepOutcome:
    kind: Literal["continue", "done", "pending"]
    update: dict[str, Any] = field(default_factory=dict)
    approval_id: str = ""


def initial_tasks(plan: dict[str, Any]) -> list[dict[str, Any]]:
    return [{"t": "step", "step": s} for s in plan["steps"]]


def _text(v: Any) -> str:
    return v if isinstance(v, str) else json.dumps(v, sort_keys=True)


class Executor:
    def __init__(
        self,
        firewall: FirewallClient,
        content: ContentClient,
        extractor: Extractor,
        catalog: Catalog,
        capability_for: Callable[[str], str],
        run_id: str,
        external: ExternalTools | None = None,
        rag: RagSearcher | None = None,
        emit: Callable[..., Awaitable[None]] | None = None,
        attempt: int = 1,
        pending_refs: Callable[[str, int], Awaitable[dict[str, str]]] | None = None,
        renew: Callable[[], Awaitable[bool]] | None = None,
    ) -> None:
        # asks for a new capability (capability_for then gives it); False: the firewall refused
        self._renew = renew
        self._pending_refs = pending_refs  # (run, step) -> the value ids of a pending call's args
        self._attempt = attempt  # above 1: this step was tried before (a stop, a lost lease)
        self._metas: dict[str, Any] = {}  # value id -> ValueMeta of the args this step resolved
        self._plan: dict[str, Any] = {}
        self._emit = emit  # (kind, [(name, value id)], **fields): the web run trace, or None
        self._external = external
        self._rag = rag
        self._run_id = run_id
        self._fw = firewall
        self._content = content
        self._extractor = extractor
        self._catalog = catalog  # already narrowed to the agent's capability
        self._capability_for = capability_for  # run_id -> capability (never persisted or logged)

    async def execute(
        self, plan: dict[str, Any], state: dict[str, Any], approval_id: str | None = None
    ) -> StepOutcome:
        """Run the next task. `approval_id` resubmits the pending call after an approval."""
        self._plan = plan  # only to name an extract step by its source tools; todo drives the run
        todo: list[dict[str, Any]] = list(state["todo"])
        if not todo:
            return StepOutcome("done")
        try:
            return await self._run(todo, state, approval_id)
        except (RunStop, StepRetry, ModelBusy):
            raise
        except (
            ExtractionFailed
        ) as e:  # the cause is a stable code (e.g. LLM_CONFIDENTIALITY_EXCEEDED)
            code = e.cause_code if e.cause_code and _CODE.match(e.cause_code) else None
            raise RunStop("failed", code or "EXTRACTION_FAILED") from None
        except WardenError as e:
            raise RunStop("failed", e.code) from None
        except RecursionError:
            raise RunStop("failed", "VALUE_TOO_DEEP") from None

    async def _run(
        self, todo: list[dict[str, Any]], state: dict[str, Any], approval_id: str | None
    ) -> StepOutcome:
        task, rest = todo[0], todo[1:]
        env: dict[str, str] = dict(state["env"])
        if task["t"] == "item":
            items = await self._json(task["over"])
            env[task["as"]] = await self._project(task["over"], items[task["i"]])
            return StepOutcome("continue", {"todo": rest, "env": env})
        step = task["step"]
        op = step["op"]
        if op in ("call", "extract", "answer") and state["executed"] >= MAX_EXECUTED:
            raise RunStop("failed", "STEP_LIMIT")
        if op == "call":
            return await self._call(step, rest, env, state, approval_id)
        if op == "extract":
            if self._emit:  # the run page: "Reading the result"
                await self._emit("working", [], decision="extract")
            sources = self._sources(step["from"])
            name = f"extract · {', '.join(sources)}" if sources else "extract"
            with span(name, parents=len(step["from"]), source_tools=sources) as sp:
                sp.io(
                    input={"from": len(step["from"]), "sources": sources},
                    output={"fields": len((step["schema"] or {}).get("properties") or {})},
                )
                inputs = [env[r[1:]] for r in step["from"]]
                nothing = _nothing_found(step["schema"], sources)
                if nothing is not None and await self._all_empty(inputs):
                    # nothing to read: no model call, no new information; the value fits the schema
                    vid = await self._fw.derive(
                        inputs, nothing, "json", "composed", state["run_id"]
                    )
                    env[step["out"]] = vid
                    return StepOutcome(
                        "continue",
                        {"todo": rest, "env": env, "executed": state["executed"] + 1},
                    )
                used: list[str] = []
                vid = await self._extractor.extract(
                    state["run_id"],
                    inputs,
                    step["schema"],
                    step["instruction"],
                    state.get("query", ""),
                    restricted=step.get("restricted") is True,
                    used=used if sources == [RAG_TOOL] else None,
                    for_action=self._feeds_call(step["out"]),
                )
            env[step["out"]] = vid
            update = {"todo": rest, "env": env, "executed": state["executed"] + 1}
            if used:
                update["sources"] = list(dict.fromkeys([*state.get("sources", []), *used]))
            return StepOutcome("continue", update)
        if op == "for_each":
            src = env[step["over"][1:]]
            items = await self._json(src)
            if not isinstance(items, list):
                raise RunStop("failed", "FOR_EACH_NOT_ARRAY")
            if len(items) > step["max"]:
                raise RunStop("failed", "FOR_EACH_OVER_MAX")  # fail closed, nothing runs
            tasks: list[dict[str, Any]] = []
            for i in range(len(items)):
                tasks.append({"t": "item", "over": src, "i": i, "as": step["as"]})
                tasks.extend({"t": "step", "step": b} for b in step["body"])
            return StepOutcome("continue", {"todo": [*tasks, *rest]})
        if op == "if_enum":
            val = await self._json(env[step["value"][1:]])
            case = step["cases"].get(val) if isinstance(val, str) else None
            if case is None:
                raise RunStop("failed", "IF_ENUM_NO_CASE")
            body = [{"t": "step", "step": b} for b in case]
            return StepOutcome("continue", {"todo": [*body, *rest]})
        return await self._answer(step, rest, env, state)

    async def _python_failed(self, vid: str) -> bool:
        """A python run whose program exited with an error (exit_code other than 0)."""
        try:
            m = json.loads(await self._content.read(vid, "control", self._run_id))
        except Exception:  # noqa: BLE001 - not a manifest: nothing to say
            return False
        return isinstance(m, dict) and isinstance(m.get("exit_code"), int) and m["exit_code"] != 0

    async def _all_empty(self, vids: list[str]) -> bool:
        """True when every input is an empty result (`[]`). The answer then names the same parents, so
        it carries their labels and reveals no more than the empty result itself."""
        if not vids:
            return False
        for vid in vids:
            try:
                raw = await self._content.read(vid, "control", self._run_id)
                if json.loads(raw) != []:
                    return False
            except Exception:  # noqa: BLE001 - not JSON or unreadable: the extractor decides
                return False
        return True

    def _sources(self, refs: list[str]) -> list[str]:
        """The tools that produced the references an extract reads (a closed set: catalog tools),
        never the plan-chosen reference names themselves."""
        made: dict[str, str] = {}

        def walk(steps: list[dict[str, Any]]) -> None:
            for st in steps:
                if st.get("op") == "call" and "out" in st:
                    made[st["out"]] = st["tool"]
                walk(st.get("body") or [])
                for case in (st.get("cases") or {}).values():
                    walk(case)

        walk(self._plan.get("steps") or [])
        tools = {made.get(r[1:], "") for r in refs}
        known = sorted(label(t) for t in tools if t in self._catalog.tools)
        return known[:3]

    def _feeds_call(self, name: str) -> bool:
        """An argument of some tool call in the plan refers to this result directly."""

        def walk(steps: list[dict[str, Any]]) -> bool:
            return any(
                any(
                    isinstance(v, dict) and v.get("ref") == f"${name}"
                    for v in (st.get("args") or {}).values()
                )
                or walk(st.get("body") or [])
                or any(walk(case) for case in (st.get("cases") or {}).values())
                for st in steps
            )

        return walk(self._plan.get("steps") or [])

    def _arg_summary(self, tool: Any, fw_args: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
        """Per argument: its name (from the tool schema), integrity, confidentiality, tags and the
        number of readers or their group names. Labels only; a literal is marked as such."""
        props = (tool.input_schema or {}).get("properties") or {}
        out: list[dict[str, Any]] = []
        for name, a in list(fw_args.items())[:12]:
            item: dict[str, Any] = {"name": label(name) if name in props else "?"}
            meta = self._metas.get(a.get("ref", ""))
            if meta is None:
                item["source"] = "literal" if "literal" in a else "value"
            else:
                clauses = reader_clauses(meta.readers)
                named = sorted({r for c in clauses for r in c})
                item.update(
                    source="value",
                    integrity=meta.integrity,
                    confidentiality=meta.confidentiality,
                    tags=list(meta.tags),
                    readers=len(named) if clauses else 1,  # no clause: public
                    groups=[r for r in named if r.startswith("group:")][:5],
                )
            out.append(item)
        return out

    async def _json(self, vid: str) -> Any:
        try:
            return json.loads(await self._content.read(vid, "control", self._run_id))
        except ValueError:
            raise RunStop("failed", "VALUE_NOT_JSON") from None

    async def _project(self, parent: str, value: Any) -> str:
        """Store a field/item of an existing value as a new value (label joins from the parent)."""
        if isinstance(value, str):
            vtype, content = "text", value
        elif isinstance(value, int | float) and not isinstance(value, bool):
            vtype, content = "number", json.dumps(value)
        else:
            vtype, content = "json", json.dumps(value, sort_keys=True)
        return await self._fw.derive([parent], content, vtype, "composed")

    async def _resolve_arg(
        self, val: dict[str, Any], env: dict[str, str], stored: str | None = None
    ) -> tuple[dict[str, Any], Any]:
        """(firewall arg form, concrete value for call-time validation)."""
        if "literal" in val:  # data, even if it looks like {"ref": ...}
            return {"literal": val["literal"]}, val["literal"]
        vid = env[val["ref"][1:]]
        if "field" in val:
            obj = await self._json(vid)
            if not isinstance(obj, dict) or val["field"] not in obj:
                raise RunStop("failed", "FIELD_MISSING")
            # a repeated call reuses the id its pending call already holds: the approval is bound to it
            vid = stored or await self._project(vid, obj[val["field"]])
        meta = await self._fw.value_meta(vid)
        self._metas[vid] = meta
        raw = await self._content.read(vid, "control", self._run_id)
        value: Any = raw
        if meta.value_type in ("json", "number"):
            try:
                value = json.loads(raw)
            except ValueError:
                raise RunStop("failed", "ARGS_INVALID_AT_CALL") from None
        return {"ref": vid}, value

    async def _concrete(self, fw_args: dict[str, dict[str, Any]]) -> dict[str, Any]:
        """Concrete argument values of a call the firewall allowed, for in-process execution."""
        out: dict[str, Any] = {}
        for name, a in fw_args.items():
            if "literal" in a:
                out[name] = a["literal"]
                continue
            meta = await self._fw.value_meta(a["ref"])
            raw = await self._content.read(a["ref"], "control", self._run_id)
            if meta.value_type in ("json", "number"):
                try:
                    out[name] = json.loads(raw)
                except ValueError:
                    raise RunStop("failed", "ARGS_INVALID_AT_CALL") from None
            else:
                out[name] = raw
        return out

    async def _call(
        self,
        step: dict[str, Any],
        rest: list[dict[str, Any]],
        env: dict[str, str],
        state: dict[str, Any],
        approval_id: str | None,
    ) -> StepOutcome:
        if self._emit:  # the run page: "Checking and calling <tool>" (the tool's name only)
            await self._emit("working", [], decision="call", tool=step["tool"])
        tool = self._catalog.get(step["tool"])
        if tool is None:
            raise RunStop("failed", "UNKNOWN_TOOL")
        fw_args: dict[str, dict[str, Any]] = {}
        concrete: dict[str, Any] = {}
        resubmit = bool(approval_id) and state.get("pending_args") is not None
        if resubmit:  # the exact args the approval is bound to: value ids, never re-derived
            fw_args = state["pending_args"]
        else:
            stored: dict[str, str] = {}
            if self._attempt > 1 and self._pending_refs is not None:
                stored = await self._pending_refs(state["run_id"], state["step_no"])
            for name, val in step["args"].items():
                fw_args[name], concrete[name] = await self._resolve_arg(val, env, stored.get(name))
        try:  # resolved values were not checked by the static validator
            schema = tool.input_schema
            bad = (
                next(
                    validator_for(schema)(schema, format_checker=FormatChecker()).iter_errors(
                        concrete
                    ),
                    None,
                )
                is not None
            )
        except Exception:  # noqa: BLE001 - unusable pinned schema or RecursionError: fail closed
            bad = True
        if bad and not resubmit:
            raise RunStop("failed", "ARGS_INVALID_AT_CALL")
        # an empty value read from a result (the page has no IBAN) is nothing found as well
        found = {n for n, val in step["args"].items() if isinstance(val, dict) and "ref" in val}
        if not resubmit and any(
            NOTHING_FOUND in _text(v)
            or NOT_FOUND in _text(v)
            or (n in found and not _text(v).strip())
            for n, v in concrete.items()
        ):
            raise RunStop("failed", "NOTHING_FOUND")  # the words never go on into a call
        n = state["step_no"]
        is_rag = step["tool"] == RAG_TOOL
        if is_rag and self._rag is None:
            raise RunStop("failed", "RAG_UNAVAILABLE")
        ext = is_rag or (self._external is not None and self._external.handles(step["tool"]))
        # the tool is in the (narrowed) catalog here, so its name is one of a closed set
        with span(
            f"tool · {label(step['tool'])}",
            tool=label(step["tool"]),
            risk_tier=tool.risk,
            step=n,
            n_args=len(fw_args),
        ) as sp:
            sp.io(input={"tool": label(step["tool"]), "args": self._arg_summary(tool, fw_args)})
            res: ToolCallResult = await self._send_call(
                state["run_id"], n, step["tool"], fw_args, ext, approval_id, tool
            )
            sp.set(
                decision=res.status,
                code=res.code or None,
                risk_tier=tool.risk,
                approval_id=res.approval_id or approval_id or None,
            )
            sp.io(output={"decision": res.status, "code": res.code, "risk_tier": tool.risk})
            sp.rename(f"tool · {label(step['tool'])} → {tool_outcome(res.status, res.code)}")
            if res.status == "pending_approval":
                sp.flag("WARNING", "approval required")
            elif res.status in ("blocked", "failed"):
                sp.flag("ERROR", flag_message(res.code, res.safe_message))
        await self._trace_decided(step["tool"], res, fw_args, resubmit)
        if res.status == "allowed":
            if is_rag:
                with span("rag search") as rsp:
                    out_id = await self._run_rag(
                        res.tool_call_id,
                        fw_args,
                        n,
                        state,
                        rsp,
                        None if resubmit else concrete,  # a resubmit resolved nothing
                    )
            elif ext:
                assert self._external is not None
                out_id = await self._run_external(step["tool"], res.tool_call_id, fw_args, n, state)
            else:
                out_id = res.output_value_id
            env[step["out"]] = out_id
            if self._emit:
                await self._emit(
                    "step_result", [("output", out_id)], tool=step["tool"], decision="succeeded"
                )
            if step["tool"] == PYTHON_TOOL and await self._python_failed(out_id):
                raise RunStop("failed", "PYTHON_FAILED", n)  # its output stays visible in the trace
            done = {
                "todo": rest,
                "env": env,
                "step_no": n + 1,
                "executed": state["executed"] + 1,
                "pending_args": None,
            }
            act = ACTIONS.get(step["tool"])
            if act is not None or step["tool"] == TRANSFER_TOOL:
                # descriptors only: the result's value id and the args a sentence may name
                entry = {
                    "tool": step["tool"],
                    "ref": out_id,
                    "args": {n: fw_args[n] for n in (act.args if act else ()) if n in fw_args},
                    "approved": resubmit and state.get("approval_kind") == "approver",
                }
                done["receipts"] = [*state.get("receipts", []), entry]
            elif step["tool"] == BALANCE_TOOL:
                done["balance"] = out_id
            return StepOutcome("continue", done)
        if res.status == "pending_approval":
            return StepOutcome(
                "pending",
                {
                    "step_no": n,
                    "pending_args": fw_args,
                    "pending_tool": step["tool"],
                    "approval_kind": res.kind,
                },
                approval_id=res.approval_id,
            )
        if res.code in STOP_CODES:
            raise RunStop("halted", res.code, n, res.safe_message)
        if res.status == "failed":
            code = await self._failure(step["tool"], res.code, res.output_value_id)
            if code == "NOT_FOUND":  # the user has no such record: an honest answer, no more steps
                nothing = {"literal": NOT_FOUND, "from_retrieved_content": False}
                return StepOutcome(
                    "continue",
                    {
                        "todo": [],
                        "answer": [nothing],
                        "step_no": n + 1,
                        "executed": state["executed"] + 1,
                        "pending_args": None,
                    },
                )
            if code != res.code:
                raise RunStop("failed", code, n, TEXTS[code])
        # blocked (a firewall denial) or failed (a tool/sandbox failure): one plan, so the run ends
        # with the firewall's code. If the firewall halted the run, finalize keeps `halted`.
        raise RunStop("failed", res.code, n, res.safe_message)

    async def _failure(self, tool: str, code: str, value_id: str) -> str:
        """The run's code for a failed call: the firewall's, or a more exact one of a closed set."""
        transfer = tool == TRANSFER_TOOL
        if transfer and code == "SANDBOX_UNAVAILABLE":
            return code
        if code != "TOOL_ERROR" or not (transfer or tool in OWN_RECORD):
            return "OUTCOME_UNKNOWN" if transfer else code
        try:
            text = await self._content.read(value_id, "control", self._run_id)
        except WardenError:
            text = ""
        # the MCP server puts its own fixed words before the tool's message
        text = text.removeprefix(f"Error executing tool {tool.split('.', 1)[1]}: ")
        if not transfer:
            absent = text.startswith(f"NOT_FOUND: {OWN_RECORD[tool]} not found")
            return "NOT_FOUND" if absent else code
        head = re.match(r"[A-Z][A-Z0-9_]+", text)
        if head is None or head[0] not in NOT_SENT:
            return "OUTCOME_UNKNOWN"
        return head[0] if head[0] in TRANSFER_REFUSALS else code

    async def _send_call(
        self,
        run_id: str,
        n: int,
        tool_name: str,
        fw_args: dict[str, dict[str, Any]],
        ext: bool,
        approval_id: str | None,
        tool: Any,
    ) -> ToolCallResult:
        """The one place that sends a call to the firewall. A call that may have been sent (this step
        was tried before, or the answer never came) is never simply sent again: the firewall's
        record says what became of it first (`call_outcome`). A tool that changes something is
        never run twice."""

        transfer = tool_name == TRANSFER_TOOL
        unknown = "OUTCOME_UNKNOWN" if transfer else None
        if tool_name in ACTIONS:
            unknown = "TOOL_OUTCOME_UNKNOWN"
        # no usable answer from the firewall: for a tool that acts a broken one counts too
        lost = {"FIREWALL_UNAVAILABLE", *(["FIREWALL_ERROR"] if unknown else [])}

        async def send(step_no: int) -> ToolCallResult:
            out = await call(step_no)
            # The stored token may have been replaced (two reissues, the older one stored last).
            # Nothing ran: once more with a new one. The firewall refuses the reissue for a real
            # stop (run ended, agent suspended or killed, user disabled), and the block stands.
            revoked = out.status == "blocked" and out.code == "CAPABILITY_REVOKED"
            if revoked and self._renew and await self._renew():
                out = await call(step_no)
            return out

        async def call(step_no: int) -> ToolCallResult:
            return await self._fw.toolcall(
                run_id,
                step_no,
                tool_name,
                fw_args,
                self._capability_for(run_id),
                executor="external" if ext else "sandbox",
                approval_id=approval_id or None,
            )

        async def after_a_stop() -> ToolCallResult | None:
            try:
                out = await self._fw.call_outcome(run_id, n)
            except WardenError as e:
                raise StepRetry(unknown or e.code) from None
            if out.outcome == "none":
                return None  # never started, and closed so that it can never start later
            if out.outcome == "failed":  # it surely never reached the tool: its own code
                code = out.code or "TOOL_ERROR"
                if code == "TOOL_ERROR":  # only the tool's message can say what happened
                    code = await self._failure(tool_name, code, out.output_value_id)
                raise RunStop("halted" if code in STOP_CODES else "failed", code, n)
            if out.outcome == "pending_approval":
                if approval_id and out.approval_id == approval_id:
                    return await send(n)  # the approved call, not yet used: this is the resubmit
                return ToolCallResult(
                    "pending_approval", approval_id=out.approval_id, kind=out.kind
                )
            if out.outcome == "done" and not ext:
                return ToolCallResult("allowed", output_value_id=out.output_value_id)
            if out.changes:  # unknown (or a done call whose result post was lost): may have run
                if transfer:
                    raise RunStop("failed", "OUTCOME_UNKNOWN", n, TEXTS["OUTCOME_UNKNOWN"])
                raise RunStop("failed", "TOOL_OUTCOME_UNKNOWN", n, UNKNOWN_TEXT)
            # a tool that only reads: again, under a step number of its own (the old one is used)
            return await send(n + 1_000_000 * max(1, self._attempt))

        if self._attempt > 1:  # also a resubmit after an approval: it may have been sent already
            found = await after_a_stop()
            if found is not None:
                return found
        try:
            return await send(n)
        except WardenError as e:
            if e.code not in lost:
                raise
        found = await after_a_stop()  # no answer: it may have run
        if found is not None:
            return found
        try:
            return await send(n)
        except WardenError as e:
            if unknown and e.code in lost:
                raise RunStop("failed", unknown, n, TEXTS[unknown]) from None
            raise

    async def _trace_decided(
        self, tool: str, res: ToolCallResult, fw_args: dict[str, dict[str, Any]], resubmit: bool
    ) -> None:
        """The firewall's decision for the trace: its code and safe message, value ids with labels.
        The resubmission of an approved call is not a new decision (approval_decided covers it)."""
        if self._emit is None:
            return
        args = [(n, a["ref"]) for n, a in fw_args.items() if "ref" in a]
        if res.status in ("allowed", "failed"):  # a tool failure follows an allow decision
            if not resubmit:
                await self._emit("step_decided", args, tool=tool, decision="allowed")
            if res.status == "failed":
                out = [("output", res.output_value_id)] if res.output_value_id else []
                await self._emit(
                    "step_result",
                    out,
                    tool=tool,
                    decision="failed",
                    code=res.code,
                    message=res.safe_message,
                )
            return
        await self._emit(
            "step_decided",
            args,
            tool=tool,
            decision="pending_approval" if res.status == "pending_approval" else "blocked",
            code=res.code or None,
            message=res.safe_message or None,
        )

    async def _run_external(
        self,
        tool: str,
        tool_call_id: str,
        fw_args: dict[str, dict[str, Any]],
        n: int,
        state: dict[str, Any],
    ) -> str:
        """The firewall allowed an executor=external call: run it here, post the result, and use
        the output value the firewall labelled (never the text we got)."""
        assert self._external is not None
        content, is_error = await self._external.run(tool, await self._concrete(fw_args))
        posted = await self._fw.post_result(
            tool_call_id, content, is_error, self._capability_for(state["run_id"])
        )
        if posted.status == "failed":  # a tool error ends the run, as a sandbox failure does
            raise RunStop("failed", "TOOL_ERROR", n, "The tool reported an error.")
        return posted.output_value_id

    async def _run_rag(
        self,
        tool_call_id: str,
        fw_args: dict[str, dict[str, Any]],
        n: int,
        state: dict[str, Any],
        sp: Span | None = None,
        concrete: dict[str, Any] | None = None,
    ) -> str:
        """Search as the run's user and post chunk ids only (never text or labels): the firewall
        re-checks the readers, reads each chunk's labels itself and returns the manifest value.
        A failed search is posted as an error (a stable code, never exception text) and ends the
        run with that code."""
        assert self._rag is not None
        capability = self._capability_for(state["run_id"])
        try:
            if concrete is None:
                concrete = await self._concrete(fw_args)
            query = concrete.get("query")
            if not isinstance(query, str):
                raise RunStop("failed", "ARGS_INVALID_AT_CALL")
            ids = await self._rag.chunk_ids(state["user_id"], query)
            if sp is not None:
                sp.set(rag_hits=len(ids))
                sp.io(output={"hits": len(ids)})
        except RunStop:
            raise
        except Exception as e:  # noqa: BLE001 - recorded as a tool error, then the run ends
            code = e.code if isinstance(e, WardenError) and _CODE.match(e.code) else "TOOL_ERROR"
            if code == "TOOL_ERROR":
                log.error("rag.search failed: %s", type(e).__name__)
            await self._fw.post_result(tool_call_id, code, True, capability)
            raise RunStop("failed", code, n, "The search failed.") from None
        posted = await self._fw.post_result(tool_call_id, "", False, capability, chunk_ids=ids)
        return posted.output_value_id

    async def _answer(
        self,
        step: dict[str, Any],
        rest: list[dict[str, Any]],
        env: dict[str, str],
        state: dict[str, Any],
    ) -> StepOutcome:
        with span("answer"):
            return await self._answer_parts(step, rest, env, state)

    async def _answer_parts(
        self,
        step: dict[str, Any],
        rest: list[dict[str, Any]],
        env: dict[str, str],
        state: dict[str, Any],
    ) -> StepOutcome:
        parts = list(state["answer"])
        for p in step["parts"]:  # descriptors only: content is rendered at response time
            if "literal" in p:
                parts.append({"literal": _text(p["literal"]), "from_retrieved_content": False})
                continue
            vid = env[p["ref"][1:]]
            meta = await self._fw.value_meta(vid)
            parts.append(
                {
                    "ref": vid,
                    "field": p.get("field"),
                    "from_retrieved_content": meta.integrity != "trusted",
                }
            )
        return StepOutcome(
            "continue", {"todo": rest, "answer": parts, "executed": state["executed"] + 1}
        )


PYTHON_TOOL = "pyexec.run"
NOTHING_FOUND = "Nothing found."


def _nothing_found(schema: Any, sources: list[str] | None = None) -> str | None:
    """The value of an extract over empty input: an object that fits the step's schema, with the
    words "Nothing found." in its string fields. None when the schema cannot hold that (a number, an
    enum, a limit): then the extractor decides."""
    props = schema.get("properties") if isinstance(schema, dict) else None
    if not isinstance(props, dict) or not props:
        return None
    obj: dict[str, Any] = {}
    for k, v in props.items():
        t = v.get("type") if isinstance(v, dict) else None
        if t == "string" and "enum" not in v:
            obj[k] = NOTHING_FOUND
            if sources == [RAG_TOOL] and k == "answer":  # a search with no hits
                obj[k] = NOT_FOUND
            if sources == ["calendar.list_events"]:  # "Am I free?": say what an empty day means
                obj[k] += " There are no events in the calendar for that time."
        elif t == "array":
            obj[k] = []
        else:
            return None
    try:
        if next(validator_for(schema)(schema).iter_errors(obj), None) is not None:
            return None
    except Exception:  # noqa: BLE001 - an unusable schema: the extractor decides
        return None
    return json.dumps(obj, sort_keys=True)


async def render_answer(
    content: ContentClient,
    run_id: str,
    parts: list[dict[str, Any]],
    firewall: Any = None,
    known: Mapping[tuple[str, str | None], dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Descriptors -> [{"text", "from_retrieved_content"}]. Reads value content (purpose=answer)
    at response time only; the result is returned to the caller and never stored in graph state.
    A part the run's user may not read is withheld: {"withheld": "READER_DENIED", ...} with no
    text. A rag.search manifest is rendered as citations (title + uri) with a `citations` list, only
    when the value's lineage proves it (every listed chunk value is a firewall-set parent; without a
    firewall client nothing is a manifest); manifest-shaped text from any other value is plain text. A field that cannot be read (not JSON, too deeply nested, missing) is withheld as
    FIELD_UNAVAILABLE. Any other refusal raises WardenError. `known` holds parts this call's run
    already rendered, by (ref, field): values never change, so they are taken as they are."""
    out: list[dict[str, Any]] = []
    for p in parts:
        flag = p["from_retrieved_content"]
        if "literal" in p:
            out.append({"text": p["literal"], "from_retrieved_content": flag})
            continue
        if known and (done := known.get((p["ref"], p.get("field")))) is not None:
            out.append(done)
            continue
        try:
            text = await content.read(p["ref"], "answer", run_id)
        except WardenError as e:
            if e.code != "READER_DENIED":
                raise
            out.append({"withheld": "READER_DENIED", "from_retrieved_content": flag})
            continue
        if p.get("field") is not None:
            try:  # attacker-shaped tool output: deep nesting or a missing field withholds the part
                obj = json.loads(text)
                if not isinstance(obj, dict) or p["field"] not in obj:
                    raise ValueError("field unavailable")
                text = _text(obj[p["field"]])
            except (ValueError, RecursionError):
                out.append({"withheld": "FIELD_UNAVAILABLE", "from_retrieved_content": flag})
                continue
        items = None
        if p.get("field") is None and firewall is not None and parse_manifest(text) is not None:
            meta = await firewall.value_meta(p["ref"])
            items = chunk_values_of(text, list(meta.parents))
        if items is not None:  # a rag.search result: citations only, never chunk text
            lines = "\n".join(f"- {i['title']} ({i['uri']})" for i in items)
            cites = [{"title": i["title"], "uri": i["uri"]} for i in items]
            out.append(
                {"text": f"Sources:\n{lines}", "citations": cites, "from_retrieved_content": flag}
            )
            continue
        out.append({"text": text, "from_retrieved_content": flag})
    return out


def only_used(part: dict[str, Any], used: Collection[str]) -> dict[str, Any]:
    """A rendered sources part, cut to the documents the answer quoted. Unchanged when that would
    leave none: what was searched stays visible."""
    cites = [c for c in part.get("citations", []) if c["uri"] in used]
    cites = list({c["uri"]: c for c in cites}.values())
    if not cites:
        return part
    lines = "\n".join(f"- {c['title']} ({c['uri']})" for c in cites)
    return {**part, "text": f"Sources:\n{lines}", "citations": cites}


def without_sources(
    rendered: list[dict[str, Any]],
    parts: list[dict[str, Any]],
    used: Collection[str] = (),
) -> tuple[bool, list[dict[str, Any]], list[dict[str, Any]]]:
    """(not_found, rendered, descriptors). The extractor says "not found" with an exact constant,
    compared here at render time only (nothing security-relevant hangs on it): then the sources
    are dropped from both lists, which are index-aligned."""
    if not any(o.get("text") == NOT_FOUND for o in rendered):
        return False, [only_used(o, used) for o in rendered] if used else rendered, parts
    keep = [i for i, o in enumerate(rendered) if "citations" not in o]
    return True, [rendered[i] for i in keep], [parts[i] for i in keep]


EMPTY_LIST_TEXT = "I checked, and there is nothing there right now."


def without_empty_lists(
    rendered: list[dict[str, Any]], parts: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool]:
    """(rendered, descriptors, all empty). An empty list ("[]") is no text for a user: it is dropped,
    and an answer that is nothing else (an empty inbox or calendar) becomes one fixed sentence."""
    keep = [i for i, o in enumerate(rendered) if o.get("text") != "[]"]
    if keep or not rendered:
        return [rendered[i] for i in keep], [parts[i] for i in keep], False
    part = {
        "literal": EMPTY_LIST_TEXT,
        "worded": True,
        "from_retrieved_content": False,
        "parents": [p["ref"] for p in parts if "ref" in p],
    }
    return [{"text": EMPTY_LIST_TEXT, "from_retrieved_content": False}], [part], True
