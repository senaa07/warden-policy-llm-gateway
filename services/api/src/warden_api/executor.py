"""Plan executor (design 7.3/7.4): runs one concrete task of a validated plan per call.

The only non-planner module that reads value content (purpose=answer): for `for_each` lengths,
`if_enum` values, `field` projections, call-time argument validation and the final answer. Reads
never go to an LLM or to the planner. State is plain JSON (a task list and name -> value id
bindings) so a LangGraph checkpoint can persist it; the capability never enters it.

Planner feedback (`Blocked`) is built only from `ToolCallResult.code` + `safe_message` (and a
fixed text for one extractor refusal code), never from exception text. `ValueMeta.source` comes
from the catalog-validated tool of the executed step, never from tool output.
"""

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal

from jsonschema import FormatChecker
from jsonschema.validators import validator_for
from warden_common.errors import WardenError

from warden_api.content import ContentClient
from warden_api.extractor import ExtractionFailed, Extractor
from warden_api.firewall_client import FirewallClient, ToolCallResult
from warden_api.plan.validate import Catalog
from warden_api.planner import Blocked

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
# Extractor refusals that become a step block, with fixed text (never the exception's).
EXTRACT_BLOCKS = {
    "LLM_CONFIDENTIALITY_EXCEEDED": "The data is too confidential to be read by the local model."
}


class RunStop(Exception):
    """Ends the run fail closed. `code` is a stable code; no exception text is carried."""

    def __init__(self, status: Literal["failed", "halted"], code: str) -> None:
        super().__init__(code)
        self.status = status
        self.code = code


@dataclass
class StepOutcome:
    kind: Literal["continue", "done", "pending", "blocked"]
    update: dict[str, Any] = field(default_factory=dict)
    blocked: Blocked | None = None
    approval_id: str = ""
    denial: bool = False  # a firewall denial (counts toward the halt), not a tool failure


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
    ) -> None:
        self._fw = firewall
        self._content = content
        self._extractor = extractor
        self._catalog = catalog  # already narrowed to the agent's capability
        self._capability_for = capability_for  # run_id -> capability (never persisted or logged)

    async def execute(
        self, plan: dict[str, Any], state: dict[str, Any], approval_id: str | None = None
    ) -> StepOutcome:
        """Run the next task. `approval_id` resubmits the pending call after an approval."""
        del plan  # the validated plan is already expanded into state["todo"]
        todo: list[dict[str, Any]] = list(state["todo"])
        if not todo:
            return StepOutcome("done")
        try:
            return await self._run(todo, state, approval_id)
        except RunStop:
            raise
        except ExtractionFailed as e:
            if e.cause_code in EXTRACT_BLOCKS:
                return StepOutcome(
                    "blocked",
                    {"todo": todo[1:]},
                    Blocked(e.cause_code, EXTRACT_BLOCKS[e.cause_code]),
                )
            raise RunStop("failed", "EXTRACTION_FAILED") from None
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
            vid = await self._extractor.extract(
                state["run_id"],
                [env[r[1:]] for r in step["from"]],
                step["schema"],
                step["instruction"],
            )
            env[step["out"]] = vid
            produced = [*state["produced"], {"name": step["out"], "id": vid, "source": None}]
            return StepOutcome(
                "continue",
                {
                    "todo": rest,
                    "env": env,
                    "executed": state["executed"] + 1,
                    "produced": produced,
                },
            )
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

    async def _json(self, vid: str) -> Any:
        try:
            return json.loads(await self._content.read(vid, "answer"))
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
        self, val: dict[str, Any], env: dict[str, str]
    ) -> tuple[dict[str, Any], Any]:
        """(firewall arg form, concrete value for call-time validation)."""
        if "literal" in val:  # data, even if it looks like {"ref": ...}
            return {"literal": val["literal"]}, val["literal"]
        vid = env[val["ref"][1:]]
        if "field" in val:
            obj = await self._json(vid)
            if not isinstance(obj, dict) or val["field"] not in obj:
                raise RunStop("failed", "FIELD_MISSING")
            vid = await self._project(vid, obj[val["field"]])
        meta = await self._fw.value_meta(vid)
        raw = await self._content.read(vid, "answer")
        value: Any = raw
        if meta.value_type in ("json", "number"):
            try:
                value = json.loads(raw)
            except ValueError:
                raise RunStop("failed", "ARGS_INVALID_AT_CALL") from None
        return {"ref": vid}, value

    async def _call(
        self,
        step: dict[str, Any],
        rest: list[dict[str, Any]],
        env: dict[str, str],
        state: dict[str, Any],
        approval_id: str | None,
    ) -> StepOutcome:
        tool = self._catalog.get(step["tool"])
        if tool is None:
            raise RunStop("failed", "UNKNOWN_TOOL")
        fw_args: dict[str, dict[str, Any]] = {}
        concrete: dict[str, Any] = {}
        resubmit = bool(approval_id) and state.get("pending_args") is not None
        if resubmit:  # the exact args the approval is bound to: value ids, never re-derived
            fw_args = state["pending_args"]
        else:
            for name, val in step["args"].items():
                fw_args[name], concrete[name] = await self._resolve_arg(val, env)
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
        n = state["step_no"]
        res: ToolCallResult = await self._fw.toolcall(
            state["run_id"],
            n,
            step["tool"],
            fw_args,
            self._capability_for(state["run_id"]),
            approval_id=approval_id or None,
        )
        if res.status == "allowed":
            env[step["out"]] = res.output_value_id
            produced = [
                *state["produced"],
                {"name": step["out"], "id": res.output_value_id, "source": step["tool"]},
            ]
            return StepOutcome(
                "continue",
                {
                    "todo": rest,
                    "env": env,
                    "step_no": n + 1,
                    "executed": state["executed"] + 1,
                    "produced": produced,
                    "pending_args": None,
                },
            )
        if res.status == "pending_approval":
            return StepOutcome(
                "pending", {"step_no": n, "pending_args": fw_args}, approval_id=res.approval_id
            )
        if res.code in STOP_CODES:
            raise RunStop("halted", res.code)
        return StepOutcome(
            "blocked",
            {"todo": rest, "step_no": n + 1, "pending_args": None},
            Blocked(res.code, res.safe_message),
            denial=res.status == "blocked",
        )

    async def _answer(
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


async def render_answer(
    content: ContentClient, parts: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Descriptors -> [{"text", "from_retrieved_content"}]. Reads value content (purpose=answer)
    at response time only; the result is returned to the caller and never stored in graph state.
    Raises WardenError on a refused read and RunStop on a malformed field."""
    out: list[dict[str, Any]] = []
    for p in parts:
        if "literal" in p:
            text = p["literal"]
        else:
            text = await content.read(p["ref"], "answer")
            if p.get("field") is not None:
                try:
                    obj = json.loads(text)
                except ValueError:
                    raise RunStop("failed", "VALUE_NOT_JSON") from None
                if not isinstance(obj, dict) or p["field"] not in obj:
                    raise RunStop("failed", "FIELD_MISSING")
                text = _text(obj[p["field"]])
        out.append({"text": text, "from_retrieved_content": p["from_retrieved_content"]})
    return out
