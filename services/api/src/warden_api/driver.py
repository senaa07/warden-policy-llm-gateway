"""One step of a run: the stage handlers the broker's `StageRunner` calls.

A message is one step (`run_steps` row) of one run. The handler loads the run's checkpoint, derives
the stage of the next graph node from it (`graph.stage_of`, never from the message), and runs
exactly that node with `interrupt_after="*"`; several short `control` nodes may follow in the same
message, never `execute_step`. It returns the stage of the next node, or None when the run ended
or paused (a paused run holds no live step). Every write outside the checkpoint is fenced: the
claim must still be ours (`graph.fence`, `RunSteps.renew`), else `LostClaim` and nothing is written.
Only ids and codes reach logs; nothing here puts content anywhere.
"""

import asyncio
import logging
from collections.abc import Awaitable, Callable
from typing import Any

from langgraph.types import Command

from warden_api.approval_watch import APPROVAL_SQL, decision_of
from warden_api.graph import (
    ATTEMPT,
    CLAIM,
    FENCE,
    Decision,
    LostClaim,
    RunState,
    _cas_status,
    _cfg,
    _summary,
    abort_run,
    stage_of,
)
from warden_api.run_steps import MAX_AGE_S, MAX_WORK_S, Claim, RunSteps
from warden_api.web.run_events import STEP

log = logging.getLogger(__name__)

# seconds one message of a stage may take (the tool stage is bound by the firewall's own limit)
STAGE_TIMEOUT_S = {"control": 30.0, "plan": 120.0, "extract": 120.0, "tool": 120.0, "notice": 15.0}

# opens a run's first checkpoint input from its row; None: it ended the run itself (refused, or
# served from a saved answer) and there is nothing to run
Begin = Callable[[Claim], Awaitable["RunState | None"]]
Settled = Callable[[str, dict[str, Any]], Awaitable[None]]


def _waiting_on(snap: Any) -> str:
    """The approval a paused checkpoint waits on ('' when it is not paused)."""
    for t in snap.tasks:
        for i in t.interrupts:
            if isinstance(i.value, dict) and i.value.get("approval_id"):
                return str(i.value["approval_id"])
    return ""


class StepDriver:
    def __init__(
        self,
        svc: Any,  # WardenRuns (not imported: runs.py imports this module's neighbours)
        steps: RunSteps,
        begin: Begin,
        settled: Settled | None = None,
    ) -> None:
        self.svc, self.steps, self.begin, self.settled = svc, steps, begin, settled
        self.inputs: dict[str, RunState] = {}  # service runs: the first input, in memory only

    def handlers(self) -> dict[str, Callable[[Claim], Awaitable[str | None]]]:
        return {s: self._handler(s) for s in ("control", "plan", "extract", "tool")}

    def _handler(self, stage: str) -> Callable[[Claim], Awaitable[str | None]]:
        async def handle(claim: Claim) -> str | None:
            return await self.run_step(claim, stage)

        return handle

    async def run_step(self, claim: Claim, stage: str) -> str | None:
        rt = await self.svc.runtime()
        pool = await self.svc.pool()
        nxt: list[str | None] = []

        async def mine() -> bool:
            return await self.steps.renew(claim)

        age, work = await self.steps.times(claim.run_id)
        if (
            age > MAX_AGE_S or work > MAX_WORK_S
        ):  # the run has used its time, whatever stage is next
            out = await abort_run(rt.deps, claim.run_id, "RUN_TIMEOUT")
            if await self.steps.run_ended(claim.run_id):
                await self.steps.end_all(claim.run_id)
            if self.settled is not None:
                await self.settled(claim.run_id, out)
            return None
        token, step_token = FENCE.set(mine), STEP.set(claim.seq)
        claim_token = CLAIM.set((claim.run_id, claim.seq, claim.owner))
        attempt_token = ATTEMPT.set(claim.attempt)
        try:
            async with asyncio.timeout(STAGE_TIMEOUT_S[stage]):
                out = await self.svc._drive(
                    pool, claim.run_id, lambda: self._step(rt, claim, stage, nxt)
                )
        except LostClaim:
            raise
        except TimeoutError:
            log.warning("step %s/%s of stage %s timed out", claim.run_id, claim.seq, stage)
            raise
        finally:
            FENCE.reset(token)
            CLAIM.reset(claim_token)
            STEP.reset(step_token)
            ATTEMPT.reset(attempt_token)
        if nxt and nxt[0] is None and self.settled is not None:
            await self.settled(claim.run_id, out)
        return nxt[0] if nxt else None

    async def _step(
        self, rt: Any, claim: Claim, stage: str, nxt: list[str | None]
    ) -> dict[str, Any]:
        graph, deps, run_id = rt.graph, rt.deps, claim.run_id
        cfg = _cfg(run_id)
        snap = await graph.aget_state(cfg)
        inputs: Any = None  # a RunState (the first step) or a Command (a resume)
        if not snap.next and not snap.values:  # no checkpoint: the first message of a run,
            # or a late one of an ended run, whose checkpoints are deleted: never start it again
            if not await self.steps.run_ended(run_id):
                inputs = self.inputs.pop(run_id, None) or await self.begin(claim)
            if inputs is None:
                nxt.append(None)
                return await self._ended(deps, run_id)
        ran = 0
        result: dict[str, Any] = {}
        while True:
            if inputs is None:
                if not snap.next:
                    break
                node = snap.next[0]
                if stage_of(node, snap.values) != stage or (ran and node == "execute_step"):
                    break
            first = inputs is not None
            if inputs is None and snap.next[0] == "approve" and _waiting_on(snap):
                # a resume after an approval: the decision is the firewall's record, not the message
                decision = await self._decision(snap)
                if decision is None:  # not decided yet: still paused, the watcher is armed again
                    nxt.append(None)
                    await _cas_status(deps, run_id, ("running",), "waiting_approval")
                    waiting = [i for t in snap.tasks for i in t.interrupts]
                    return _summary(deps, {**snap.values, "__interrupt__": waiting})
                inputs = Command(resume=decision)
            # one save per node, when it is done: a crash inside a node repeats that node either way
            result = await graph.ainvoke(inputs, cfg, interrupt_after="*", durability="exit")
            if first:  # the checkpoint holds the question now: the sealed copy goes
                await (await self.svc.pool()).execute(
                    "UPDATE runs SET queued_query = NULL WHERE id = $1", run_id
                )
            inputs, ran = None, ran + 1
            snap = await graph.aget_state(cfg)
            if result.get("__interrupt__") or stage != "control":
                break
        if result.get("__interrupt__"):  # paused at an approval: no live step
            nxt.append(None)
            return _summary(deps, {**snap.values, "__interrupt__": result["__interrupt__"]})
        if not snap.next:  # the graph reached its end
            nxt.append(None)
            return _summary(deps, snap.values)
        nxt.append(stage_of(snap.next[0], snap.values))
        return {"run_id": run_id, "status": "running"}

    async def _decision(self, snap: Any) -> Decision | None:
        approval_id = _waiting_on(snap)
        row = await (await self.svc.pool()).fetchrow(APPROVAL_SQL, approval_id)
        return decision_of(row) if row is not None else None  # None: nothing may run

    async def _ended(self, deps: Any, run_id: str) -> dict[str, Any]:
        row = await (await self.svc.pool()).fetchrow(
            "SELECT status::text AS status, coalesce(error, '') AS error FROM runs WHERE id = $1",
            run_id,
        )
        return {
            "run_id": run_id,
            "status": row["status"] if row else "failed",
            "error_code": row["error"] if row else "",
            "parts": [],
        }

    async def end(self, run_id: str, code: str) -> None:
        """A step that cannot go on (dead after its attempts): the run ends with `code`."""
        rt = await self.svc.runtime()
        out = await abort_run(rt.deps, run_id, code)
        if self.settled is not None:
            await self.settled(run_id, out)
