"""The visible trace of a web run: append-only `run_events` rows plus a Redis ping per event.

An event holds references and labels only: value ids with their label (integrity, confidentiality,
readers), the tool name, the firewall's decision, code and safe message. Never value content and
never tool arguments; `refs` items are rebuilt from a fixed key list so nothing else can slip in.
Only runs with `runs.source = 'web'` get events (the :8000 service path is untouched).
"""

import contextvars
import json
import logging
from collections.abc import Iterable, Mapping
from typing import Any, Protocol

log = logging.getLogger(__name__)

# The broker step (run_steps.seq) being executed: its events are written once, whatever the retries.
STEP: contextvars.ContextVar[int | None] = contextvars.ContextVar("warden_event_step", default=None)

MESSAGE_MAX = 500
# `field` is set on an answer event's refs only: the one field of the value the part shows (null: the
# whole value); a ref without it has no known field and is withheld by the reveal
REF_KEYS = ("value_id", "label", "integrity", "confidentiality", "readers", "field")


def channel(run_id: str) -> str:
    return f"warden:run:{run_id}"


class ValueMetaSource(Protocol):
    async def value_meta(
        self, value_id: str, ref: str | None = None, source: str | None = None
    ) -> Any: ...


async def label_refs(
    firewall: ValueMetaSource, named: Iterable[tuple[Any, ...]]
) -> list[dict[str, Any]]:
    """[(name, value id)] -> refs with the firewall's effective label. A value whose label cannot
    be read is left out (the trace never guesses a label)."""
    out: list[dict[str, Any]] = []
    for name, vid, *extra in named:
        try:
            m = await firewall.value_meta(vid)
        except Exception as e:  # noqa: BLE001 - a missing label never stops a run
            log.warning("label of %s not read: %s", vid, type(e).__name__)
            continue
        out.append(
            {
                "value_id": vid,
                "label": name,
                "integrity": m.integrity,
                "confidentiality": m.confidentiality,
                "readers": list(m.readers),
                **({"field": extra[0]} if extra else {}),
            }
        )
    return out


def _clean(refs: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    return [{k: r[k] for k in REF_KEYS if k in r} for r in refs]


class RunEvents:
    def __init__(self, pool: Any, redis: Any) -> None:
        self._pool = pool
        self._redis = redis

    @property
    def redis(self) -> Any:
        return self._redis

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
    ) -> int:
        """Append the next event of a web run and publish `{"seq": n}` on `warden:run:<id>` after
        the commit. Returns the seq, or 0 when nothing was written (not a web run, or a second
        `run_ended`). The run row is locked while the seq is taken, so seqs are gapless."""
        async with self._pool.acquire() as conn, conn.transaction():
            # NO KEY UPDATE: serializes emitters of one run without blocking FK inserts elsewhere
            source = await conn.fetchval(
                "SELECT source FROM runs WHERE id = $1 FOR NO KEY UPDATE", run_id
            )
            if source != "web":
                return 0
            if kind == "run_ended" and await conn.fetchval(
                "SELECT 1 FROM run_events WHERE run_id = $1 AND kind = 'run_ended'", run_id
            ):
                return 0  # a run ends once, whichever path got there first
            seq = await conn.fetchval(
                "SELECT COALESCE(max(seq), 0) + 1 FROM run_events WHERE run_id = $1", run_id
            )
            step = STEP.get()
            if step is not None and await conn.fetchval(
                "SELECT 1 FROM run_events WHERE run_id = $1 AND step = $2 AND kind = $3",
                run_id,
                step,
                kind,
            ):
                return 0  # this step was tried before and wrote it already
            await conn.execute(
                "INSERT INTO run_events (run_id, seq, kind, tool, decision, code, message, approval_id,"
                " refs, step) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10)",
                run_id,
                seq,
                kind,
                tool,
                decision,
                code,
                message[:MESSAGE_MAX] if message is not None else None,
                approval_id,
                json.dumps(_clean(refs)),
                step,
            )
        try:
            await self._redis.publish(channel(run_id), json.dumps({"seq": seq}))
        except Exception as e:  # noqa: BLE001 - subscribers replay from the table
            log.warning("run event %s/%s not published: %s", run_id, seq, type(e).__name__)
        return int(seq)

    async def close(self) -> None:
        await self._redis.aclose()
