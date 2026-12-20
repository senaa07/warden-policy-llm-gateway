"""Redis streams for run steps: one stream per stage, one consumer group, nothing about runs.

A message is only a hint that step (run, seq) is ready; Postgres (`run_steps.claim`) decides who
works. So duplicates and lost messages are harmless: the reconciler publishes again. Messages hold
exactly `run` and `seq`. A malformed message goes to the dead stream with the code BAD_MESSAGE and
no field content, then it is acknowledged. Acknowledging also deletes the entry, so a stream only
holds what is waiting or pending and needs no trimming.
"""

import logging
import re
from dataclasses import dataclass
from typing import Any

from redis.exceptions import ResponseError

log = logging.getLogger(__name__)

GROUP = "workers"
MAX_RUN_ID = 100
DEAD_MAXLEN = 1000


@dataclass(frozen=True)
class Msg:
    stage: str
    id: str
    run_id: str
    seq: int


def _s(v: Any) -> str:
    return v.decode() if isinstance(v, bytes) else str(v)


_RUN = re.compile(r"[A-Za-z0-9_.:-]+")
_SEQ = re.compile(r"[0-9]{1,9}")


class Broker:
    def __init__(self, redis: Any, consumer_name: str, prefix: str = "warden:s:") -> None:
        self._r = redis
        self.consumer = consumer_name
        self.prefix = prefix

    def key(self, stage: str) -> str:
        return f"{self.prefix}{stage}"

    @property
    def dead_key(self) -> str:
        return f"{self.prefix}dead"

    async def publish(self, stage: str, run_id: str, seq: int) -> None:
        await self._r.xadd(self.key(stage), {"run": run_id, "seq": str(seq)})

    async def _ensure(self, stage: str) -> None:
        try:
            await self._r.xgroup_create(self.key(stage), GROUP, id="0", mkstream=True)
        except ResponseError as e:
            if "BUSYGROUP" not in str(e):
                raise

    async def read(self, stage: str, count: int, block_ms: int = 2000) -> list[Msg]:
        """New messages for this consumer. The group and stream are created when missing (Redis
        was flushed, or first start)."""
        for _ in range(2):
            try:
                got = await self._r.xreadgroup(
                    GROUP, self.consumer, {self.key(stage): ">"}, count=count, block=block_ms
                )
            except ResponseError as e:
                if "NOGROUP" not in str(e):
                    raise
                await self._ensure(stage)
                continue
            entries = [e for _, es in (got or []) for e in es]
            return await self._parse(stage, entries)
        return []

    async def stale(self, stage: str, min_idle_ms: int, count: int) -> list[Msg]:
        """Messages another consumer took and did not acknowledge for `min_idle_ms` (it died)."""
        for _ in range(2):
            try:
                got = await self._r.xautoclaim(
                    self.key(stage),
                    GROUP,
                    self.consumer,
                    min_idle_time=min_idle_ms,
                    start_id="0-0",
                    count=count,
                )
            except ResponseError as e:
                if "NOGROUP" not in str(e):
                    raise
                await self._ensure(stage)
                continue
            return await self._parse(stage, [e for e in got[1] if e and e[1] is not None])
        return []

    async def _parse(self, stage: str, entries: list[Any]) -> list[Msg]:
        out: list[Msg] = []
        for mid, fields in entries:
            msg = self._valid(stage, _s(mid), fields)
            if msg is not None:
                out.append(msg)
                continue
            await self.dead(stage, "", 0, "BAD_MESSAGE")
            await self.ack(Msg(stage, _s(mid), "", 0))
        return out

    @staticmethod
    def _valid(stage: str, mid: str, fields: Any) -> Msg | None:
        try:
            f = {_s(k): _s(v) for k, v in fields.items()}
        except Exception:  # noqa: BLE001 - any odd shape is a bad message
            return None
        run, seq = f.get("run", ""), f.get("seq", "")
        if set(f) != {"run", "seq"} or not _RUN.fullmatch(run) or len(run) > MAX_RUN_ID:
            return None  # a newline or a strange character never reaches a log line
        if not _SEQ.fullmatch(seq) or int(seq) < 1:  # at most 9 digits: int() of a huge one is slow
            return None
        return Msg(stage, mid, run, int(seq))

    async def ack(self, msg: Msg) -> None:
        async with self._r.pipeline(transaction=True) as p:
            p.xack(self.key(msg.stage), GROUP, msg.id)
            p.xdel(self.key(msg.stage), msg.id)
            await p.execute()

    async def dead(self, stage: str, run_id: str, seq: int, code: str) -> None:
        await self._r.xadd(
            self.dead_key,
            {"stage": stage, "run": run_id, "seq": str(seq), "code": code},
            maxlen=DEAD_MAXLEN,
            approximate=True,
        )

    async def depth(self, stage: str) -> dict[str, int]:
        """waiting (not delivered), pending (delivered, not acknowledged), oldest_age_ms of the
        oldest entry; all 0 when the stream does not exist."""
        key = self.key(stage)
        try:
            length = int(await self._r.xlen(key))
            groups = await self._r.xinfo_groups(key)
        except ResponseError:
            return {"waiting": 0, "pending": 0, "oldest_age_ms": 0}
        pending = sum(int(g["pending"]) for g in groups if _s(g["name"]) == GROUP)
        oldest = await self._r.xrange(key, count=1)
        age = 0
        if oldest:
            secs, micros = await self._r.time()
            age = max(
                0, int(secs) * 1000 + int(micros) // 1000 - int(_s(oldest[0][0]).split("-")[0])
            )
        return {"waiting": max(0, length - pending), "pending": pending, "oldest_age_ms": age}
