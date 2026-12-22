"""Saved answers (spec 5): the key, the sealed entry and the checks around them. Pure functions plus
`AnswerCache`, which talks to the cache Redis. Never logged: the question, parts, keys.

The key's scope only decides where an entry is found. It authorises nothing: every hit is judged by
the firewall's live effective readers of each referenced value (`readers_allow`).
"""

import array
import asyncio
import base64
import hashlib
import json
import logging
import math
import os
import re
import sys
import time
import unicodedata
from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from warden_api.cache import Cache, Sealer, Snapshot
from warden_api.firewall_client import reader_clauses
from warden_api.gateway_chat import Embed
from warden_api.my_access import is_greeting, is_my_access
from warden_api.rag_manifest import parse_manifest
from warden_api.rag_search import principals_of
from warden_api.web.question_match import same_question

log = logging.getLogger(__name__)
SCHEMA_VERSION = 1
TOPICS = ("org", "documents", "policy", "tools", "models")
SEAL = "answer"
KEY_MAC = "answer-key"
SIM_SEAL = "answer-sim"  # the similarity index: its own sealing purpose
SIM_MAC = "answer-sim-bucket"
SIM_KEEP = 200  # elements per bucket
SIM_TRIES = 3  # candidates tried per lookup
EMBED_TIMEOUT_S = 2.0
LEAD_TTL_S = 330
MAX_PARTS = 20
MAX_LITERAL = 16_000
_VID = re.compile(r"[A-Za-z0-9_]{1,80}")
_RUN = re.compile(r"run_[0-9a-f]{16}")


def normalise(query: str) -> str:
    """NFKC and whitespace collapsed. Case is kept: the planner saw the first asker's text, and "US"
    and "us" can mean different things."""
    return " ".join(unicodedata.normalize("NFKC", query).split())


def skills_digest(skills: Iterable[Any]) -> str:
    """The skill files, the planner and extractor prompts and RAG_MAX_DISTANCE: whatever decides the
    answer to a question besides the data. cache-redis outlives an api deploy, so a change of any
    of these must not keep serving old answers."""
    rows = sorted((s.name, s.description, list(s.tools), list(s.triggers), s.body) for s in skills)
    # the planner and extractor modules hold their prompts: any change to them is a new version (read
    # as files: the extractor module may not be imported here)
    code = [
        hashlib.sha256(Path(sys.modules[m].__file__ or "").read_bytes()).hexdigest()
        for m in (
            "warden_api.planner",
            "warden_api.extractor",
            "warden_api.rag_search",
            "warden_api.executor",
            "warden_api.graph",
        )
        if m in sys.modules and sys.modules[m].__file__
    ]
    extra = [code, os.environ.get("RAG_MAX_DISTANCE", "")]
    return hashlib.sha256(json.dumps([rows, extra]).encode()).hexdigest()


def scope_key(scope: Collection[str]) -> str:
    return ",".join(sorted(scope))


def answer_key(sealer: Sealer, query: str, scope: str, planner: str, digest: str) -> str:
    raw = json.dumps([normalise(query), scope, planner, digest, SCHEMA_VERSION]).encode()
    return "ans:" + sealer.mac(KEY_MAC, raw)


def bucket_key(sealer: Sealer, scope: str, planner: str, digest: str) -> str:
    """Where the similarity index of one bucket lives: everything of the answer key except the
    question, HMACed with its own purpose. Questions in one bucket would have the same key but for
    their wording."""
    raw = json.dumps([scope, planner, digest, SCHEMA_VERSION]).encode()
    return "sim:" + sealer.mac(SIM_MAC, raw)


def pack_vector(vec: list[float]) -> str:
    return base64.b64encode(array.array("f", vec).tobytes()).decode()


def unpack_vector(text: str) -> list[float] | None:
    try:
        raw = base64.b64decode(text, validate=True)
        if not raw or len(raw) % 4:
            return None
        a = array.array("f")
        a.frombytes(raw)
    except (ValueError, TypeError):
        return None
    return list(a) if all(math.isfinite(x) for x in a) else None


def cosine(a: list[float], b: list[float]) -> float:
    if len(a) != len(b) or not a:
        return -1.0
    na, nb = math.sqrt(sum(x * x for x in a)), math.sqrt(sum(x * x for x in b))
    if na == 0 or nb == 0 or not math.isfinite(na * nb):
        return -1.0
    return sum(x * y for x, y in zip(a, b, strict=True)) / (na * nb)


def lead_key(key: str) -> str:
    return "lead:" + key[4:]


@dataclass(frozen=True)
class Entry:
    origin_run: str
    created_at: float
    parts: tuple[dict[str, str], ...]  # {"ref": value id} | {"literal": text}


def encode(sealer: Sealer, key: str, origin_run: str, parts: list[dict[str, str]]) -> bytes:
    body = {"v": SCHEMA_VERSION, "run": origin_run, "at": time.time(), "parts": parts}
    return sealer.seal(SEAL, json.dumps(body).encode(), key)


def decode(sealer: Sealer, key: str, blob: bytes) -> Entry | None:
    """Strict: anything but the exact schema is None (the caller deletes the entry)."""
    raw = sealer.open(SEAL, blob, key)
    if raw is None:
        return None
    try:
        d = json.loads(raw)
        if not isinstance(d, dict) or set(d) != {"v", "run", "at", "parts"}:
            return None
        run, at, parts = d["run"], d["at"], d["parts"]
        if d["v"] != SCHEMA_VERSION or not isinstance(run, str) or not _RUN.fullmatch(run):
            return None
        if isinstance(at, bool) or not isinstance(at, int | float) or at <= 0:
            return None
        if not isinstance(parts, list) or not 0 < len(parts) <= MAX_PARTS:
            return None
        out: list[dict[str, str]] = []
        for p in parts:
            if not isinstance(p, dict) or len(p) != 1:
                return None
            ((k, v),) = p.items()
            if k == "ref" and isinstance(v, str) and _VID.fullmatch(v):
                out.append({"ref": v})
            elif k == "literal" and isinstance(v, str) and 0 < len(v) <= MAX_LITERAL:
                out.append({"literal": v})
            else:
                return None
        return Entry(run, float(at), tuple(out))
    except (ValueError, RecursionError, TypeError):
        return None


def readers_allow(readers: Collection[str], user: str, groups: Collection[str]) -> bool:
    """Every clause of the readers names the viewer or one of their current enabled groups (public
    readers have no clause)."""
    tokens = {user, *groups}
    return all(tokens.intersection(c) for c in reader_clauses(readers))


def parts_of(answer: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Entry parts from the run's answer descriptors: a ref keeps its value id, a literal its text."""
    out: list[dict[str, str]] = []
    for p in answer:
        if "ref" in p:
            out.append({"ref": p["ref"]})
        elif "literal" in p:
            lit = p["literal"]
            out.append({"literal": lit if isinstance(lit, str) else json.dumps(lit)})
    return out


class AnswerCache:
    """Entries and leads in cache-redis. Every error is a miss / no save."""

    def __init__(
        self,
        cache: Cache,
        sealer: Sealer,
        ttl_s: int,
        embedder: Callable[[], Embed | None] | None = None,
        min_similarity: float = 2.0,
    ) -> None:
        self.cache, self.sealer, self.ttl_s = cache, sealer, ttl_s
        self.embedder, self.min_similarity = embedder, min_similarity

    @property
    def similar_on(self) -> bool:
        return self.embedder is not None and self.min_similarity <= 1.0

    async def snapshot(self) -> Snapshot | None:
        return await self.cache.snapshot(TOPICS)

    async def get(self, key: str) -> Entry | None:
        blob = await self.cache.get(key, TOPICS)
        if blob is None:
            return None
        entry = decode(self.sealer, key, blob)
        if entry is None:  # poisoned or foreign: a miss, and gone
            await self._delete(key)
        return entry

    async def save(
        self, key: str, snap: Snapshot, origin_run: str, parts: list[dict[str, str]]
    ) -> bool:
        return await self.cache.put(
            key, encode(self.sealer, key, origin_run, parts), snap, self.ttl_s
        )

    # --- the similarity index: one sealed list per bucket; it finds, it authorises nothing -----
    async def similar_keys(self, ctx: "AnswerCtx") -> list[str]:
        """Answer keys of saved questions of this bucket that the fixed rules call the same
        question and whose cosine is at least the cut-off, best first, at most SIM_TRIES. Embeds
        (once per run) only when a stored question passes the rules. Any error: none."""
        r = self.cache._r
        if r is None or not self.similar_on:
            return []
        try:
            blobs = await r.lrange(ctx.bucket, 0, SIM_KEEP - 1)
            cands: list[tuple[str, list[float]]] = []
            for blob in blobs:
                d = self._open_sim(ctx.bucket, blob)
                if d is not None and d[0] != ctx.key and same_question(ctx.query, d[1]):
                    cands.append((d[0], d[2]))
            if not cands:
                return []
            vec = await ctx.vector()
            if vec is None:
                return []
            best: dict[str, float] = {}
            for key, v in cands:
                score = cosine(vec, v)
                if score >= self.min_similarity and score > best.get(key, -1.0):
                    best[key] = score
            return sorted(best, key=lambda k: -best[k])[:SIM_TRIES]
        except Exception as e:  # noqa: BLE001 - exact match only
            log.warning("similar lookup failed: %s", type(e).__name__)
            return []

    def _open_sim(self, bucket: str, blob: bytes) -> tuple[str, str, list[float]] | None:
        raw = self.sealer.open(SIM_SEAL, blob, bucket)
        if raw is None:
            return None
        try:
            d = json.loads(raw)
            if not isinstance(d, dict) or set(d) != {"k", "q", "v"}:
                return None
            k, q, v = d["k"], d["q"], d["v"]
            if not (isinstance(k, str) and isinstance(q, str) and isinstance(v, str)):
                return None
            if not re.fullmatch(r"ans:[0-9a-f]{64}", k):
                return None
            vec = unpack_vector(v)
            return None if vec is None else (k, q, vec)
        except (ValueError, RecursionError, TypeError):
            return None

    async def index(self, ctx: "AnswerCtx") -> None:
        """After a successful save: add the question to its bucket's list. Best effort."""
        r = self.cache._r
        if r is None or not self.similar_on:
            return
        try:
            vec = await ctx.vector()
            if vec is None:
                return
            body = {"k": ctx.key, "q": ctx.query, "v": pack_vector(vec)}
            blob = self.sealer.seal(SIM_SEAL, json.dumps(body).encode(), ctx.bucket)
            pipe = r.pipeline()
            pipe.lpush(ctx.bucket, blob)
            pipe.ltrim(ctx.bucket, 0, SIM_KEEP - 1)
            pipe.expire(ctx.bucket, self.ttl_s)
            await pipe.execute()
        except Exception as e:  # noqa: BLE001 - the answer is saved; only the index is missing
            log.warning("similar index not written: %s", type(e).__name__)

    async def _delete(self, key: str) -> None:
        r = self.cache._r
        if r is not None:
            try:
                await r.delete(key)
            except Exception as e:  # noqa: BLE001 - a miss either way
                log.debug("answer entry delete failed: %s", type(e).__name__)

    # --- leads: SET NX with the run id, released by compare-and-delete -------------------------
    async def take_lead(self, key: str, run_id: str) -> bool:
        r = self.cache._r
        if r is None:
            return False
        try:
            return bool(await r.set(lead_key(key), run_id, nx=True, ex=LEAD_TTL_S))
        except Exception:  # noqa: BLE001
            return False

    async def lead_holder(self, key: str) -> str | None:
        """The run id holding the lead; None when there is none or on any doubt (do not park)."""
        r = self.cache._r
        if r is None:
            return None
        try:
            got = await r.get(lead_key(key))
        except Exception:  # noqa: BLE001
            return None
        return got.decode() if isinstance(got, bytes) else None

    async def delete(self, key: str) -> None:
        await self._delete(key)

    async def release_lead(self, key: str, run_id: str) -> None:
        r = self.cache._r
        if r is None:
            return
        try:
            await r.eval(_RELEASE, 1, lead_key(key), run_id)
        except Exception as e:  # noqa: BLE001 - the lead expires by itself
            log.debug("lead release failed: %s", type(e).__name__)


_RELEASE = (
    "if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) end return 0"
)


async def lookup_scope(pool: Any, user_id: str, query: str) -> tuple[str, list[str]] | None:
    """(the group scope, the user's current enabled groups), or None when this question is never
    cached: unknown or disabled user, or a "my access" question or a greeting (answered in ms). The
    scope only decides where an entry is found; it authorises nothing."""
    principals = await principals_of(pool, user_id)
    if not principals or is_my_access(query) or is_greeting(query):
        return None
    return f"g:{scope_key(principals[1:])}", principals[2:]


class AnswerCtx:
    """What one web run needs for the cache, in this process only (a snapshot cannot be
    checkpointed): taken after the claim, BEFORE the run reads any data. The snapshot is read first,
    the scope after it: a group change in between bumps `org`, so the save is refused, and a change
    before it is already in the scope."""

    def __init__(
        self,
        ac: AnswerCache,
        snap: Snapshot,
        run_id: str,
        user: str,
        key: str,
        groups: list[str],
        bucket: str = "",
        query: str = "",
    ) -> None:
        self.ac, self.snap, self.run_id, self.user = ac, snap, run_id, user
        self.key, self.groups = key, groups
        self.bucket, self.query = bucket, query
        self._vec: list[float] | None = None
        self._vec_tried = False
        self.led = False  # this run holds the lead of `key`
        self.on_release: Any = None

    async def vector(self) -> list[float] | None:
        """The question's embedding, asked once per run, within EMBED_TIMEOUT_S. None on any error
        or when there is no embedder (class only in the log)."""
        if not self._vec_tried:
            self._vec_tried = True
            embed = self.ac.embedder() if self.ac.embedder is not None else None
            if embed is not None:
                try:
                    async with asyncio.timeout(EMBED_TIMEOUT_S):
                        (vec,) = await embed([normalise(self.query)])
                    if (
                        isinstance(vec, list)
                        and vec
                        and all(isinstance(x, int | float) and math.isfinite(x) for x in vec)
                    ):
                        self._vec = [float(x) for x in vec]
                except Exception as e:  # noqa: BLE001 - exact match only
                    log.warning("question embedding failed: %s", type(e).__name__)
        return self._vec

    async def release(self) -> None:
        """Release the lead (compare-and-delete) and tell the parked runs. Idempotent."""
        if self.led:
            self.led = False
            await self.ac.release_lead(self.key, self.run_id)
            if self.on_release is not None:
                self.on_release()


async def build_ctx(
    ac: AnswerCache,
    snap: Snapshot | None,
    pool: Any,
    run_id: str,
    user: str,
    agent: str,
    planner: str,
    query: str,
    digest: str,
) -> AnswerCtx | None:
    if snap is None:  # taken by the caller before anything was read; None: cache off or not live
        return None
    got = await lookup_scope(pool, user, query)
    if got is None:
        return None
    scope, groups = got
    full = f"{agent}|{scope}"
    key = answer_key(ac.sealer, query, full, planner, digest)
    bucket = bucket_key(ac.sealer, full, planner, digest)
    return AnswerCtx(ac, snap, run_id, user, key, groups, bucket, query)


def _branches(plan: Any) -> bool:
    """True when the plan that ran has an if_enum or for_each anywhere in it (or cannot be read)."""
    todo: list[Any] = [plan]
    if plan is None:
        return True
    while todo:
        x = todo.pop()
        if isinstance(x, dict):
            if x.get("op") in ("if_enum", "for_each"):
                return True
            todo.extend(x.values())
        elif isinstance(x, list):
            todo.extend(x)
    return False


def restricted_plan(plan: Any) -> bool:
    """True when any step reads restricted data (`restricted: true`) or the plan cannot be read: what
    such a run answers is never saved or shared."""
    todo: list[Any] = [plan]
    if plan is None:
        return True
    while todo:
        x = todo.pop()
        if isinstance(x, dict):
            if x.get("restricted") is True:
                return True
            todo.extend(x.values())
        elif isinstance(x, list):
            todo.extend(x)
    return False


async def maybe_save(
    deps: Any, ctx: AnswerCtx, answer: list[dict[str, Any]], plan: Any = None
) -> bool:
    """Save a completed web run's answer. Decided from what executed (the audit rows), not the plan:
    at least one rag.search and no other tool, no approval, a non-empty answer with a value part, and
    every referenced value readable by the asker, with no clause that only the asker matches. Anything unclear: no."""
    parts = parts_of(answer)
    refs = [p["ref"] for p in parts if "ref" in p]
    if not parts or not refs or len(parts) > MAX_PARTS or _branches(plan) or restricted_plan(plan):
        return False  # a branch (if_enum, for_each) makes literals depend on content the entry never names
    tools = await deps.pool.fetchval(
        "SELECT array_agg(DISTINCT td.tool_name) FROM tool_calls tc"
        " JOIN tool_definitions td ON td.id = tc.tool_definition_id WHERE tc.run_id = $1",
        ctx.run_id,
    )
    if not tools or set(tools) != {"rag.search"}:
        return False
    if await deps.pool.fetchval(
        "SELECT EXISTS (SELECT 1 FROM approvals a JOIN tool_calls tc ON tc.id = a.tool_call_id"
        " WHERE tc.run_id = $1)",
        ctx.run_id,
    ):
        return False
    # a search that found nothing is not "nothing" for everyone: the asker's own readable set decided it
    outs = await deps.pool.fetch(
        "SELECT tc.output_value_id FROM tool_calls tc JOIN tool_definitions td"
        " ON td.id = tc.tool_definition_id WHERE tc.run_id = $1 AND td.tool_name = 'rag.search'",
        ctx.run_id,
    )
    for o in outs:
        if o["output_value_id"] is None:
            return False
        text = await deps.content.read(o["output_value_id"], "control", ctx.run_id)
        if parse_manifest(text) is None:
            return False
    for vid in refs:
        readers = (await deps.firewall.value_meta(vid)).readers
        only_asker = [ctx.user] in reader_clauses(readers)
        if only_asker or not readers_allow(readers, ctx.user, ctx.groups):
            return False
    saved = await ctx.ac.save(ctx.key, ctx.snap, ctx.run_id, parts)
    if saved:
        await ctx.ac.index(ctx)
    return saved


async def refs_allowed(deps: Any, entry: Entry, user: str, groups: Collection[str]) -> bool:
    """Every referenced value: its LIVE effective readers (recomputed by the firewall over the
    lineage) allow the viewer (`readers_allow`), and its content is still
    readable for the viewer (retention). Readers stored in the entry are never trusted; it holds none."""
    from warden_common.errors import WardenError

    for p in entry.parts:
        if "ref" not in p:
            continue
        try:
            meta = await deps.firewall.value_meta(p["ref"])
            if not readers_allow(meta.readers, user, groups):
                return False
            await deps.content.read(p["ref"], "view", viewer=user)
        except WardenError:
            return False
    return True
