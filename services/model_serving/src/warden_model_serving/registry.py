import asyncio
import json
import logging
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, replace
from typing import Any

import asyncpg
from warden_common.errors import WardenError

from warden_model_serving.tags import normalize_tag

log = logging.getLogger(__name__)

FetchRows = Callable[[], Awaitable[list[Mapping[str, Any]]]]
WriteQuarantine = Callable[["ServedModel", str | None], Awaitable[None]]


ROLES = ("planner_local", "extractor", "embedder", "judge", "classifier", "topic")
# The roles WARDEN_LOCAL_MODEL picks the model for. It selects among approved models, never approves.
LOCAL_MODEL_ROLES = ("planner_local", "extractor", "classifier", "topic")


class RegistryUnavailable(Exception):
    pass


@dataclass(frozen=True)
class ServedModel:
    id: str
    model_tag: str
    pinned_digest: str
    roles: tuple[str, ...]
    status: str
    max_concurrency: int
    keep_alive: str
    embedding_dim: int | None


def _model(row: Mapping[str, Any]) -> ServedModel:
    return ServedModel(
        id=row["id"],
        model_tag=row["model_tag"],
        pinned_digest=row["pinned_digest"],
        roles=tuple(row["roles"]),
        status=str(row["status"]),
        max_concurrency=int(row["max_concurrency"]),
        keep_alive=row["keep_alive"],
        embedding_dim=row["embedding_dim"],
    )


class Registry:
    def __init__(
        self, fetch_rows: FetchRows, write_quarantine: WriteQuarantine, local_model: str = ""
    ) -> None:
        self._local_model = normalize_tag(local_model) if local_model else ""
        self._fetch = fetch_rows
        self._write = write_quarantine
        self._models: list[ServedModel] = []
        self._pending_quarantine: set[str] = set()  # ids whose DB write failed: sticky in memory
        self._pending_data: dict[str, tuple[ServedModel, str | None]] = {}
        self.ready = False

    async def reload(self) -> None:
        try:
            rows = await self._fetch()
            models = [_model(r) for r in rows]
        except Exception as e:  # keep the last snapshot; callers decide how loudly to fail
            raise RegistryUnavailable("registry reload failed") from e
        self._models = [
            replace(m, status="quarantined") if m.id in self._pending_quarantine else m
            for m in models
            if m.status in ("approved", "quarantined")
        ]
        self.ready = True

    def candidates(self, role: str) -> list[ServedModel]:
        """Models that may serve `role` (approved or quarantined), lowest id first. With
        WARDEN_LOCAL_MODEL set, only that tag serves the local roles: no fallback to another."""
        only = self._local_model if role in LOCAL_MODEL_ROLES else ""
        return sorted(
            (m for m in self._models if role in m.roles and (not only or m.model_tag == only)),
            key=lambda m: m.id,
        )

    def resolve_role(self, role: str) -> ServedModel:
        """Role-based routing: the lowest-id approved model whose roles contain `role`."""
        if not self.ready:
            raise WardenError("REGISTRY_UNAVAILABLE", "model registry not loaded", 503)
        if role not in ROLES:
            raise WardenError("MODEL_NOT_APPROVED", "model must be a role name", 403)
        matches = self.candidates(role)
        approved = [m for m in matches if m.status == "approved"]
        if approved:
            if len(approved) > 1:
                log.warning(
                    "role %s has %d approved models; using %s", role, len(approved), approved[0].id
                )
            return approved[0]
        if matches:
            raise WardenError("MODEL_QUARANTINED", f"model for role {role} is quarantined", 403)
        raise WardenError("MODEL_NOT_APPROVED", self.none_approved(role), 403)

    def none_approved(self, role: str) -> str:
        picked = self._local_model if role in LOCAL_MODEL_ROLES else ""
        return f"no approved model for role {role}" + (
            f" (WARDEN_LOCAL_MODEL={picked})" if picked else ""
        )

    def approved(self) -> list[ServedModel]:
        return [m for m in self._models if m.status == "approved"]

    async def quarantine(self, m: ServedModel, observed_digest: str | None) -> None:
        # Fail closed: stop serving first, then persist. A failed write stays pending (and
        # survives reload()) until retry_pending() persists it.
        self._pending_quarantine.add(m.id)
        self._pending_data[m.id] = (m, observed_digest)
        self._models = [
            replace(x, status="quarantined") if x.id == m.id else x for x in self._models
        ]
        await self._persist(m.id)

    async def _persist(self, model_id: str) -> None:
        m, observed = self._pending_data[model_id]
        try:
            await self._write(m, observed)
        except Exception as e:
            raise RegistryUnavailable("quarantine could not be persisted") from e
        self._pending_quarantine.discard(model_id)
        del self._pending_data[model_id]

    async def retry_pending(self) -> list[Exception]:
        errors: list[Exception] = []
        for model_id in list(self._pending_data):
            try:
                await self._persist(model_id)
            except RegistryUnavailable as e:
                errors.append(e)
        return errors


_SELECT = """
    SELECT id, model_tag, pinned_digest, roles, status::text AS status, max_concurrency,
           keep_alive, embedding_dim
    FROM served_models WHERE status IN ('approved', 'quarantined')
"""


def _from_getter(
    get_pool: Callable[[], Awaitable[asyncpg.Pool]], local_model: str = ""
) -> Registry:
    async def fetch() -> list[Mapping[str, Any]]:
        pool = await get_pool()
        return [dict(r) for r in await pool.fetch(_SELECT)]

    async def write(m: ServedModel, observed: str | None) -> None:
        pool = await get_pool()
        details = {
            "model_id": m.id,
            "model_tag": m.model_tag,
            "pinned_digest": m.pinned_digest,
            "observed_digest": observed,
        }
        async with pool.acquire() as conn, conn.transaction():
            await conn.execute(
                "UPDATE served_models SET status = 'quarantined' WHERE id = $1", m.id
            )
            await conn.execute(
                "INSERT INTO security_events (kind, severity, details)"
                " VALUES ('model_drift', 'high', $1::jsonb)",
                json.dumps(details),
            )

    return Registry(fetch, write, local_model)


def from_pool(pool: asyncpg.Pool) -> Registry:
    async def get() -> asyncpg.Pool:
        return pool

    return _from_getter(get)


class LazyPool:
    """Creates the asyncpg pool on first use and retries on every later use until it works."""

    def __init__(self, url: str) -> None:
        self._url = url
        self._pool: asyncpg.Pool | None = None
        self._lock = asyncio.Lock()

    async def get(self) -> asyncpg.Pool:
        if self._pool is not None:
            return self._pool
        async with self._lock:
            if self._pool is None:
                self._pool = await asyncpg.create_pool(
                    self._url, min_size=1, max_size=4, timeout=5, command_timeout=5
                )
            return self._pool

    async def close(self) -> None:
        if self._pool is not None:
            await self._pool.close()


def from_url(url: str, local_model: str = "") -> tuple[Registry, LazyPool]:
    lazy = LazyPool(url)
    return _from_getter(lazy.get, local_model), lazy
