import asyncio
import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from warden_common.errors import WardenError

from warden_model_serving.metrics import Metrics
from warden_model_serving.ollama import OllamaClient
from warden_model_serving.registry import Registry, RegistryUnavailable
from warden_model_serving.tags import normalize_tag

log = logging.getLogger(__name__)

WARM_ROLES = {"extractor", "embedder"}
WARM_TIMEOUT_S = 60.0


@dataclass
class ReadyState:
    ok: bool
    reasons: list[str] = field(default_factory=list)
    loaded: set[str] = field(default_factory=set)


def _digest(d: str) -> str:
    return d.removeprefix("sha256:")


def _loaded(ps: list[dict[str, Any]]) -> set[str]:
    out: set[str] = set()
    for m in ps:
        name = m.get("model") or m.get("name")
        if isinstance(name, str) and name:
            out.add(normalize_tag(name))
    return out


def _update_gauges(registry: Registry, ps: list[dict[str, Any]], metrics: Metrics) -> None:
    sizes: dict[str, int] = {}
    for p in ps:
        name = p.get("model") or p.get("name")
        size = p.get("size")
        if isinstance(name, str) and name and isinstance(size, int):
            sizes[normalize_tag(name)] = size
    for m in registry.approved():
        metrics.loaded.labels(m.id).set(1 if m.model_tag in sizes else 0)
        metrics.memory.labels(m.id).set(sizes.get(m.model_tag, 0))


async def refresh_once(
    registry: Registry,
    ollama: OllamaClient,
    required_roles: set[str],
    metrics: Metrics | None = None,
) -> ReadyState:
    errors: list[Exception] = []
    try:
        await registry.reload()
    except RegistryUnavailable as e:  # still pin-check the current snapshot, then report it
        errors.append(e)
    errors += await registry.retry_pending()
    pulled = await ollama.tags()
    drifted = False
    for m in registry.approved():
        observed = pulled.get(m.model_tag)
        if observed is None or _digest(observed) != _digest(m.pinned_digest):
            log.error(
                "model drift: %s pinned=%s observed=%s", m.model_tag, m.pinned_digest, observed
            )
            try:
                await registry.quarantine(m, observed)
            except RegistryUnavailable as e:  # in-memory flip already done; keep going
                errors.append(e)
            drifted = True
    if errors:
        raise RegistryUnavailable("registry unavailable or quarantine could not be persisted")
    if drifted:
        await registry.reload()
    ps = await ollama.ps()
    loaded = _loaded(ps)
    warmed = False
    # only models that serve a role now: an approved but unselected one must not take up memory
    to_warm = {m.id for role in WARM_ROLES for m in registry.candidates(role)}
    for m in registry.approved():
        if m.model_tag not in loaded and m.id in to_warm:
            try:
                async with asyncio.timeout(WARM_TIMEOUT_S):
                    await ollama.warm(m)
                warmed = True
            except (WardenError, TimeoutError) as e:  # one bad model must not block the others
                code = e.code if isinstance(e, WardenError) else "TIMEOUT"
                log.warning("warm-up failed for %s: %s", m.model_tag, code)
    if warmed:
        ps = await ollama.ps()
        loaded = _loaded(ps)
    if metrics:
        _update_gauges(registry, ps, metrics)
    reasons: list[str] = []
    for role in sorted(required_roles):
        candidates = [m for m in registry.candidates(role) if m.status == "approved"]
        if not candidates:
            reasons.append(registry.none_approved(role))
        elif not any(m.model_tag in loaded for m in candidates):
            reasons.append(f"no loaded model for role {role}")
    approved_loaded = {m.model_tag for m in registry.approved()} & loaded
    return ReadyState(ok=not reasons, reasons=reasons, loaded=approved_loaded)


def _error_state(e: Exception) -> ReadyState:
    if isinstance(e, WardenError):
        code = e.code
    elif isinstance(e, RegistryUnavailable):
        code = "REGISTRY_UNAVAILABLE"
    else:
        code = "REFRESH_FAILED"
    return ReadyState(ok=False, reasons=[code])


async def refresh_safely(
    registry: Registry,
    ollama: OllamaClient,
    required_roles: set[str],
    metrics: Metrics | None = None,
) -> ReadyState:
    try:
        return await refresh_once(registry, ollama, required_roles, metrics)
    except Exception as e:  # the loop must never die; never log request/prompt text
        log.exception("refresh failed: %s", type(e).__name__)
        return _error_state(e)


async def run_refresh_loop(
    registry: Registry,
    ollama: OllamaClient,
    required_roles: set[str],
    interval_s: float,
    stop: asyncio.Event,
    on_state: Callable[[ReadyState], None],
    run_first: bool = True,
    metrics: Metrics | None = None,
) -> None:
    first = run_first
    while not stop.is_set():
        if not first:
            try:
                await asyncio.wait_for(stop.wait(), interval_s)
            except TimeoutError:
                pass
            if stop.is_set():
                return
        first = False
        on_state(await refresh_safely(registry, ollama, required_roles, metrics))
