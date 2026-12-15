from collections.abc import Mapping
from typing import Any

import pytest
from warden_common.errors import WardenError
from warden_model_serving.registry import Registry, RegistryUnavailable, ServedModel
from warden_model_serving.tags import normalize_tag, registry_id


def row(tag: str, status: str = "approved", digest: str = "sha256:abc") -> dict[str, Any]:
    return {
        "id": registry_id(tag, digest),
        "model_tag": tag,
        "pinned_digest": digest,
        "roles": ["embedder"],
        "status": status,
        "max_concurrency": 1,
        "keep_alive": "30m",
        "embedding_dim": 768,
    }


def make(
    rows: list[dict[str, Any]], failing: list[bool] | None = None
) -> tuple[Registry, list[tuple[ServedModel, str | None]]]:
    written: list[tuple[ServedModel, str | None]] = []

    async def fetch() -> list[Mapping[str, Any]]:
        if failing:
            raise OSError("db down")
        return list(rows)

    async def write(m: ServedModel, observed: str | None) -> None:
        written.append((m, observed))

    return Registry(fetch, write), written


def test_normalize_tag() -> None:
    assert normalize_tag("nomic-embed-text") == "nomic-embed-text:latest"
    assert normalize_tag("llama3.1:latest") == "llama3.1:latest"
    for bad in (" llama3.1 ", ""):
        with pytest.raises(ValueError):
            normalize_tag(bad)


def test_registry_id() -> None:
    assert registry_id("llama3.1", "sha256:46e0c10c039e0191abc") == "llama3.1:latest@46e0c10c039e"


async def test_resolve_states() -> None:
    reg, _ = make([row("a:latest"), role_row("q:latest", ["judge"], "quarantined")])
    with pytest.raises(WardenError) as e:
        reg.resolve_role("embedder")
    assert (e.value.code, e.value.status) == ("REGISTRY_UNAVAILABLE", 503)
    await reg.reload()
    assert reg.ready
    assert reg.resolve_role("embedder").model_tag == "a:latest"
    with pytest.raises(WardenError) as e:
        reg.resolve_role("extractor")
    assert (e.value.code, e.value.status) == ("MODEL_NOT_APPROVED", 403)
    with pytest.raises(WardenError) as e:
        reg.resolve_role("judge")
    assert (e.value.code, e.value.status) == ("MODEL_QUARANTINED", 403)


async def test_resolve_prefers_approved() -> None:
    reg, _ = make(
        [row("a:latest", "quarantined", "sha256:old"), row("a:latest", "approved", "sha256:new")]
    )
    await reg.reload()
    assert reg.resolve_role("embedder").pinned_digest == "sha256:new"


async def test_reload_failure_keeps_snapshot() -> None:
    rows = [row("a:latest")]
    failing: list[bool] = []
    reg, _ = make(rows, failing)
    await reg.reload()
    failing.append(True)
    with pytest.raises(RegistryUnavailable):
        await reg.reload()
    assert reg.ready
    assert reg.resolve_role("embedder").model_tag == "a:latest"


async def test_quarantine_writes_and_flips_snapshot() -> None:
    reg, written = make([row("a:latest")])
    await reg.reload()
    m = reg.resolve_role("embedder")
    await reg.quarantine(m, "sha256:evil")
    assert written == [(m, "sha256:evil")]
    with pytest.raises(WardenError) as e:
        reg.resolve_role("embedder")
    assert e.value.code == "MODEL_QUARANTINED"


def role_row(tag: str, roles: list[str], status: str = "approved") -> dict[str, Any]:
    return {**row(tag, status), "roles": roles}


async def test_resolve_role() -> None:
    reg, _ = make(
        [
            role_row("b:latest", ["planner_local"]),
            role_row("a:latest", ["planner_local", "extractor"]),
            role_row("q:latest", ["embedder"], "quarantined"),
        ]
    )
    await reg.reload()
    assert reg.resolve_role("planner_local").model_tag == "a:latest"  # lowest id wins
    with pytest.raises(WardenError) as e:
        reg.resolve_role("judge")
    assert (e.value.code, e.value.message) == (
        "MODEL_NOT_APPROVED",
        "no approved model for role judge",
    )
    with pytest.raises(WardenError) as e:
        reg.resolve_role("embedder")
    assert e.value.code == "MODEL_QUARANTINED"
    for raw in ("a:latest", "a", "bogus"):
        with pytest.raises(WardenError) as e:
            reg.resolve_role(raw)
        assert e.value.code == "MODEL_NOT_APPROVED"


async def test_resolve_role_quarantined_falls_to_other_approved() -> None:
    reg, _ = make(
        [role_row("a:latest", ["embedder"], "quarantined"), role_row("b:latest", ["embedder"])]
    )
    await reg.reload()
    assert reg.resolve_role("embedder").model_tag == "b:latest"
