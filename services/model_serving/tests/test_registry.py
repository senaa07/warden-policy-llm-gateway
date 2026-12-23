from collections.abc import Mapping
from typing import Any

import pytest
from warden_common.errors import WardenError
from warden_model_serving.registry import Registry, RegistryUnavailable, ServedModel
from warden_model_serving.tags import registry_id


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


async def test_resolve_roles_and_states() -> None:
    # was test_resolve_states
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

    # was test_resolve_prefers_approved
    reg, _ = make(
        [row("a:latest", "quarantined", "sha256:old"), row("a:latest", "approved", "sha256:new")]
    )
    await reg.reload()
    assert reg.resolve_role("embedder").pinned_digest == "sha256:new"

    # was test_resolve_role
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

    # was test_resolve_role_quarantined_falls_to_other_approved
    reg, _ = make(
        [role_row("a:latest", ["embedder"], "quarantined"), role_row("b:latest", ["embedder"])]
    )
    await reg.reload()
    assert reg.resolve_role("embedder").model_tag == "b:latest"


async def test_local_model_setting_picks_among_approved() -> None:
    local = ["planner_local", "extractor", "classifier", "topic"]
    rows = [
        role_row("a:latest", local),
        role_row("b:latest", local),
        role_row("q:latest", local, "quarantined"),
        role_row("emb:latest", ["embedder"]),
    ]

    async def fetch() -> list[Mapping[str, Any]]:
        return list(rows)

    async def write(m: ServedModel, observed: str | None) -> None: ...

    reg = Registry(fetch, write, "b")  # a bare name means :latest
    await reg.reload()
    assert {reg.resolve_role(r).model_tag for r in local} == {"b:latest"}
    assert reg.resolve_role("embedder").model_tag == "emb:latest"  # not a local-model role
    # an unapproved or quarantined choice is refused, never replaced by another approved model
    for tag, code in (("new:7b", "MODEL_NOT_APPROVED"), ("q", "MODEL_QUARANTINED")):
        reg = Registry(fetch, write, tag)
        await reg.reload()
        with pytest.raises(WardenError) as e:
            reg.resolve_role("extractor")
        assert e.value.code == code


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
