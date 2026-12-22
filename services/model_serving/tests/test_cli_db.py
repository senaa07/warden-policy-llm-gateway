"""Needs the compose postgres (`make up-infra && make migrate`). Cleans up all rows it makes."""

import asyncio
import os
import uuid
from collections.abc import Awaitable, Callable, Iterator
from typing import Any, TypeVar

import asyncpg
import pytest
import respx
from warden_model_serving import cli

pytestmark = pytest.mark.integration
OLLAMA = "http://127.0.0.1:11434"
T = TypeVar("T")


@pytest.fixture
def url() -> str:
    return os.environ.get(
        "WARDEN_TEST_DATABASE_URL",
        "postgres://warden:warden-dev-only@127.0.0.1:5432/warden_test?sslmode=disable",
    ).replace("@postgres:", "@127.0.0.1:")


def run[T](url: str, fn: Callable[[asyncpg.Connection], Awaitable[T]]) -> T:
    async def go() -> T:
        c = await asyncpg.connect(url)
        try:
            return await fn(c)
        finally:
            await c.close()

    return asyncio.run(go())


@pytest.fixture
def tag(url: str) -> Iterator[str]:
    t = f"cli-{uuid.uuid4().hex[:8]}:latest"
    yield t

    async def clean(c: asyncpg.Connection) -> None:
        ids = [r["id"] for r in await c.fetch("SELECT id FROM served_models WHERE model_tag=$1", t)]
        await c.execute("DELETE FROM model_benchmarks WHERE served_model_id = ANY($1)", ids)
        await c.execute("DELETE FROM security_events WHERE details->>'model_tag' = $1", t)
        await c.execute("DELETE FROM served_models WHERE model_tag = $1", t)

    run(url, clean)


def _ollama(m: respx.MockRouter, tag: str, digest_char: str) -> str:
    m.get(f"{OLLAMA}/api/tags").respond(
        json={"models": [{"name": tag, "digest": digest_char * 64}]}
    )
    m.post(f"{OLLAMA}/api/show").respond(
        json={
            "details": {"quantization_level": "Q4"},
            "model_info": {"general.architecture": "llama", "llama.context_length": 4096},
        }
    )
    return f"{tag}@{digest_char * 12}"


SUITES = {"extractor": ["extraction_v1", "throughput"], "embedder": ["rag_recall_v1"]}


def _bench(url: str, mid: str, role: str, suite: str, passed: bool = True) -> None:
    async def f(c: asyncpg.Connection) -> None:
        await c.execute(
            "INSERT INTO model_benchmarks (served_model_id, role, suite, hardware, git_sha,"
            " passed_thresholds) VALUES ($1,$2,$3,'test','test',$4)",
            mid,
            role,
            suite,
            passed,
        )

    run(url, f)


def _pass(url: str, mid: str, role: str) -> None:
    for suite in SUITES[role]:
        _bench(url, mid, role, suite)


def _status(url: str, mid: str) -> Any:
    async def f(c: asyncpg.Connection) -> Any:
        return await c.fetchrow(
            "SELECT status::text AS status, approved_by, approved_at, roles"
            " FROM served_models WHERE id = $1",
            mid,
        )

    return run(url, f)


def test_register_benchmark_approve_list_quarantine(
    url: str, tag: str, capsys: pytest.CaptureFixture[str]
) -> None:
    db = cli.PgDb(url)
    with respx.mock() as m:
        mid = _ollama(m, tag, "b")
        assert cli.main(["register", tag, "--roles", "extractor"], db) == 0
        assert cli.main(["approve", tag, "--by", "sec"], db) == 2  # no benchmark yet
        _pass(url, mid, "extractor")
        assert cli.main(["approve", tag, "--by", "sec"], db) == 0
        capsys.readouterr()
        assert cli.main(["list"], db) == 0
        line = next(ln for ln in capsys.readouterr().out.splitlines() if mid in ln)
        assert "approved" in line and "extractor=pass" in line
        assert cli.main(["quarantine", tag, "--reason", "test"], db) == 0
    assert _status(url, mid)["status"] == "quarantined"

    async def events(c: asyncpg.Connection) -> int:
        return int(
            await c.fetchval(
                "SELECT count(*) FROM security_events WHERE kind='model_quarantine'"
                " AND severity='medium' AND details->>'model_id' = $1",
                mid,
            )
        )

    assert run(url, events) == 1


def test_reregister_with_wider_roles_resets_to_candidate(url: str, tag: str) -> None:
    db = cli.PgDb(url)
    with respx.mock() as m:
        mid = _ollama(m, tag, "c")
        assert cli.main(["register", tag, "--roles", "extractor"], db) == 0
        _pass(url, mid, "extractor")
        assert cli.main(["approve", tag, "--by", "sec"], db) == 0
        assert _status(url, mid)["status"] == "approved"
        # identical re-register is a no-op: stays approved
        assert cli.main(["register", tag, "--roles", "extractor"], db) == 0
        assert _status(url, mid)["status"] == "approved"
        # widening must not be silent
        assert cli.main(["register", tag, "--roles", "extractor,judge"], db) == 0
        row = _status(url, mid)
        assert row["status"] == "candidate"
        assert row["approved_by"] is None and row["approved_at"] is None
        assert sorted(row["roles"]) == ["extractor", "judge"]
        assert cli.main(["approve", tag, "--by", "sec"], db) == 2  # judge has no benchmark
        assert _status(url, mid)["status"] == "candidate"


def test_approve_retires_other_approved_digest(url: str, tag: str) -> None:
    db = cli.PgDb(url)
    with respx.mock() as m:
        old = _ollama(m, tag, "d")
        assert cli.main(["register", tag, "--roles", "extractor"], db) == 0
        _pass(url, old, "extractor")
        assert cli.main(["approve", tag, "--by", "sec"], db) == 0
    with respx.mock() as m:
        new = _ollama(m, tag, "e")
        assert cli.main(["register", tag, "--roles", "extractor"], db) == 0
        _pass(url, new, "extractor")
        assert cli.main(["approve", tag, "--by", "sec"], db) == 0
    assert _status(url, old)["status"] == "retired"
    assert _status(url, new)["status"] == "approved"


def test_failed_suite_not_masked_by_later_passing_suite(
    url: str, tag: str, capsys: pytest.CaptureFixture[str]
) -> None:
    db = cli.PgDb(url)
    with respx.mock() as m:
        mid = _ollama(m, tag, "f")
        assert cli.main(["register", tag, "--roles", "extractor"], db) == 0
        _bench(url, mid, "extractor", "extraction_v1", passed=False)
        _bench(url, mid, "extractor", "throughput", passed=True)
        capsys.readouterr()
        assert cli.main(["approve", tag, "--by", "sec"], db) == 2
        assert "extraction_v1" in capsys.readouterr().err
        assert _status(url, mid)["status"] == "candidate"
        assert cli.main(["list"], db) == 0
        assert "extractor=fail" in next(
            ln for ln in capsys.readouterr().out.splitlines() if mid in ln
        )
        _bench(url, mid, "extractor", "extraction_v1", passed=True)  # fresh pass supersedes
        assert cli.main(["approve", tag, "--by", "sec"], db) == 0


def test_approve_role_conflict_refused_then_replace(
    url: str, tag: str, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("WARDEN_LOCAL_MODEL", "")  # no setting: one approved model per role
    db = cli.PgDb(url)
    other = f"cli-{uuid.uuid4().hex[:8]}:latest"
    try:
        with respx.mock() as m:
            first = _ollama(m, tag, "1")
            assert cli.main(["register", tag, "--roles", "extractor"], db) == 0
            _pass(url, first, "extractor")
            assert cli.main(["approve", tag, "--by", "sec"], db) == 0
        with respx.mock() as m:
            second = _ollama(m, other, "2")
            assert cli.main(["register", other, "--roles", "extractor"], db) == 0
            _pass(url, second, "extractor")
            capsys.readouterr()
            assert cli.main(["approve", other, "--by", "sec"], db) == 2  # tag holds extractor
            err = capsys.readouterr().err
            assert tag in err and "--replace" in err  # names the holder and the way out
            assert _status(url, second)["status"] == "candidate"
            assert cli.main(["approve", other, "--by", "sec", "--replace"], db) == 0
        assert _status(url, second)["status"] == "approved"
        old = _status(url, first)
        assert old["status"] == "retired" and list(old["roles"]) == []
    finally:

        async def clean(c: asyncpg.Connection) -> None:
            await c.execute(
                "DELETE FROM model_benchmarks WHERE served_model_id LIKE $1", other + "%"
            )
            await c.execute("DELETE FROM served_models WHERE model_tag = $1", other)

        run(url, clean)
