"""Needs the compose postgres (`make up-infra && make migrate`). Cleans up all rows it makes."""

import uuid
from collections.abc import Iterator

import asyncpg
import pytest
import respx
from warden_model_serving import cli

pytestmark = pytest.mark.integration
OLLAMA = "http://127.0.0.1:11434"


@pytest.fixture
def url() -> str:
    return cli.admin_database_url(cli.load_env()).replace("@postgres:", "@127.0.0.1:")


@pytest.fixture
def tag(url: str) -> Iterator[str]:
    t = f"cli-{uuid.uuid4().hex[:8]}:latest"
    yield t
    import asyncio

    async def clean() -> None:
        c = await asyncpg.connect(url)
        ids = [r["id"] for r in await c.fetch("SELECT id FROM served_models WHERE model_tag=$1", t)]
        await c.execute("DELETE FROM model_benchmarks WHERE served_model_id = ANY($1)", ids)
        await c.execute("DELETE FROM security_events WHERE details->>'model_tag' = $1", t)
        await c.execute("DELETE FROM served_models WHERE model_tag = $1", t)
        await c.close()

    asyncio.run(clean())


def test_register_benchmark_approve_list(
    url: str, tag: str, capsys: pytest.CaptureFixture[str]
) -> None:
    import asyncio

    digest = "b" * 64
    mid = f"{tag}@{'b' * 12}"
    db = cli.PgDb(url)
    with respx.mock(assert_all_called=False) as m:
        m.get(f"{OLLAMA}/api/tags").respond(json={"models": [{"name": tag, "digest": digest}]})
        m.post(f"{OLLAMA}/api/show").respond(
            json={"details": {"quantization_level": "Q4"}, "model_info": {
                "general.architecture": "llama", "llama.context_length": 4096}}
        )  # fmt: skip
        assert cli.main(["register", tag, "--roles", "extractor"], db) == 0
        assert cli.main(["approve", tag, "--by", "sec"], db) == 2  # no benchmark yet

        async def bench() -> None:
            c = await asyncpg.connect(url)
            await c.execute(
                "INSERT INTO model_benchmarks (served_model_id, role, suite, hardware, git_sha,"
                " passed_thresholds) VALUES ($1,'extractor','extraction_v1','test','test',true)",
                mid,
            )
            await c.close()

        asyncio.run(bench())
        assert cli.main(["approve", tag, "--by", "sec"], db) == 0
        capsys.readouterr()
        assert cli.main(["list"], db) == 0
        line = next(ln for ln in capsys.readouterr().out.splitlines() if mid in ln)
        assert "approved" in line and "extractor=pass" in line
        assert cli.main(["quarantine", tag, "--reason", "test"], db) == 0
