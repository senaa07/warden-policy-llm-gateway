import shutil
from collections import namedtuple
from typing import Any

import httpx
import pytest
import respx
from warden_model_serving import cli

OLLAMA = "http://127.0.0.1:11434"
GIB = 1024**3
DIGEST = "a" * 64
EMB_OK = {"embedder": {"rag_recall_v1": True}}
MID = f"nomic-embed-text:latest@{'a' * 12}"


class FakeDb:
    def __init__(
        self,
        rows: list[dict[str, Any]] | None = None,
        bench: dict[str, dict[str, bool]] | None = None,
    ):
        self.rows = rows or []
        self.bench = bench or {}
        self.writes: list[tuple[str, Any]] = []
        self.results: list[Any] = []
        self.holders: list[dict[str, Any]] = []

    def upsert_candidate(self, row: dict[str, Any]) -> str:
        self.writes.append(("upsert", row))
        return "created"

    def rows_for_tag(self, tag: str) -> list[dict[str, Any]]:
        return [r for r in self.rows if r["model_tag"] == tag]

    def latest_suite_passes(self, model_id: str, role: str) -> dict[str, bool]:
        return self.bench.get(role, {})

    def role_holders(self, tag: str, roles: list[str]) -> list[dict[str, Any]]:
        return [h for h in self.holders if set(h["roles"]) & set(roles)]

    def approve(
        self, model_id: str, tag: str, by: str, roles: list[str], replace: bool = False
    ) -> None:
        self.writes.append(("approve", (model_id, by, roles) + ((replace,) if replace else ())))

    def add_role(self, model_id: str, role: str, replace: bool = False) -> None:
        self.writes.append(("add_role", (model_id, role) + ((replace,) if replace else ())))

    def quarantine(self, tag: str, reason: str) -> list[str]:
        self.writes.append(("quarantine", tag))
        return []

    def list_rows(self) -> list[dict[str, Any]]:
        return []

    def insert_benchmarks(self, model_id: str, results: list[Any], hw: str, sha: str) -> None:
        self.results = results
        self.writes.append(("bench", (model_id, [(r.role, r.suite) for r in results])))


def _tags(mock: respx.MockRouter, installed: bool = True) -> None:
    models = [{"name": "nomic-embed-text:latest", "digest": DIGEST}] if installed else []
    mock.get(f"{OLLAMA}/api/tags").respond(json={"models": models})


def _row(dim: int | None, roles: list[str]) -> dict[str, Any]:
    return {
        "id": MID, "model_tag": "nomic-embed-text:latest", "pinned_digest": DIGEST,
        "roles": roles, "embedding_dim": dim, "status": "candidate",
    }  # fmt: skip


def test_register_unpulled_exits_2_without_write(respx_mock: respx.MockRouter) -> None:
    _tags(respx_mock, installed=False)
    db = FakeDb()
    assert cli.main(["register", "nomic-embed-text", "--roles", "embedder"], db) == 2
    assert db.writes == []


def test_register_writes_candidate(respx_mock: respx.MockRouter) -> None:
    _tags(respx_mock)
    respx_mock.post(f"{OLLAMA}/api/show").respond(
        json={
            "details": {"quantization_level": "F16"},
            "model_info": {
                "general.architecture": "nomic-bert",
                "nomic-bert.context_length": 2048,
                "nomic-bert.embedding_length": 768,
            },
        }
    )
    db = FakeDb()
    assert cli.main(["register", "nomic-embed-text", "--roles", "embedder"], db) == 0
    ((_, row),) = db.writes
    assert row["id"] == MID and row["embedding_dim"] == 768
    assert row["context_tokens"] == 2048 and row["quantization"] == "F16"


def test_approve_without_benchmark_refused(
    respx_mock: respx.MockRouter, capsys: pytest.CaptureFixture[str]
) -> None:
    _tags(respx_mock)
    db = FakeDb(rows=[_row(None, ["extractor"])])
    assert cli.main(["approve", "nomic-embed-text", "--by", "sec"], db) == 2
    assert "extractor" in capsys.readouterr().err
    assert db.writes == []


def test_approve_embedder_wrong_dim_refused(respx_mock: respx.MockRouter) -> None:
    _tags(respx_mock)
    db = FakeDb(rows=[_row(384, ["embedder"])], bench=EMB_OK)
    assert cli.main(["approve", "nomic-embed-text", "--by", "sec"], db) == 2
    assert db.writes == []


def test_approve_ok(respx_mock: respx.MockRouter) -> None:
    _tags(respx_mock)
    db = FakeDb(rows=[_row(768, ["embedder"])], bench=EMB_OK)
    assert cli.main(["approve", "nomic-embed-text", "--by", "sec"], db) == 0
    assert db.writes == [("approve", (MID, "sec", ["embedder"]))]


def test_approve_refused_when_role_held_by_other_model(
    respx_mock: respx.MockRouter, capsys: pytest.CaptureFixture[str]
) -> None:
    _tags(respx_mock)
    db = FakeDb(rows=[_row(768, ["embedder"])], bench=EMB_OK)
    db.holders = [{"id": "other:latest@bbb", "roles": ["embedder"]}]
    assert cli.main(["approve", "nomic-embed-text", "--by", "sec"], db) == 2
    err = capsys.readouterr().err
    assert "other:latest@bbb" in err and "--replace" in err
    assert db.writes == []


def test_approve_replace_passes_flag(respx_mock: respx.MockRouter) -> None:
    _tags(respx_mock)
    db = FakeDb(rows=[_row(768, ["embedder"])], bench=EMB_OK)
    db.holders = [{"id": "other:latest@bbb", "roles": ["embedder"]}]
    assert cli.main(["approve", "nomic-embed-text", "--by", "sec", "--replace"], db) == 0
    assert db.writes == [("approve", (MID, "sec", ["embedder"], True))]


class _Stream(httpx.SyncByteStream):
    def __init__(self, lines: list[bytes]) -> None:
        self.lines = lines
        self.closed = False

    def __iter__(self):  # type: ignore[no-untyped-def]
        yield from self.lines

    def close(self) -> None:
        self.closed = True


def test_pull_refuses_and_closes_stream(
    respx_mock: respx.MockRouter,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    usage = namedtuple("usage", "total used free")
    monkeypatch.setattr(shutil, "disk_usage", lambda _p: usage(100 * GIB, 97 * GIB, 3 * GIB))
    stream = _Stream(
        [b'{"status":"pulling","total":2147483648,"completed":0}\n', b'{"status":"more"}\n']
    )
    respx_mock.post(f"{OLLAMA}/api/pull").mock(return_value=httpx.Response(200, stream=stream))
    assert cli.main(["pull", "nomic-embed-text"]) == 2
    assert stream.closed


def test_pull_refusal_message(
    respx_mock: respx.MockRouter,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    usage = namedtuple("usage", "total used free")
    monkeypatch.setattr(shutil, "disk_usage", lambda _p: usage(100 * GIB, 97 * GIB, 3 * GIB))
    respx_mock.post(f"{OLLAMA}/api/pull").respond(
        content=b'{"status":"pulling","total":2147483648,"completed":0}\n'
    )
    assert cli.main(["pull", "nomic-embed-text"]) == 2
    assert "refused: not enough disk (need 4.0 GiB, free 3.0 GiB)" in capsys.readouterr().err


def test_register_invalid_role_exit_2(respx_mock: respx.MockRouter) -> None:
    _tags(respx_mock)
    db = FakeDb()
    assert cli.main(["register", "nomic-embed-text", "--roles", "wizard"], db) == 2
    assert db.writes == []


def test_register_bad_ollama_json_exit_1(respx_mock: respx.MockRouter) -> None:
    respx_mock.get(f"{OLLAMA}/api/tags").respond(content=b"not json")
    db = FakeDb()
    assert cli.main(["register", "nomic-embed-text", "--roles", "embedder"], db) == 1
    assert db.writes == []


def test_approve_roles_subset(respx_mock: respx.MockRouter) -> None:
    _tags(respx_mock)
    db = FakeDb(rows=[_row(768, ["embedder", "judge"])], bench=EMB_OK)
    assert cli.main(["approve", "nomic-embed-text", "--by", "sec", "--roles", "embedder"], db) == 0
    assert db.writes == [("approve", (MID, "sec", ["embedder"]))]
    # the other registered role has no benchmark: full approval is refused
    assert cli.main(["approve", "nomic-embed-text", "--by", "sec"], db) == 2


def _free(monkeypatch: pytest.MonkeyPatch, free_gib: float) -> None:
    usage = namedtuple("usage", "total used free")
    monkeypatch.setattr(shutil, "disk_usage", lambda _p: usage(0, 0, int(free_gib * GIB)))


def test_pull_floor_refused_before_download(
    respx_mock: respx.MockRouter, monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    _free(monkeypatch, 1)
    monkeypatch.setenv("OLLAMA_MODELS_DIR", str(tmp_path))
    route = respx_mock.post(f"{OLLAMA}/api/pull").respond(content=b"{}")
    assert cli.main(["pull", "nomic-embed-text"]) == 2
    assert not route.called


def test_pull_success(respx_mock: respx.MockRouter, monkeypatch: pytest.MonkeyPatch) -> None:
    _free(monkeypatch, 100)
    route = respx_mock.post(f"{OLLAMA}/api/pull").respond(
        content=b'{"status":"pulling","total":1000,"completed":10}\n{"status":"success"}\n'
    )
    assert cli.main(["pull", "nomic-embed-text"]) == 0
    assert route.called


def _extractor_db(bench: dict[str, bool]) -> FakeDb:
    return FakeDb(rows=[_row(None, ["extractor"])], bench={"extractor": bench})


def test_approve_failed_suite_not_masked_by_later_pass(
    respx_mock: respx.MockRouter, capsys: pytest.CaptureFixture[str]
) -> None:
    _tags(respx_mock)
    db = _extractor_db({"extraction_v1": False, "throughput": True})
    assert cli.main(["approve", "nomic-embed-text", "--by", "sec"], db) == 2
    assert "extraction_v1" in capsys.readouterr().err
    assert db.writes == []


def test_approve_all_suites_pass(respx_mock: respx.MockRouter) -> None:
    _tags(respx_mock)
    db = _extractor_db({"extraction_v1": True, "throughput": True})
    assert cli.main(["approve", "nomic-embed-text", "--by", "sec"], db) == 0


def test_approve_missing_suite_refused(
    respx_mock: respx.MockRouter, capsys: pytest.CaptureFixture[str]
) -> None:
    _tags(respx_mock)
    db = _extractor_db({"extraction_v1": True})
    assert cli.main(["approve", "nomic-embed-text", "--by", "sec"], db) == 2
    assert "throughput" in capsys.readouterr().err
