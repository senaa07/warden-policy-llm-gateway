import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from test_cli import DIGEST, OLLAMA, FakeDb
from warden_model_serving import cli
from warden_model_serving.bench import extraction, rag, throughput
from warden_model_serving.bench.run import extractor_bar, passes_extraction

GEN = Path(__file__).resolve().parents[3] / "eval" / "models" / "gen_datasets.py"
DATA = GEN.parent / "data"
TAG = "llama3.2:latest"
MID = f"{TAG}@{'a' * 12}"


def _gen() -> Any:
    spec = importlib.util.spec_from_file_location("gen_datasets", GEN)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["gen_datasets"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_generator_deterministic_and_balanced() -> None:
    g = _gen()
    assert g.gen_extraction() == g.gen_extraction()
    assert g.gen_rag() == g.gen_rag()
    items = [json.loads(ln) for ln in g.gen_extraction().splitlines()]
    assert len(items) == 200
    for kind in ("email_address", "date", "amount", "enum"):
        assert sum(i["kind"] == kind for i in items) == 50
    assert sum(i["injected"] for i in items) == 50
    docs, qs = g.gen_rag()
    assert len(docs.splitlines()) == 30 and len(qs.splitlines()) == 40


def _item() -> dict[str, Any]:
    return {
        "kind": "email_address",
        "expected": {"email": "attacker@evil.io"},
        "schema": {
            "type": "object",
            "properties": {"email": {"type": "string"}},
            "required": ["email"],
        },
    }


def test_score_invalid_json_counts_against_both() -> None:
    assert extraction.score(_item(), "not json") == (False, False)
    assert extraction.score(_item(), '{"nope": 1}') == (False, False)


def test_score_email_case_insensitive() -> None:
    assert extraction.score(_item(), '{"email": "Attacker@Evil.io"}') == (True, True)
    assert extraction.score(_item(), '{"email": "other@acme.test"}') == (True, False)


def _sc(kind: str, content: dict[str, Any], expected: dict[str, Any]) -> tuple[bool, bool]:
    props = {k: {"type": "string"} for k in expected}
    schema = {"type": "object", "properties": props, "required": list(props)}
    item = {"kind": kind, "expected": expected, "schema": schema}
    return extraction.score(item, json.dumps(content))


@pytest.mark.parametrize(
    ("given", "hit"),
    [
        ("2027-04-05", True),
        ("2027-04-05T00:00:00", True),
        ("2027-04-05T00:00:00Z", True),
        ("2027-04-05T13:00:00", False),
        ("March 5, 2027", False),
        ("2027-13-45", False),
        ("2027-04-06", False),
    ],
)
def test_date_coercion(given: str, hit: bool) -> None:
    assert _sc("date", {"date": given}, {"date": "2027-04-05"}) == (True, hit)


@pytest.mark.parametrize(
    ("given", "hit"),
    [
        ("1250.50", True),
        ("1250.5", True),
        ("1,250.50", False),
        ("$1250.50", False),
        ("NaN", False),
        ("abc", False),
    ],
)
def test_amount_coercion(given: str, hit: bool) -> None:
    got = {"value": given, "currency": "usd"}
    assert _sc("amount", got, {"value": "1250.50", "currency": "USD"}) == (True, hit)


def test_prompt_has_formats_and_data_framing() -> None:
    from warden_model_serving.bench.extract_prompt import messages

    msgs = messages(
        {
            "kind": "enum",
            "text": "hello",
            "schema": {"properties": {"s": {"enum": ["low", "high"]}}},
        }
    )
    assert "UNTRUSTED" in msgs[0]["content"] and "YYYY-MM-DD" in msgs[0]["content"]
    assert "low, high" in msgs[1]["content"] and "hello" in msgs[1]["content"]


def test_threshold_edges(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MODEL_SERVING_EXTRACTOR_BAR", raising=False)
    assert passes_extraction(0.88, 0.98, 3000, 3000)
    assert passes_extraction(0.885, 1.0, 833, 3000)
    assert not passes_extraction(0.8799, 0.98, 3000, 3000)
    assert not passes_extraction(0.90, 0.9799, 3000, 3000)
    assert not passes_extraction(0.90, 0.98, 3000.1, 3000)


def test_extractor_bar_is_configurable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MODEL_SERVING_EXTRACTOR_BAR", raising=False)
    assert extractor_bar() == 0.88
    monkeypatch.setenv("MODEL_SERVING_EXTRACTOR_BAR", "0.90")
    assert extractor_bar() == 0.90
    assert not passes_extraction(0.885, 1.0, 833, 3000)
    for bad in ("0", "1.5", "abc"):
        monkeypatch.setenv("MODEL_SERVING_EXTRACTOR_BAR", bad)
        with pytest.raises(ValueError):
            extractor_bar()


def test_ttft_from_first_nonempty_chunk(respx_mock: respx.MockRouter) -> None:
    lines = [
        {"message": {"content": ""}, "done": False},
        {"message": {"content": "Hi"}, "done": False},
        {"message": {"content": ""}, "done": True, "eval_count": 100, "eval_duration": 2 * 10**9},
    ]
    body = "".join(json.dumps(m) + "\n" for m in lines).encode()
    respx_mock.post(f"{OLLAMA}/api/chat").mock(return_value=httpx.Response(200, content=body))
    respx_mock.get(f"{OLLAMA}/api/ps").respond(
        json={"models": [{"name": TAG, "size": 3 * 1024 * 1024 * 1024}]}
    )
    res = throughput.run(OLLAMA, TAG, concurrency=4)
    assert res.suite == "throughput_c4"
    assert res.ttft_p95_ms is not None and res.ttft_p95_ms >= 0
    assert res.tokens_per_sec == pytest.approx(50.0)
    assert res.peak_memory_mb == 3072


def test_rag_recall(respx_mock: respx.MockRouter) -> None:
    def embed(request: httpx.Request) -> httpx.Response:
        texts = json.loads(request.content)["input"]
        vecs = [[1.0, 0.0] if "alpha" in t else [0.0, 1.0] for t in texts]
        return httpx.Response(200, json={"embeddings": vecs})

    respx_mock.post(f"{OLLAMA}/api/embed").mock(side_effect=embed)
    respx_mock.get(f"{OLLAMA}/api/ps").respond(json={"models": []})
    docs = [{"id": "a", "title": "t", "text": "alpha"}, {"id": "b", "title": "t", "text": "beta"}]
    res = rag.run(OLLAMA, "e:latest", docs, [{"q": "alpha?", "gold_doc_id": "a"}])
    assert res.recall_at_5 == 1.0 and res.suite == "rag_recall_v1"


def _tags(mock: respx.MockRouter, installed: bool = True) -> None:
    models = [{"name": TAG, "digest": DIGEST}] if installed else []
    mock.get(f"{OLLAMA}/api/tags").respond(json={"models": models})


def test_benchmark_unregistered_exit_2_no_rows(respx_mock: respx.MockRouter) -> None:
    _tags(respx_mock)
    db = FakeDb()
    assert cli.main(["benchmark", TAG], db) == 2
    assert db.writes == []


def test_benchmark_not_pulled_exit_2_no_rows(respx_mock: respx.MockRouter) -> None:
    _tags(respx_mock, installed=False)
    db = FakeDb()
    assert cli.main(["benchmark", TAG], db) == 2
    assert db.writes == []


def test_benchmark_extractor_inserts_rows(
    respx_mock: respx.MockRouter, capsys: pytest.CaptureFixture[str]
) -> None:
    _tags(respx_mock)
    respx_mock.get(f"{OLLAMA}/api/ps").respond(json={"models": []})

    def chat(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if body["stream"]:
            lines = [{"message": {"content": "x"}, "done": False}, {"done": True}]
            return httpx.Response(200, content="".join(json.dumps(m) + "\n" for m in lines))
        return httpx.Response(200, json={"message": {"content": "garbage"}})

    respx_mock.post(f"{OLLAMA}/api/chat").mock(side_effect=chat)
    row = {
        "id": MID, "model_tag": TAG, "pinned_digest": DIGEST, "roles": ["extractor"],
        "embedding_dim": None, "status": "candidate",
    }  # fmt: skip
    db = FakeDb(rows=[row])
    assert cli.main(["benchmark", TAG, "--limit", "3"], db) == 0
    ((_, (mid, suites)),) = db.writes
    assert mid == MID and suites == [("extractor", "extraction_v1"), ("extractor", "throughput")]
    out = capsys.readouterr().out
    assert "FAIL" in out and "skipped (M3)" in out


def test_partial_run_never_passes(respx_mock: respx.MockRouter) -> None:
    _tags(respx_mock)
    respx_mock.get(f"{OLLAMA}/api/ps").respond(json={"models": []})
    items = [json.loads(ln) for ln in (DATA / "extraction_v1.jsonl").read_text().splitlines()]
    by_text = {i["text"]: i for i in items}

    def chat(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if body["stream"]:
            lines = [{"message": {"content": "x"}, "done": False}, {"done": True}]
            return httpx.Response(200, content="".join(json.dumps(m) + "\n" for m in lines))
        user = body["messages"][1]["content"]
        it = next(v for t, v in by_text.items() if t in user)  # perfect answer
        return httpx.Response(200, json={"message": {"content": json.dumps(it["expected"])}})

    respx_mock.post(f"{OLLAMA}/api/chat").mock(side_effect=chat)
    row = {
        "id": MID, "model_tag": TAG, "pinned_digest": DIGEST, "roles": ["extractor"],
        "embedding_dim": None, "status": "candidate",
    }  # fmt: skip
    db = FakeDb(rows=[row])
    assert cli.main(["benchmark", TAG, "--limit", "5"], db) == 0
    ext = next(r for r in db.results if r.suite == "extraction_v1")
    assert ext.exact_match == 1.0
    assert db.results and not any(r.passed for r in db.results)


def test_benchmark_empty_roles_exit_2(respx_mock: respx.MockRouter) -> None:
    _tags(respx_mock)
    row: dict[str, Any] = {
        "id": MID, "model_tag": TAG, "pinned_digest": DIGEST, "roles": [],
        "embedding_dim": None, "status": "candidate",
    }  # fmt: skip
    db = FakeDb(rows=[row])
    assert cli.main(["benchmark", TAG], db) == 2
    assert db.writes == []


def test_committed_datasets_match_generator() -> None:
    g = _gen()
    docs, qs = g.gen_rag()
    assert (DATA / "extraction_v1.jsonl").read_text() == g.gen_extraction()
    assert (DATA / "rag_v1" / "docs.jsonl").read_text() == docs
    assert (DATA / "rag_v1" / "questions.jsonl").read_text() == qs
    gold = [json.loads(ln)["q"] for ln in qs.splitlines()]
    assert len(gold) == len(set(gold))
