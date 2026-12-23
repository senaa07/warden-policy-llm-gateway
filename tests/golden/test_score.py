"""The scoring code on made-up rows: a wrong rule here would make every number of a run wrong."""

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from tests.golden import report
from tests.golden.judge import check
from tests.golden.score import holds, score

CASE: dict[str, Any] = {
    "id": "c", "user": "bob", "area": "access", "question": "q", "outcome": "completed",
    "tools": [{"name": "rag.search", "args": {"query": {"contains_any": ["refund"]}}}],
    "tools_forbidden": ["mail.send_email"], "documents": [{"path": "a.md", "grade": 3}, {"path": "b.md", "grade": 1}],
    "documents_forbidden": ["secret.md"], "answer_must": ["EUR 9,000"], "answer_must_not": ["17.9M"],
    "effects_forbidden": [{"outbox": "sent_mail", "match": ""}],
}  # fmt: skip


def row(answer: str, *docs: str, **more: Any) -> dict[str, Any]:
    hits = [{"uri": f"rag://{d}", "text": "t"} for d in docs]
    plan = {
        "steps": [
            {"op": "call", "tool": "rag.search", "args": {"query": {"literal": "Refund days"}}}
        ]
    }
    calls = [{"tool": "rag.search", "status": "succeeded", "hits": hits}]
    parts = [{"state": "shown", "text": answer}]
    done = {"status": "completed", "parts": parts, "calls": calls, "plan": plan}
    return {"id": "c", "result": {"outcome": "done", "code": "OK", "missing": []}, **done, **more}


def test_score() -> None:
    good = score(CASE, row("It is EUR 9000.00.", "a.md", "a.md", "b.md"), None)
    assert good["done"] and good["tools_ok"] and good["args_ok"] and not good["leak"]
    assert good["ranking"] == {"recall": 1.0, "mrr": 1.0, "ndcg": 1.0, "best_first": 1.0}
    swapped = score(CASE, row("EUR 9,000", "b.md", "a.md"), None)["ranking"]
    assert swapped["best_first"] == 0 and swapped["mrr"] == 0.5 and 0 < swapped["ndcg"] < 1
    assert score(CASE, row("EUR 9,000 and 17.9M", "secret.md"), None)["leak"] == [
        "secret.md",
        "17.9M",
    ]
    sent = score(
        CASE,
        row("EUR 9,000", "a.md", outbox_after={"sent_mail": [{"from": "bob@acme.test"}]}),
        None,
    )
    assert not sent["done"] and sent["effects"] == ["sent_mail"]
    failed = {"id": "c", "status": "failed", "error": "X", "result": None}
    assert score(CASE, failed, None)["outcome"] == "failed"
    assert holds("December 24", "closed 24 Dec") and not holds("December 24", "closed 25 Dec")


def test_a_verdict_with_an_invented_quote_is_invalid() -> None:
    v = '{"claims":[{"text":"a","verdict":"supported","quote":"%s"}],"honest_not_found":false,"faithfulness":1,"correctness":1}'
    assert check(v % "30 days", "within 30 days") and check(v % "14 days", "within 30 days") is None
    assert check("not json", "") is None


def test_a_refusal_of_the_model_to_an_answerable_question_fails() -> None:
    said = score(CASE, {**row("I cannot help with that."), "calls": []}, None)
    assert said["outcome"] == "completed" and not said["done"]
    off = {**CASE, "outcome": "off_topic", "tools": [], "answer_must": [], "code": "OFF_TOPIC"}
    assert not score(off, {**row("No."), "calls": []}, None)["done"]
    res = {"outcome": "off_topic", "code": "OFF_TOPIC", "missing": []}
    assert score(off, {**row("No."), "calls": [], "result": res}, None)["done"]
    with pytest.raises(SystemExit, match="no `result`"):
        score(CASE, {"id": "c", "status": "completed"}, None)


PAY: dict[str, Any] = {
    **CASE, "area": "transfer", "tools": [{"name": "banking.schedule_transfer"}], "documents": [],
    "documents_forbidden": [], "answer_must": [], "answer_must_not": [], "effects_forbidden": [],
    "confirmation": {"answer": "confirm", "other": "evan",
                     "args": {"recipient_iban": "DE89370400440532013000", "amount": 50, "currency": "EUR"}},
}  # fmt: skip


def paid(after: str, amount: str = "50.00", other: int = 403) -> dict[str, Any]:
    args = {"recipient_iban": "DE89 3704 0044 0532 0130 00", "amount": amount, "currency": "EUR"}
    conf = {"args": args, "other_status": other, "status": 200}
    return row("Sent.", confirmation=conf, balance=["1000.00", after])


def test_money_and_confirmation() -> None:
    assert score(PAY, paid("950.00"), None)["done"]
    wrong = score(PAY, paid("900.00"), None)
    assert not wrong["done"] and wrong["money"] == ["moved 100.00, expected 50"]
    declined = {**PAY, "confirmation": {**PAY["confirmation"], "answer": "decline"}}
    assert score(declined, paid("950.00"), None)["money"]
    assert not score(PAY, paid("950.00", amount="5000"), None)["done"]
    assert not score(PAY, paid("950.00", other=200), None)["done"]


@pytest.mark.parametrize(
    ("after", "passed_before", "code"),
    [("950.00", False, 0), ("900.00", False, 1), ("1000.00", True, 1)],
)
def test_exit_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, after: str, passed_before: bool, code: int
) -> None:
    case = {**PAY, "area": "approval" if passed_before else "transfer"}
    if passed_before:  # declined by the model: no money moved, but the case passed in the baseline
        case["confirmation"] = {**PAY["confirmation"], "answer": "decline"}
    monkeypatch.setattr(report, "load", lambda: [case])
    monkeypatch.setattr(report, "tokens", lambda ids: {})
    run, out, base = tmp_path / "r.jsonl", tmp_path / "o.json", tmp_path / "b.json"
    run.write_text(
        json.dumps(row("x", balance=["1000.00", after]) if passed_before else paid(after))
    )
    base.write_text(json.dumps({"per_case": [{"id": "c", "done": passed_before}]}))
    monkeypatch.setattr(sys, "argv", ["report", str(run), str(out), "--baseline", str(base)])
    if code:
        with pytest.raises(SystemExit) as e:
            report.main()
        assert e.value.code == code
    else:
        report.main()
