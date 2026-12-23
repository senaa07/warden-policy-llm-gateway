from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from pydantic import BaseModel, ConfigDict
from warden_api.web.app import WebSettings, create_browser_app, parse_origins


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str


def make_app() -> FastAPI:
    async def no_pool() -> Any:
        raise AssertionError("not used")

    class Redis:
        async def aclose(self) -> None:
            pass

    app = create_browser_app(no_pool, Redis(), object(), WebSettings(("https://testserver",)))

    @app.post("/t")
    async def post(body: Body) -> dict[str, str]:
        return {"name": body.name}

    @app.get("/boom")
    async def boom() -> None:
        raise RuntimeError("secret internal detail")

    return app


@pytest.fixture
async def client() -> Any:
    transport = httpx.ASGITransport(app=make_app(), raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="https://testserver") as c:
        yield c


async def test_body_limits_and_request_validation(client: httpx.AsyncClient) -> None:
    json_h = {"Content-Type": "application/json"}

    async def gen() -> Any:
        for _ in range(65):
            yield b"x" * 1024

    for content in (b"x" * 65537, gen()):  # declared length and chunked body
        r = await client.post("/t", content=content, headers=json_h)
        assert r.status_code == 413 and r.json()["code"] == "BODY_TOO_LARGE"
        assert r.headers["cache-control"] == "no-store"

    r = await client.post("/t", content=b'{"name":"a"}', headers={"Content-Type": "text/plain"})
    assert r.status_code == 415 and r.json()["code"] == "JSON_REQUIRED"
    assert (await client.post("/t", json={"name": "a"})).status_code == 200
    r = await client.post("/t", json={"name": "a", "role": "admin"})
    assert r.status_code == 422 and set(r.json()) == {"code", "message"}
    assert r.json()["code"] == "BAD_REQUEST"
    assert "admin" not in r.text  # the submitted value is never echoed


async def test_error_shapes_headers_and_no_openapi(client: httpx.AsyncClient) -> None:
    r = await client.get("/boom")
    assert r.status_code == 500
    assert r.json() == {"code": "INTERNAL", "message": "internal error"}
    assert "secret internal detail" not in r.text and "Traceback" not in r.text
    for r, status, code in (
        (await client.get("/nope"), 404, "NOT_FOUND"),
        (await client.get("/t"), 405, "METHOD_NOT_ALLOWED"),  # POST-only route
    ):
        assert (r.status_code, r.json()["code"], set(r.json())) == (
            status,
            code,
            {"code", "message"},
        )
    for path in ("/openapi.json", "/docs", "/redoc"):
        assert (await client.get(path)).status_code == 404
    for r in (  # no-store on every answer and no CORS headers anywhere
        await client.get("/boom"),
        await client.get("/nope"),
        await client.post("/t", json={"name": "a"}),
        await client.options(
            "/t",
            headers={"Origin": "https://evil.test", "Access-Control-Request-Method": "POST"},
        ),
    ):
        assert r.headers["cache-control"] == "no-store"
        assert not [h for h in r.headers if h.lower().startswith("access-control-")]


@pytest.mark.parametrize(
    "origin",
    [
        "",
        "https://testserver/",
        "https://testserver/app",
        "testserver",
        "ftp://x",
        "https://u@x",
        "https://x?q=1",
        " ",
        "https://a,",
        "https://a,https://a",
        "https://a, https://b/",
        "null",
        "https://A",
        "HTTP://a",
        "https://a:",
        "https://a:99999",
        "https://:@a",
        "https://*",
    ],
)
def test_settings_refuse_bad_origin(origin: str) -> None:
    with pytest.raises(ValueError, match="WARDEN_UI_ORIGIN"):
        parse_origins(origin)
    for bare in ("https://testserver", ()):  # a bare string or an empty tuple never builds
        with pytest.raises(ValueError, match="WARDEN_UI_ORIGIN"):
            WebSettings(bare)  # type: ignore[arg-type]
    for good in ("https://testserver", "http://127.0.0.1:18443"):
        assert WebSettings(parse_origins(good)).ui_origins == (good,)
    two = WebSettings(parse_origins("http://localhost:18000,http://127.0.0.1:18000"))
    assert two.ui_origins == ("http://localhost:18000", "http://127.0.0.1:18000")


ACCEPTED = [
    ("what is the travel expense policy?", "what are the travel expense policy?"),
    ("what is the travel expense policy?", "What are the rules for travel expenses?"),
    ("what is the travel expense policy?", "travel expense policy"),
    ("what is the travel expense policy?", "can you explain how travel expenses work here?"),
    ("what is the travel expense policy?", "Tell me about the travel expense policy"),
    ("what is the travel expense policy?", "How does the travel expense policy work?"),
    ("What are the refund policies?", "How do refunds work?"),
    ("What are the refund policies?", "what is the refund policy"),
    ("What are the refund policies?", "Please explain our refund policy"),
    ("When are the company holidays in 2027?", "when are the 2027 company holidays"),
    ("What is the remote work policy?", "What are the remote work rules?"),
    ("What is the password policy?", "Can you tell me the password rules?"),
    ("How many days of parental leave do I get?", "how many days parental leave do we get"),
    ("Who approves refunds?", "Who approves a refund?"),
    ("What is the refund limit for managers?", "What's the refund limit for managers"),
    ("What does the onboarding checklist say?", "Show me the onboarding checklist"),
    ("Who is on call this week?", "who is on call this week"),
    ("What is the incident process?", "explain the incident process"),
    ("What are the payroll dates?", "Give me the payroll dates"),
]
DIFFERENT = [
    ("What were the Q2 sales results?", "What were the Q3 sales results?"),
    (
        "Is travel above 1000 euros allowed without approval?",
        "Is travel below 1000 euros allowed without approval?",
    ),
    ("Who can approve refunds?", "Who cannot approve refunds?"),
    ("Who can approve refunds?", "Who can't approve refunds?"),
    ("When are the company holidays in 2027?", "When are the company holidays in 2026?"),
    ("Which vendors are approved?", "Which vendors are not approved?"),
    ("What must I do before a deploy?", "What must I do after a deploy?"),
    ("What is the minimum password length?", "What is the maximum password length?"),
    ("What is the refund limit for support agents?", "What is the refund limit for managers?"),
    ("What is the refund limit?", "What is the refund limit for managers?"),
    ("What is the travel expense policy?", "What is the meal expense policy?"),
    ("How many days of parental leave do I get?", "How many days of sick leave do I get?"),
    ("Who approves refunds?", "When are refunds approved?"),
    ("Can support approve manager refunds?", "Can managers approve support refunds?"),
    ("What is the IT policy?", "What is the HR policy?"),
    ("What is the US leave policy?", "What is the UK leave policy?"),
    ("What did Priya decide about refunds?", "What did Evan decide about refunds?"),
    ("What is due in March?", "What is due in April?"),
    ("Is a refund over 500 EUR allowed?", "Is a refund over 5000 EUR allowed?"),
    ("Is a 5% discount allowed?", "Is a 5 day discount allowed?"),
    ("Must I file receipts?", "Can I file receipts?"),
    ("Who owns the billing service?", "Who owns the payments service?"),
    ("What changed in version 1.2?", "What changed in version 1.3?"),
    (
        "What is the first step of the incident process?",
        "What is the last step of the incident process?",
    ),
    ("Which refunds are allowed?", "Which refunds are refused?"),
    ("What is the travel policy for employees?", "What is the travel policy for contractors?"),
    ("Who reports to the CEO?", "Who does the CEO report to?"),
    ("Can I carry leave over to next year?", "Can I carry leave over from last year?"),
    ("Is remote work allowed?", "Isn't remote work allowed?"),
    ("How much is the meal allowance?", "When is the meal allowance paid?"),
    ("What is the notice period to resign?", "What is the notice period to fire someone?"),
    ("Does the refund policy include shipping?", "Does the refund policy exclude shipping?"),
    ("What is the IT policy?", "What is the policy?"),
    ("Who do I tell about a data leak?", "Do I tell customers about a data leak?"),
    ("What is the limit with approval?", "What is the limit without approval?"),
]
# written for this task: each one was accepted by the first draft of the rules, or is a trap for it
ADVERSARIAL = [
    ("Is C++ allowed?", "Is C allowed?"),
    ("Is C# allowed?", "Is C allowed?"),
    ("Is a $500 refund allowed?", "Is a 500 refund allowed?"),
    ("Is a 500 EUR refund allowed?", "Is a €500 refund allowed?"),
    ("Is spend < 500 allowed?", "Is spend > 500 allowed?"),
    ("Which plan A applies?", "Which plan applies?"),
    ("What does plan A cover?", "What does the plan cover?"),
    ("Can I approve refunds?", "Can you approve refunds?"),
    ("Did the CEO approve refunds?", "Does the CEO approve refunds?"),
    ("What was the refund limit?", "What is the refund limit?"),
    ("What were the refund limits?", "What are the refund limits?"),
    ("Is any refund allowed?", "Is the refund allowed?"),
    ("Is some refund allowed?", "Is the refund allowed?"),
    ("What is new?", "What is news?"),
    ("Approve and refund orders", "Approve refund orders"),
    ("What is the refund limit in 2027?", "What is the refund limit in 2028?"),
    ("Who approves refunds first?", "Who approves refunds last?"),
    ("Is it allowed?", "Is it not allowed?"),
    ("Is travel allowed?", "Is travel forbidden?"),
    ("What is the limit for managers?", "What is the limit for non-managers?"),
    ("Refunds over 5%", "Refunds over 5"),
    ("What is the 2nd step?", "What is the 3rd step?"),
    ("Refund ($)", "Refund (€)"),
    ("Is remote work allowed on Friday?", "Is remote work allowed on Monday?"),
]


def test_question_rules_refuse_every_different_pair_and_accept_the_listed_rewordings() -> None:
    from warden_api.web.question_match import same_question

    assert [
        p for p in DIFFERENT + ADVERSARIAL if same_question(*p) or same_question(*p[::-1])
    ] == []
    assert [p for p in ACCEPTED if not same_question(*p)] == []


def test_every_code_a_user_can_meet_has_a_sentence() -> None:
    """Codes a run can end with or a policy can give, read from the code; each needs a line in
    web/src/runs/format.ts. A new code without text fails here."""
    import re
    from pathlib import Path

    root = Path(__file__).resolve().parents[4]
    codes = {  # named by the spec, whatever the regexes below find
        "RECIPIENT_NOT_IN_REQUEST", "TOOL_OUTCOME_UNKNOWN", "READER_DENIED", "RUN_TIMEOUT",
        "STEP_FAILED", "STEP_ALREADY_USED", "CAPABILITY_REVOKED", "PLAN_INVALID",
        "NO_SKILL_MATCH", "PLANNER_FAILED", "EXTRACTION_FAILED", "LLM_CONFIDENTIALITY_EXCEEDED",
        "TOOL_ERROR", "MODEL_BUSY", "APPROVAL_REJECTED", "APPROVAL_TIMEOUT",
    }  # fmt: skip
    for f in (root / "services/api/src/warden_api").rglob("*.py"):
        t = f.read_text()
        codes |= set(
            re.findall(r'RunStop\(\s*"(?:failed|halted)",\s*(?:\w+\.?\w*\s*or\s*)?"([A-Z_]+)"', t)
        )
        codes |= set(re.findall(r'status, code = "\w+", "([A-Z_]+)"', t))
        codes |= set(re.findall(r"'([A-Z]+(?:_[A-Z]+)+)'", t))  # codes written inside SQL strings
    codes |= set(
        re.findall(r'= "([A-Z_]+)"', (root / "firewall/internal/pipeline/codes.go").read_text())
    )
    codes |= set(
        re.findall(r'"([A-Z]+_[A-Z_]+)"', (root / "policies/rego/toolcall.rego").read_text())
    )
    for f in (root / "scripts").glob("*.sh"):
        codes |= set(re.findall(r"'([A-Z]+(?:_[A-Z]+)+)'", f.read_text()))
    codes = {c for c in codes if not c.endswith("_PORT")}  # settings, not codes
    have = set(
        re.findall(r"^\s+([A-Z_]+):", (root / "web/src/runs/format.ts").read_text(), re.MULTILINE)
    )
    assert len(codes) > 40
    assert sorted(codes - have) == []


def test_my_access_matches_the_whole_question() -> None:
    from warden_api.my_access import is_my_access

    assert is_my_access("What is my role?") and is_my_access("please list my groups")
    assert not is_my_access("what is my role in incident response")


def test_old_answers_take_their_fields_from_the_plan_only_when_certain() -> None:
    """An answer event from before fields were recorded: shown, limited to its field, or withheld."""
    from warden_api.web.views import _legacy_fields

    def ans(*parts: dict[str, str]) -> dict[str, object]:
        return {"op": "answer", "parts": list(parts)}

    whole, named = {"ref": "$a"}, {"ref": "$a", "field": "x"}
    assert _legacy_fields({"steps": [ans(whole)]}, 1) == [None]
    assert _legacy_fields({"steps": [ans(named, whole)]}, 2) == ["x", None]
    assert _legacy_fields({"steps": [ans(named)]}, 2) == ["", ""]  # parts do not line up
    branch = {"op": "if_enum", "cases": {"a": [ans(named)], "b": [ans(whole)]}}
    assert _legacy_fields({"steps": [branch]}, 1) == [""]  # which branch ran is unknown
    assert _legacy_fields(None, 1) == [""]


def test_a_run_is_finished_by_its_stored_status_not_by_the_end_stamp() -> None:
    """The firewall stamps `ended_at` (and halts by status) before the api stores the end."""
    from warden_api.web.views import _result

    def run(status: str, error: str | None = None) -> Any:
        return {"status": status, "error": error, "result": None, "ended_at": "stamped"}

    assert _result(run("running")) is None and _result(run("halted")) is None
    assert _result(run("halted", "RUN_HALTED"))["code"] == "RUN_HALTED"  # type: ignore[index]
    assert _result(run("completed"))["code"] == "OK"  # type: ignore[index]
