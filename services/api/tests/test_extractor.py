import json
from typing import Any

import httpx
import pytest
from warden_api.content import ContentClient
from warden_api.extractor import ExtractionFailed, Extractor
from warden_api.firewall_client import FirewallValues

SCHEMA = {
    "type": "object",
    "properties": {"email": {"type": "string"}},
    "required": ["email"],
    "additionalProperties": False,
}


class Wire:
    """Scripted gateway + firewall behind one MockTransport; records every request."""

    def __init__(
        self, replies: list[httpx.Response], content: httpx.Response | None = None
    ) -> None:
        self.replies = replies
        self.content = content or httpx.Response(200, content=b"mail bob@acme.test")
        self.requests: list[httpx.Request] = []

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.requests.append(req)
        if req.url.host == "gateway":
            return self.replies.pop(0)
        if req.url.path.endswith("/content"):
            return self.content
        if req.url.path == "/v1/values/derive":
            return httpx.Response(201, json={"id": "val-new"})
        raise AssertionError(f"unexpected {req.url}")

    def to(self, host: str) -> list[httpx.Request]:
        return [r for r in self.requests if r.url.host == host]


def chat(content: str) -> httpx.Response:
    return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})


def make(wire: Wire) -> Extractor:
    t = httpx.MockTransport(wire)
    return Extractor(
        ContentClient("http://firewall:8080", "s", t),
        FirewallValues("http://firewall:8080", "s", t),
        gateway_url="http://gateway:4000",
        key="k",
        transport=t,
    )


async def test_valid_json_derives_from_the_parents() -> None:
    wire = Wire([chat('{"email": "bob@acme.test"}')])
    vid = await make(wire).extract("run-1", ["v2", "v1"], SCHEMA, "find the email")
    assert vid == "val-new"
    reads = [r for r in wire.to("firewall") if r.url.path.endswith("/content")]
    assert [r.url.params["purpose"] for r in reads] == ["extract", "extract"]
    gw = json.loads(wire.to("gateway")[0].content)
    assert gw["model"] == "extractor" and "tools" not in gw
    assert gw["response_format"]["json_schema"]["schema"] == SCHEMA
    assert wire.to("gateway")[0].headers["authorization"] == "Bearer k"
    derive = json.loads(wire.to("firewall")[-1].content)
    assert derive == {
        "parents": ["v2", "v1"],
        "content": '{"email": "bob@acme.test"}',
        "value_type": "json",
        "producer_kind": "extractor",
    }


async def test_one_retry_then_success() -> None:
    wire = Wire([chat("not json"), chat('{"email": "a@b.c"}')])
    assert await make(wire).extract("r", ["v1"], SCHEMA, "x") == "val-new"
    assert len(wire.to("gateway")) == 2


async def test_invalid_twice_fails_without_derive() -> None:
    wire = Wire([chat('{"email": 1}'), chat('{"other": "x"}')])
    with pytest.raises(ExtractionFailed) as e:
        await make(wire).extract("r", ["v1"], SCHEMA, "x")
    assert e.value.code == "EXTRACTION_FAILED"
    assert all(r.url.path != "/v1/values/derive" for r in wire.requests)


@pytest.mark.parametrize("status", [403, 503])
async def test_gateway_error_fails_closed_without_retry_or_other_route(status: int) -> None:
    body: dict[str, Any] = {
        "error": {"provider_specific_fields": {"code": "MODEL_NOT_APPROVED", "message": "m"}}
    }
    wire = Wire([httpx.Response(status, json=body)])
    with pytest.raises(ExtractionFailed) as e:
        await make(wire).extract("r", ["v1"], SCHEMA, "x")
    assert e.value.cause_code == "MODEL_NOT_APPROVED"
    assert len(wire.to("gateway")) == 1  # no retry, no fallback
    assert {json.loads(r.content)["model"] for r in wire.to("gateway")} == {"extractor"}
    assert all(r.url.path != "/v1/values/derive" for r in wire.requests)


async def test_ollama_down_connection_error_fails_closed() -> None:
    def boom(req: httpx.Request) -> httpx.Response:
        if req.url.host == "gateway":
            raise httpx.ConnectError("down")
        return httpx.Response(200, content=b"doc")

    t = httpx.MockTransport(boom)
    ex = Extractor(
        ContentClient("http://firewall:8080", "s", t),
        FirewallValues("http://firewall:8080", "s", t),
        gateway_url="http://gateway:4000",
        key="k",
        transport=t,
    )
    with pytest.raises(ExtractionFailed):
        await ex.extract("r", ["v1"], SCHEMA, "x")


async def test_confidentiality_cap_surfaces_the_code_and_never_calls_the_model() -> None:
    deny = httpx.Response(
        403, json={"code": "LLM_CONFIDENTIALITY_EXCEEDED", "message": "may not be read"}
    )
    wire = Wire([], content=deny)
    with pytest.raises(ExtractionFailed) as e:
        await make(wire).extract("r", ["v1"], SCHEMA, "x")
    assert e.value.cause_code == "LLM_CONFIDENTIALITY_EXCEEDED"
    assert wire.to("gateway") == []


async def test_missing_key_fails_closed() -> None:
    t = httpx.MockTransport(Wire([]))
    ex = Extractor(ContentClient("http://f", "s", t), FirewallValues("http://f", "s", t), key="")
    with pytest.raises(ExtractionFailed):
        await ex.extract("r", ["v1"], SCHEMA, "x")
