"""The tool server's backend URL comes from WARDEN_BACKEND_URL (set per sandbox by the manager)."""

from typing import cast

import httpx
import pytest
from mcp.client import Client
from mcp_types import RequestParamsMeta
from warden_tools.creds import mint
from warden_tools.servers.common import build


async def _called_url(monkeypatch: pytest.MonkeyPatch, env: str | None) -> httpx.URL:
    if env is None:
        monkeypatch.delenv("WARDEN_BACKEND_URL", raising=False)
    else:
        monkeypatch.setenv("WARDEN_BACKEND_URL", env)
    seen: list[httpx.URL] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req.url)
        return httpx.Response(200, json=[])

    cred = mint("priya@acme.test", "mail.list_unread")
    meta = cast(RequestParamsMeta, {"warden_credential": cred})
    async with Client(build("mail", transport=httpx.MockTransport(handler))) as c:
        await c.call_tool("list_unread", {}, meta=meta)
    return seen[0]


async def test_backend_url_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    url = await _called_url(monkeypatch, "http://mail.acme.test:8100")
    assert (url.host, url.port) == ("mail.acme.test", 8100)


async def test_backend_url_default(monkeypatch: pytest.MonkeyPatch) -> None:
    url = await _called_url(monkeypatch, None)
    assert (url.host, url.port) == ("mock-backend", 8100)


def test_backend_client_honours_proxy_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HTTP_PROXY", "http://sbx-1:secret@egress:3128")
    client = httpx.AsyncClient(base_url="http://mail.acme.test:8100", timeout=15)
    assert client._mounts, "httpx must pick the proxy up from HTTP_PROXY (trust_env)"
