"""In-process Acme world: mock backend + MCP tool servers wired to it over ASGI."""

from typing import Any

import httpx
from fastapi.testclient import TestClient
from warden_tools.mock_backend.app import create_app
from warden_tools.servers.common import SERVERS, build


class World:
    def __init__(self) -> None:
        self.backend = create_app()
        transport = httpx.ASGITransport(app=self.backend)
        self.targets: dict[str, Any] = {n: build(n, transport=transport) for n in SERVERS}

    def outbox(self) -> dict[str, list[Any]]:
        return dict(
            TestClient(self.backend, client=("127.0.0.1", 50000)).get("/admin/outbox").json()
        )
