"""The ONLY api module that reads value content from the firewall.

Every read names its purpose: `extract` (the text goes to an LLM, so the firewall applies the
local confidentiality cap) or `answer` (user-facing render). The planner module must never
import this (ruff banned-api rule added with the planner).
"""

from typing import Literal

import httpx
from warden_common.errors import WardenError
from warden_common.service_token import mint

Purpose = Literal["extract", "answer"]


class ContentClient:
    def __init__(
        self, base_url: str, secret: str, transport: httpx.AsyncBaseTransport | None = None
    ) -> None:
        self._base = base_url.rstrip("/")
        self._secret = secret
        self._transport = transport

    async def read(self, value_id: str, purpose: Purpose) -> str:
        """GET /v1/values/{id}/content?purpose=...; a refusal raises WardenError with its code."""
        headers = {"Authorization": f"Bearer {mint(self._secret, 'api', 'firewall')}"}
        try:
            async with httpx.AsyncClient(timeout=10, transport=self._transport) as c:
                r = await c.get(
                    f"{self._base}/v1/values/{value_id}/content",
                    params={"purpose": purpose},
                    headers=headers,
                )
        except httpx.HTTPError as e:
            raise WardenError("FIREWALL_UNAVAILABLE", "firewall unreachable", 503) from e
        if r.status_code != 200:
            try:
                body = r.json()
                code, message = str(body["code"]), str(body["message"])
            except (ValueError, KeyError, TypeError):
                code, message = "FIREWALL_ERROR", f"firewall returned {r.status_code}"
            raise WardenError(code, message, r.status_code)
        return r.content.decode("utf-8", errors="replace")
