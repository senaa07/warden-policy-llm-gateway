"""The ONLY api module that reads value content from the firewall.

Every read names its purpose: `extract` (the text goes to an LLM, so the firewall applies the
local confidentiality cap), `answer` (user-facing render) or `control` (the executor's structural
reads); the last two are reader-checked for the run's user. `view` is a reveal to the logged-in
browser user: the firewall checks that viewer (sent as X-Warden-Viewer, taken from the session
only) is a reader. The planner module must never import this (ruff banned-api rule added with
the planner).
"""

from typing import Literal

import httpx
from warden_common.errors import WardenError
from warden_common.service_token import mint
from warden_common.tracing import traceparent_headers

from warden_api.ids import path_id

Purpose = Literal["extract", "answer", "control", "view"]


class ContentClient:
    def __init__(
        self, base_url: str, secret: str, transport: httpx.AsyncBaseTransport | None = None
    ) -> None:
        self._base = base_url.rstrip("/")
        self._secret = secret
        self._transport = transport

    async def read(
        self,
        value_id: str,
        purpose: Purpose,
        run_id: str | None = None,
        viewer: str | None = None,
        declared: bool = False,
    ) -> str:
        """The content as text (bytes that are not UTF-8 are replaced). See `read_bytes`."""
        return (await self.read_bytes(value_id, purpose, run_id, viewer, declared)).decode(
            "utf-8", errors="replace"
        )

    async def read_bytes(
        self,
        value_id: str,
        purpose: Purpose,
        run_id: str | None = None,
        viewer: str | None = None,
        declared: bool = False,
    ) -> bytes:
        """GET /v1/values/{id}/content?purpose=...; a refusal raises WardenError with its code.
        `answer` and `control` reads name the run (the firewall checks the run's user is a reader
        of the value: READER_DENIED otherwise). `view` names the viewer instead: a session user's
        principal id, never anything from a request body. `extract` reads name the run too (the
        firewall refuses a value of another run and checks the reader); `declared` is set only from
        the validated plan's `restricted` flag and is sent for extract reads only."""
        if purpose in ("extract", "answer", "control") and not run_id:
            raise WardenError("BAD_REQUEST", f"run_id is required for purpose {purpose}", 400)
        if purpose == "view" and not viewer:
            raise WardenError("BAD_REQUEST", "viewer is required for purpose view", 400)
        path_id(value_id)
        if run_id:
            path_id(run_id)
        headers = {
            "Authorization": f"Bearer {mint(self._secret, 'api', 'firewall')}",
            **traceparent_headers(),  # inside a run, the firewall's span joins its trace
        }
        if purpose == "view" and viewer:
            headers["X-Warden-Viewer"] = viewer
        try:
            async with httpx.AsyncClient(timeout=10, transport=self._transport) as c:
                r = await c.get(
                    f"{self._base}/v1/values/{value_id}/content",
                    params={
                        "purpose": purpose,
                        **({"run_id": run_id} if run_id else {}),
                        **({"declared": "true"} if declared and purpose == "extract" else {}),
                    },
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
        return r.content


class ContentViewer:
    """What the browser app may do with content: reveal one value to its viewer, nothing else.
    Wraps a ContentClient but exposes only purpose `view`, so no web module can reach another
    purpose through it."""

    def __init__(self, content: ContentClient) -> None:
        self._content = content

    async def view(self, value_id: str, viewer: str) -> str:
        return await self._content.read(value_id, "view", viewer=viewer)

    async def view_bytes(self, value_id: str, viewer: str) -> bytes:
        return await self._content.read_bytes(value_id, "view", viewer=viewer)
