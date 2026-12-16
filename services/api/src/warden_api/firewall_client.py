from typing import Any

import httpx
from warden_common.errors import WardenError
from warden_common.service_token import mint


class FirewallClient:
    def __init__(self, base_url: str, secret: str, caller: str = "api") -> None:
        self._base = base_url.rstrip("/")
        self._secret = secret
        self._caller = caller

    async def ready(self) -> bool:
        try:
            async with httpx.AsyncClient(timeout=3) as c:
                return (await c.get(f"{self._base}/readyz")).status_code == 200
        except httpx.HTTPError:
            return False

    async def whoami(self, traceparent: str | None = None) -> str:
        headers = {"Authorization": f"Bearer {mint(self._secret, self._caller, 'firewall')}"}
        if traceparent:
            headers["traceparent"] = traceparent
        try:
            async with httpx.AsyncClient(timeout=5) as c:
                r = await c.get(f"{self._base}/v1/whoami", headers=headers)
        except httpx.HTTPError as e:
            raise WardenError("FIREWALL_UNAVAILABLE", "firewall unreachable", 503) from e
        if r.status_code != 200:
            raise WardenError("FIREWALL_ERROR", f"firewall returned {r.status_code}", 502)
        return str(r.json()["caller"])


def _error_code(r: httpx.Response) -> tuple[str, str]:
    """The firewall's {"code","message"} envelope; anything else is reported as such."""
    try:
        body = r.json()
        return str(body["code"]), str(body["message"])
    except (ValueError, KeyError, TypeError):
        return "FIREWALL_ERROR", f"firewall returned {r.status_code}"


class FirewallValues:
    """api -> firewall value store calls (derive); the firewall computes every label."""

    def __init__(
        self, base_url: str, secret: str, transport: httpx.AsyncBaseTransport | None = None
    ):
        self._base = base_url.rstrip("/")
        self._secret = secret
        self._transport = transport

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {mint(self._secret, 'api', 'firewall')}"}

    async def meta(self, value_id: str) -> dict[str, Any]:
        """GET /v1/values/{id}: metadata and effective label, never content."""
        try:
            async with httpx.AsyncClient(timeout=10, transport=self._transport) as c:
                r = await c.get(f"{self._base}/v1/values/{value_id}", headers=self._headers())
        except httpx.HTTPError as e:
            raise WardenError("FIREWALL_UNAVAILABLE", "firewall unreachable", 503) from e
        if r.status_code != 200:
            code, message = _error_code(r)
            raise WardenError(code, message, r.status_code)
        out: dict[str, Any] = r.json()
        return out

    async def derive(
        self,
        parents: list[str],
        content: str,
        value_type: str,
        producer_kind: str,
        run_id: str | None = None,
    ) -> str:
        """POST /v1/values/derive; returns the new value id. Any non-201 raises WardenError."""
        body: dict[str, Any] = {
            "parents": parents,
            "content": content,
            "value_type": value_type,
            "producer_kind": producer_kind,
        }
        if run_id:
            body["run_id"] = run_id  # the firewall refuses parents outside this run
        try:
            async with httpx.AsyncClient(timeout=10, transport=self._transport) as c:
                r = await c.post(
                    f"{self._base}/v1/values/derive", json=body, headers=self._headers()
                )
        except httpx.HTTPError as e:
            raise WardenError("FIREWALL_UNAVAILABLE", "firewall unreachable", 503) from e
        if r.status_code != 201:
            code, message = _error_code(r)
            raise WardenError(code, message, r.status_code)
        return str(r.json()["id"])
