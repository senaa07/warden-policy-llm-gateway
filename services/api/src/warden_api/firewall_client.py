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
