import asyncio
from collections.abc import Collection
from dataclasses import dataclass, field
from http.cookiejar import CookieJar, DefaultCookiePolicy
from typing import Any, Literal
from urllib.parse import quote

import httpx
from warden_common.errors import WardenError
from warden_common.service_token import mint
from warden_common.tracing import traceparent_headers

from warden_api.ids import checked_path, path_id

_LEVELS = ("public", "internal", "confidential", "restricted")
_INTEGRITIES = ("untrusted", "trusted")
_VALUE_TYPES = ("text", "email_address", "date", "number", "json", "file")
KINDS = ("user_confirm", "approver")  # who decides a pending approval
_STATUSES = ("allowed", "pending_approval", "blocked", "failed")
Executor = Literal["sandbox", "external"]


@dataclass(frozen=True)
class RunStart:
    capability: str = field(repr=False)  # a bearer secret: never in a repr, log or trace
    query_value_id: str


def reader_clauses(readers: Collection[str]) -> list[list[str]]:
    """A label's readers as an AND of OR-lists (firewall values.Clauses): a person must match every
    clause. No clause means everyone; an empty clause means nobody, also for a malformed list."""

    def bad(i: str) -> bool:
        return not i or i.startswith("&") or "|" in i

    if not any(r.startswith("&") for r in readers):
        if any(bad(r) for r in readers):
            return [[]]
        return [] if "public" in readers else [sorted(set(readers))]
    out: list[list[str]] = []
    for r in readers:
        ids = r[1:].split("|")
        if not r.startswith("&") or "public" in ids or any(bad(i) for i in ids):
            return [[]]
        out.append(sorted(set(ids)))
    return out


@dataclass(frozen=True)
class ValueMeta:
    """What the planner may be told about a value: system-generated fields only.

    No content, no content hash, no titles. `ref` is the name the plan uses for the value
    (default `$<value id>`); `source` names the producing tool for tool outputs (the executor
    knows it; the firewall stores only the call id); `length` is the firewall-computed content
    size in bytes (absent only for values stored before the column existed).
    """

    id: str
    producer_kind: str
    value_type: str
    integrity: str
    confidentiality: str
    parents: tuple[str, ...] = ()
    ref: str = ""
    source: str | None = None
    length: int | None = None
    readers: tuple[str, ...] = ()  # the effective label's readers, see `reader_clauses`
    tags: tuple[str, ...] = ()  # the effective label's data tags (pii, financial, ...)

    @classmethod
    def from_firewall(
        cls,
        raw: dict[str, Any],
        ref: str | None = None,
        source: str | None = None,
    ) -> "ValueMeta":
        """Parse GET /v1/values/{id}; reads the effective label only, ignores everything else.
        An unknown level or type fails closed rather than being passed on."""
        n = raw.get("content_len")
        if n is not None and (not isinstance(n, int) or isinstance(n, bool) or n < 0):
            raise WardenError("FIREWALL_ERROR", "malformed value metadata", 502)
        try:
            label = raw["effective_label"]
            vid = str(raw["id"])
            meta = cls(
                id=vid,
                producer_kind=str(raw["producer_kind"]),
                value_type=str(raw["value_type"]),
                integrity=str(label["integrity"]),
                confidentiality=str(label["confidentiality"]),
                parents=tuple(str(p) for p in raw.get("parents") or ()),
                ref=ref or f"${vid}",
                source=source,
                length=n,
                readers=tuple(str(r) for r in label.get("readers") or ()),
                tags=tuple(str(t) for t in label.get("tags") or ()),
            )
        except (KeyError, TypeError) as e:
            raise WardenError("FIREWALL_ERROR", "malformed value metadata", 502) from e
        if (
            meta.integrity not in _INTEGRITIES
            or meta.confidentiality not in _LEVELS
            or meta.value_type not in _VALUE_TYPES
        ):
            raise WardenError("FIREWALL_ERROR", "unknown value label or type", 502)
        return meta


@dataclass(frozen=True)
class ToolCallResult:
    """POST /v1/toolcalls outcome. `blocked` and `failed` carry code + safe_message only."""

    status: Literal["allowed", "pending_approval", "blocked", "failed"]
    tool_call_id: str = ""
    output_value_id: str = ""  # allowed; also failed/TOOL_ERROR (an untrusted error value)
    approval_id: str = ""  # pending_approval
    code: str = ""
    safe_message: str = ""
    decision_id: int = 0
    kind: str = ""  # pending_approval: user_confirm | approver


@dataclass(frozen=True)
class CallOutcome:
    """GET /v1/runs/{run}/steps/{step}/outcome: what became of a tool call that was interrupted.
    `changes` is the firewall's own judgement from the tool record; true on any doubt."""

    outcome: Literal["none", "done", "failed", "pending_approval", "unknown"]
    changes: bool = True
    output_value_id: str = ""
    code: str = ""
    approval_id: str = ""
    kind: str = ""  # pending_approval: user_confirm | approver


@dataclass(frozen=True)
class ResultPosted:
    """POST /v1/toolcalls/{id}/result outcome: `failed` means the tool reported an error (the
    output value then holds the untrusted error text)."""

    status: Literal["succeeded", "failed"]
    tool_call_id: str
    output_value_id: str


def _parse_outcome(r: httpx.Response, external: bool = False) -> ToolCallResult:
    """Fail closed: anything that is not a well-formed known outcome raises. An executor=external
    call that is allowed has no output yet (the caller posts the result), so it needs no
    output_value_id; it must carry the tool call id instead."""
    try:
        body = r.json()
        status = body["status"] if isinstance(body, dict) and "status" in body else None
    except ValueError:
        status = None
    if status is None:  # a plain {"code","message"} error (400, 401, 403 FORBIDDEN, 413, 5xx)
        code, message = _error_code(r)
        raise WardenError(code, message, r.status_code)
    if status not in _STATUSES:
        raise WardenError("FIREWALL_ERROR", "firewall returned an unknown call status", 502)
    if (status == "blocked") == (r.status_code == 200):  # only blocked is a non-200 outcome
        raise WardenError("FIREWALL_ERROR", "firewall status and HTTP status disagree", 502)
    decision = body.get("decision_id", 0)
    texts = {
        k: body.get(k, "")
        for k in ("tool_call_id", "output_value_id", "approval_id", "code", "safe_message", "kind")
    }
    if not all(isinstance(v, str) for v in texts.values()) or (
        not isinstance(decision, int) or isinstance(decision, bool)
    ):
        raise WardenError("FIREWALL_ERROR", "firewall outcome has a malformed field", 502)
    res = ToolCallResult(status=status, decision_id=decision, **texts)
    missing = (
        (status == "allowed" and not (res.tool_call_id if external else res.output_value_id))
        or (status == "pending_approval" and not (res.approval_id and res.kind in KINDS))
        or (status in ("blocked", "failed") and not res.code)
    )
    if missing:
        raise WardenError("FIREWALL_ERROR", "firewall outcome is missing a required field", 502)
    return res


# One long-lived HTTP client per event loop and transport, for every internal call of the api:
# building one takes about 10 ms of CPU on the loop, so it is not paid per request. It keeps no
# cookies and no header of a call (each call passes its own token and timeout) and never sends a
# request twice. An idle connection is dropped after KEEPALIVE_S, well before a server closes it
# (uvicorn and so LiteLLM: 5 s), so a request is not written into a closing connection; one the
# server already closed (a restart) is seen as closed when taken from the pool and replaced.
KEEPALIVE_S = 2.0
_Key = tuple[asyncio.AbstractEventLoop, httpx.AsyncBaseTransport | None]
_clients: dict[_Key, httpx.AsyncClient] = {}


def shared_client(transport: httpx.AsyncBaseTransport | None = None) -> httpx.AsyncClient:
    """The running loop's client. Pass `timeout` on every request."""
    key = (asyncio.get_running_loop(), transport)
    client = _clients.get(key)
    if client is None:
        for old in [k for k in _clients if k[0].is_closed()]:
            del _clients[old]
        client = _clients[key] = httpx.AsyncClient(
            transport=transport,
            # no cap on connections, as when every call had a client of its own
            limits=httpx.Limits(max_keepalive_connections=20, keepalive_expiry=KEEPALIVE_S),
            cookies=CookieJar(DefaultCookiePolicy(allowed_domains=[])),
        )
    return client


async def close_clients() -> None:
    loop = asyncio.get_running_loop()
    for key in [k for k in _clients if k[0] is loop]:
        await _clients.pop(key).aclose()


# No connection was made, so not one byte left. Any other error (a read or write that broke off, a
# connection closed without a reply) can come after the firewall has the request.
NEVER_SENT = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout)


class FirewallClient:
    def __init__(
        self,
        base_url: str,
        secret: str,
        caller: str = "api",
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._base = base_url.rstrip("/")
        self._secret = secret
        self._caller = caller
        self._transport = transport
        self._values = FirewallValues(base_url, secret, transport)

    def _auth(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {mint(self._secret, self._caller, 'firewall')}"}

    async def _send(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None,
        headers: dict[str, str],
        lost: str = "FIREWALL_UNAVAILABLE",
    ) -> httpx.Response:
        """`lost` is the reason when the request may have reached the firewall and no reply came."""
        checked_path(path)  # an id with `/`, dots or `#` never reaches a URL
        try:
            return await shared_client(self._transport).request(
                method,
                f"{self._base}{path}",
                json=body,
                headers={**headers, **traceparent_headers()},  # the firewall's spans join the run
                timeout=30,
            )
        except NEVER_SENT as e:
            raise WardenError("FIREWALL_UNAVAILABLE", "firewall unreachable", 503) from e
        except httpx.HTTPError as e:
            raise WardenError(lost, "no reply from the firewall", 503) from e

    async def start_run(self, run_id: str, agent_id: str, user_id: str, query: str) -> RunStart:
        """Single use: a second start is 409 RUN_ALREADY_STARTED. Also surfaces BUNDLE_CHANGED,
        NO_POLICY_BUNDLE, RUN_ENDED as WardenError with the firewall's code."""
        r = await self._send(
            "POST",
            f"/v1/runs/{path_id(run_id)}/start",
            {"agent_id": agent_id, "user_id": user_id, "query": query},
            self._auth(),
        )
        if r.status_code != 201:
            code, message = _error_code(r)
            raise WardenError(code, message, r.status_code)
        try:
            body = r.json()
            return RunStart(str(body["capability"]), str(body["query_value_id"]))
        except (ValueError, KeyError, TypeError) as e:
            raise WardenError("FIREWALL_ERROR", "malformed run start response", 502) from e

    async def reissue_capability(self, run_id: str, agent_id: str, user_id: str) -> str:
        """A new capability for a started, still open run whose token the api lost (a restart while
        it waited for an approval). The firewall revokes the old tokens and refuses with its own
        code (RUN_ENDED, AGENT_SUSPENDED, BUNDLE_CHANGED, ...), which is raised as is."""
        r = await self._send(
            "POST",
            f"/v1/runs/{path_id(run_id)}/reissue",
            {"agent_id": agent_id, "user_id": user_id},
            self._auth(),
        )
        if r.status_code != 200:
            code, message = _error_code(r)
            raise WardenError(code, message, r.status_code)
        try:
            return str(r.json()["capability"])
        except (ValueError, KeyError, TypeError) as e:
            raise WardenError("FIREWALL_ERROR", "malformed reissue response", 502) from e

    async def call_outcome(self, run_id: str, step: int) -> CallOutcome:
        """Ask before a tool step is repeated after a stop. `none` also closes a call that never
        left `decided`, so it can never start later. Any other answer fails closed."""
        r = await self._send(
            "GET", f"/v1/runs/{path_id(run_id)}/steps/{int(step)}/outcome", None, self._auth()
        )
        if r.status_code != 200:
            code, message = _error_code(r)
            raise WardenError(code, message, r.status_code)
        try:
            d = r.json()
            out = str(d["outcome"])
            if out not in ("none", "done", "failed", "pending_approval", "unknown"):
                raise ValueError(out)
            if out == "pending_approval" and d.get("kind") not in KINDS:
                raise ValueError("kind")
            return CallOutcome(
                out,  # type: ignore[arg-type]
                d.get("changes") is not False,
                str(d.get("output_value_id") or ""),
                str(d.get("code") or ""),
                str(d.get("approval_id") or ""),
                str(d.get("kind") or ""),
            )
        except (ValueError, KeyError, TypeError) as e:
            raise WardenError("FIREWALL_ERROR", "malformed outcome response", 502) from e

    async def end_run(self, run_id: str) -> None:
        r = await self._send("POST", f"/v1/runs/{path_id(run_id)}/end", None, self._auth())
        if r.status_code != 200:
            code, message = _error_code(r)
            raise WardenError(code, message, r.status_code)

    async def toolcall(
        self,
        run_id: str,
        step: int,
        tool: str,
        args: dict[str, dict[str, Any]],
        capability: str,
        executor: Executor = "sandbox",
        approval_id: str | None = None,
    ) -> ToolCallResult:
        """`args` maps a parameter to {"ref": value_id} or {"literal": ...}."""
        body: dict[str, Any] = {
            "run_id": run_id,
            "step": step,
            "tool": tool,
            "args": args,
            "executor": executor,
        }
        if approval_id:
            body["approval_id"] = approval_id
        headers = {**self._auth(), "X-Warden-Capability": f"Capability {capability}"}
        res = _parse_outcome(
            await self._send("POST", "/v1/toolcalls", body, headers, "FIREWALL_REPLY_LOST"),
            external=executor == "external",
        )
        return res

    async def post_result(
        self,
        tool_call_id: str,
        content: str,
        is_error: bool,
        capability: str,
        chunk_ids: list[str] | None = None,
    ) -> ResultPosted:
        """S10 for an executor=external call: post what the in-process tool returned. `rag.search`
        posts `chunk_ids` instead of content (even an empty list): the firewall reads the chunks'
        labels and text itself."""
        headers = {**self._auth(), "X-Warden-Capability": f"Capability {capability}"}
        body: dict[str, Any] = (
            {"chunk_ids": chunk_ids}
            if chunk_ids is not None
            else {"content": content, "is_error": is_error}
        )
        r = await self._send("POST", f"/v1/toolcalls/{path_id(tool_call_id)}/result", body, headers)
        if r.status_code != 200:
            code, message = _error_code(r)
            raise WardenError(code, message, r.status_code)
        try:
            body = r.json()
            status, vid = body["status"], str(body["output_value_id"])
            if status not in ("succeeded", "failed") or not vid:
                raise ValueError("bad result outcome")
            return ResultPosted(status, str(body["tool_call_id"]), vid)
        except (ValueError, KeyError, TypeError) as e:
            raise WardenError("FIREWALL_ERROR", "malformed tool result response", 502) from e

    async def derive(
        self,
        parents: list[str],
        content: str,
        value_type: str,
        producer_kind: str,
        run_id: str | None = None,
    ) -> str:
        return await self._values.derive(parents, content, value_type, producer_kind, run_id)

    async def value_meta(
        self,
        value_id: str,
        ref: str | None = None,
        source: str | None = None,
    ) -> ValueMeta:
        return ValueMeta.from_firewall(await self._values.meta(value_id), ref, source)

    async def audit_ok(self, run_id: str, principal: str) -> bool:
        """GET /admin/audit/verify?run_id=: whether that run's audit chain verifies. `principal`
        is the logged-in admin (the firewall checks the role); any refusal raises WardenError."""
        r = await self._send(
            "GET",
            f"/admin/audit/verify?run_id={quote(run_id, safe='')}",
            None,
            {**self._auth(), "X-Warden-Principal": principal},
        )
        if r.status_code != 200:
            code, message = _error_code(r)
            raise WardenError(code, message, r.status_code)
        try:
            return bool(r.json()["ok"])
        except (ValueError, KeyError, TypeError) as e:
            raise WardenError("FIREWALL_ERROR", "malformed audit verify response", 502) from e

    async def approvals_call(
        self, method: str, path: str, principal: str, body: dict[str, Any] | None = None
    ) -> Any:
        """One /v1/approvals route as `principal` (the logged-in approver, from the session only).
        The firewall's answer is returned as parsed JSON; its refusals (FOUR_EYES_REQUIRED,
        APPROVER_REQUIRED, ALREADY_DECIDED, ...) are raised unchanged with its code and status."""
        r = await self._send(method, path, body, {**self._auth(), "X-Warden-Principal": principal})
        if r.status_code == 401:  # our service token was refused: not the browser's session
            raise WardenError("FIREWALL_ERROR", "firewall refused the api's service token", 502)
        if r.status_code != 200:
            code, message = _error_code(r)
            raise WardenError(code, message, r.status_code)
        try:
            return r.json()
        except ValueError as e:
            raise WardenError("FIREWALL_ERROR", "malformed approvals response", 502) from e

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


async def probe_health(
    urls: dict[str, str], transport: httpx.AsyncBaseTransport | None = None
) -> dict[str, str]:
    """GET each url (3 s): "ok" on a 200, "down" on anything else. No detail leaves this function."""

    async def up(c: httpx.AsyncClient, url: str) -> bool:
        try:
            return (await c.get(url)).status_code == 200
        except httpx.HTTPError:
            return False

    async with httpx.AsyncClient(timeout=3, transport=transport) as c:
        oks = await asyncio.gather(*(up(c, u) for u in urls.values()))
    return {k: "ok" if ok else "down" for k, ok in zip(urls, oks, strict=True)}


async def post_demo_reset(
    url: str, token: str, transport: httpx.AsyncBaseTransport | None = None
) -> bool:
    """POST the signed demo-reset credential to the mock backend (5 s): True only on a 200."""
    try:
        async with httpx.AsyncClient(timeout=5, transport=transport) as c:
            r = await c.post(url, headers={"Authorization": f"Bearer {token}"})
        return r.status_code == 200
    except httpx.HTTPError:
        return False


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
        return {
            "Authorization": f"Bearer {mint(self._secret, 'api', 'firewall')}",
            **traceparent_headers(),
        }

    async def meta(self, value_id: str) -> dict[str, Any]:
        """GET /v1/values/{id}: metadata and effective label, never content."""
        path_id(value_id)
        try:
            r = await shared_client(self._transport).get(
                f"{self._base}/v1/values/{value_id}", headers=self._headers(), timeout=10
            )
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
            r = await shared_client(self._transport).post(
                f"{self._base}/v1/values/derive", json=body, headers=self._headers(), timeout=10
            )
        except httpx.HTTPError as e:
            raise WardenError("FIREWALL_UNAVAILABLE", "firewall unreachable", 503) from e
        if r.status_code != 201:
            code, message = _error_code(r)
            raise WardenError(code, message, r.status_code)
        return str(r.json()["id"])
