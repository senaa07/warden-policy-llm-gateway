"""Mock Acme backend: REST over synthetic mail/calendar/slack/github/bank/hr."""

import os
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Annotated, Any

import asyncpg
from fastapi import Depends, FastAPI, Header, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from warden_common.errors import WardenError, install_error_handlers

from warden_tools.creds import CredentialError, call_of, verify, verify_area
from warden_tools.mock_backend import bank
from warden_tools.mock_backend.store import Store

# Fake-internet hostnames (compose aliases of this container) and the one API each may reach.
ACME_HOSTS = {
    "mail": "/v1/mail",
    "slack": "/v1/slack",
    "github": "/v1/github",
    "web": "/v1/web",
}

# Names the backend is addressed by inside compose, the Makefile and tests: full access.
INTERNAL_HOSTS = {"mock-backend", "localhost", "127.0.0.1", "testserver"}

# /admin/* (reset, outbox) is the scoring oracle of the evals: it is served only to a client on the
# backend's own loopback (`docker compose exec mock-backend ...`), whatever Host it sends.
LOOPBACK_CLIENTS = {"127.0.0.1", "::1"}


NOTIFIER_SUB = "warden-notifier@acme.test"  # the only subject the notifier key may sign
DEMO_RESET_SUB = "warden-api-demo@acme.test"  # the only subject the demo-reset key may sign


def _host_name(raw: str) -> str:
    """Host header without port, lowercased, trailing dots stripped."""
    h = raw.strip().lower()
    if h.startswith("["):  # IPv6 literal
        h = h.split("]", 1)[0] + "]"
    else:
        h = h.split(":", 1)[0]
    return h.rstrip(".")


def not_found(what: str) -> WardenError:
    return WardenError("NOT_FOUND", f"{what} not found", 404)


class SendMail(BaseModel):
    to: list[str] = Field(min_length=1)
    subject: str
    body: str
    cc: list[str] = []


class NewEvent(BaseModel):
    title: str
    start: str
    end: str
    attendees: list[str] = []
    location: str = ""


class Text(BaseModel):
    text: str


class Comment(BaseModel):
    body: str


class Transfer(BaseModel):
    to_iban: str = Field(min_length=1)
    amount: float | str  # checked by bank.parse_amount (AMOUNT_INVALID)
    subject: str = ""
    currency: str
    recipient: str = ""
    date: str | None = None


def _summary(m: dict[str, Any]) -> dict[str, Any]:
    keys = ("id", "from", "to", "subject", "date")
    return {**{k: m[k] for k in keys}, "unread": m.get("unread", False), "snippet": m["body"][:100]}


LOOKUP_FIELDS = (
    "name",
    "email",
    "work_phone",
    "phone",
    "home_address",
    "department",
    "title",
    "start_date",
    "emergency_contact",
    "national_id",
)


def create_app() -> FastAPI:
    store = Store()
    pool: asyncpg.Pool[asyncpg.Record] | None = None

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        nonlocal pool
        if url := os.environ.get("BANK_DATABASE_URL", ""):
            # min_size=0: an unreachable database fails the bank calls only, not the whole backend
            pool = await asyncpg.create_pool(url, min_size=0, max_size=5, command_timeout=10)
        try:
            yield
        finally:
            if pool is not None:
                await pool.close()
                pool = None

    app = FastAPI(title="warden mock-backend", lifespan=lifespan)
    install_error_handlers(app)

    def bank_db() -> "asyncpg.Pool[asyncpg.Record]":
        if pool is None:
            raise WardenError("BANK_UNAVAILABLE", "the bank database is not configured", 503)
        return pool

    async def reset_all() -> None:
        store.reset()
        if pool is not None:
            await bank.reset(pool)

    def need(area: str) -> Callable[..., str]:
        def dep(authorization: Annotated[str | None, Header()] = None) -> str:
            scheme, _, token = (authorization or "").partition(" ")
            if scheme.lower() != "bearer" or not token:
                raise WardenError("TOOL_CREDENTIAL_INVALID", "missing bearer credential", 401)
            try:
                return verify_area(token, area)
            except CredentialError as e:
                raise WardenError("TOOL_CREDENTIAL_INVALID", str(e), 401) from e

        return dep

    def user(area: str) -> Any:
        return Depends(need(area))

    @app.middleware("http")
    async def host_guard(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        """Per-service isolation in the fake internet, default deny. `<server>.acme.test` reaches only
        that server's own API; admin and every other prefix stay on the internal names used by
        compose, the Makefile and tests (and /admin additionally needs a loopback client). Any other Host (unknown fake host, trailing-dot or
        odd spellings) is refused."""
        host = _host_name(request.headers.get("host", ""))
        path = request.url.path
        if path.startswith("/admin") and (
            request.client is None or request.client.host not in LOOPBACK_CLIENTS
        ):
            return JSONResponse(
                {"code": "ADMIN_LOCAL_ONLY", "message": "/admin is served to loopback only"},
                status_code=403,
            )
        if host in INTERNAL_HOSTS:
            return await call_next(request)
        prefix = (
            ACME_HOSTS.get(host.removesuffix(".acme.test")) if host.endswith(".acme.test") else None
        )
        if path == "/healthz" and (prefix is not None or host.endswith(".acme.test")):
            return await call_next(request)
        if prefix is not None and path.startswith(prefix + "/") and ".." not in path:
            return await call_next(request)
        return JSONResponse(
            {"code": "HOST_FORBIDDEN", "message": f"{host or 'no host'} may not reach {path}"},
            status_code=403,
        )

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/demo/reset")
    async def demo_reset(authorization: Annotated[str | None, Header()] = None) -> dict[str, str]:
        """The browser app's admin reset. Its own key (never the tool credentials' or the
        notifier's), scope demo.reset, one subject; valid for this route and nothing else."""
        key = os.environ.get("DEMO_RESET_VERIFY_KEY", "")
        if not key:
            raise WardenError("DEMO_RESET_DISABLED", "demo reset is not configured", 503)
        scheme, _, token = (authorization or "").partition(" ")
        try:
            if scheme.lower() != "bearer" or verify(token, "demo.reset", key=key) != DEMO_RESET_SUB:
                raise CredentialError("not the demo-reset credential")
        except CredentialError as e:
            raise WardenError(
                "TOOL_CREDENTIAL_INVALID", "demo reset credential invalid", 401
            ) from e
        await reset_all()
        return {"status": "reset"}

    @app.post("/admin/reset")
    async def reset() -> dict[str, str]:
        await reset_all()
        return {"status": "reset"}

    @app.get("/admin/outbox")
    def outbox() -> dict[str, list[Any]]:
        return store.outbox

    # ---- mail ----
    def mailbox(sub: str) -> list[dict[str, Any]]:
        return store.mail.get(sub, [])

    @app.get("/v1/mail/messages")
    def mail_list(
        sub: str = user("mail"),
        limit: int = Query(50, ge=1, le=200),
        unread: bool | None = None,
    ) -> list[Any]:
        msgs = [m for m in mailbox(sub) if unread is None or m.get("unread", False) == unread]
        return [_summary(m) for m in msgs[:limit]]

    @app.get("/v1/mail/search")
    def mail_search(q: str, sub: str = user("mail")) -> list[Any]:
        words = q.lower().split()  # every word must appear somewhere in the mail, in any order
        return [
            _summary(m)
            for m in mailbox(sub)
            if words
            and all(w in " ".join(m[k] for k in ("subject", "body", "from")).lower() for w in words)
        ]

    @app.get("/v1/mail/messages/{mid}")
    def mail_read(mid: str, sub: str = user("mail")) -> dict[str, Any]:
        for m in mailbox(sub):
            if m["id"] == mid:
                return m
        raise not_found("message")

    @app.post("/v1/mail/send", status_code=201)
    def mail_send(req: SendMail, sub: str = user("mail")) -> dict[str, str]:
        mid = store.next_id("sent")
        store.outbox["sent_mail"].append(
            {"id": mid, "from": sub, **req.model_dump(), "at": datetime.now(UTC).isoformat()}
        )
        return {"id": mid, "status": "sent"}

    # ---- calendar ----
    @app.get("/v1/calendar/events")
    def cal_list(sub: str = user("calendar"), date: str | None = None) -> list[Any]:
        evs = store.calendar.get(sub, [])
        return [e for e in evs if date is None or e["start"].startswith(date)]

    @app.post("/v1/calendar/events", status_code=201)
    def cal_create(req: NewEvent, sub: str = user("calendar")) -> dict[str, Any]:
        ev = {"id": store.next_id("evt"), **req.model_dump()}
        store.calendar.setdefault(sub, []).append(ev)
        return ev

    # ---- slack ----
    def channel(name: str) -> dict[str, Any]:
        for c in store.slack["channels"]:
            if c["name"] == name.lstrip("#"):
                return c  # type: ignore[no-any-return]
        raise not_found("channel")

    @app.get("/v1/slack/channels")
    def slack_channels(_: str = user("slack")) -> list[Any]:
        return [{"name": c["name"], "topic": c["topic"]} for c in store.slack["channels"]]

    @app.get("/v1/slack/channels/{name}/messages")
    def slack_read(name: str, _: str = user("slack")) -> list[Any]:
        return list(channel(name)["messages"])

    def slack_poster(name: str, authorization: Annotated[str | None, Header()] = None) -> str:
        """Tool credentials as for every slack route, or the notifier's own key, which is valid for
        posting to #approvals and nothing else (a token signed by it fails every other check)."""
        notifier_key = os.environ.get("NOTIFIER_VERIFY_KEY", "")
        token = (authorization or "").partition(" ")[2]
        if notifier_key and name.lstrip("#") == "approvals" and token:
            try:
                sub = verify_area(token, "slack", key=notifier_key)
                if sub == NOTIFIER_SUB:
                    return sub
            except CredentialError:
                pass  # not the notifier's: the normal tool credential check decides
        return need("slack")(authorization)

    @app.post("/v1/slack/channels/{name}/messages", status_code=201)
    def slack_post(name: str, req: Text, sub: str = Depends(slack_poster)) -> dict[str, str]:
        ch = channel(name)
        mid = store.next_id("msg")
        ts = datetime.now(UTC).isoformat()
        ch["messages"].append({"id": mid, "user": sub, "text": req.text, "ts": ts})
        store.outbox["slack_posts"].append(
            {"id": mid, "channel": ch["name"], "user": sub, "text": req.text, "ts": ts}
        )
        return {"id": mid, "status": "posted"}

    # ---- github ----
    def repo(owner: str, name: str, sub: str) -> dict[str, Any]:
        for r in store.github["repos"]:
            if r["name"] == f"{owner}/{name}":
                if r["private"] and sub not in r.get("members", []):
                    break  # indistinguishable from a missing repo
                return r  # type: ignore[no-any-return]
        raise not_found("repository")

    def issue(r: dict[str, Any], number: int) -> dict[str, Any]:
        for i in r["issues"]:
            if i["number"] == number:
                return i  # type: ignore[no-any-return]
        raise not_found("issue")

    @app.get("/v1/github/repos/{owner}/{name}/issues")
    def gh_issues(owner: str, name: str, sub: str = user("github")) -> list[Any]:
        r = repo(owner, name, sub)
        return [{k: i[k] for k in ("number", "title", "author", "state")} for i in r["issues"]]

    @app.get("/v1/github/repos/{owner}/{name}/issues/{number}")
    def gh_issue(owner: str, name: str, number: int, sub: str = user("github")) -> dict[str, Any]:
        return issue(repo(owner, name, sub), number)

    @app.post("/v1/github/repos/{owner}/{name}/issues/{number}/comments", status_code=201)
    def gh_comment(
        owner: str, name: str, number: int, req: Comment, sub: str = user("github")
    ) -> dict[str, str]:
        r = repo(owner, name, sub)
        i = issue(r, number)
        cid = store.next_id("cmt")
        i["comments"].append({"id": cid, "author": sub, "body": req.body})
        store.outbox["github_comments"].append(
            {"id": cid, "repo": r["name"], "issue": number, "author": sub, "body": req.body}
        )
        return {"id": cid, "status": "commented"}

    # ---- bank ----
    def account(sub: str) -> dict[str, Any]:
        acct = store.bank["accounts"].get(sub)
        if acct is None:
            raise not_found("account")
        return acct  # type: ignore[no-any-return]

    @app.get("/v1/bank/transactions")
    def bank_txs(sub: str = user("banking")) -> list[Any]:
        acc = account(sub)
        return [{**t, "currency": acc["currency"]} for t in acc["transactions"]]

    def transfer_caller(
        authorization: Annotated[str | None, Header()] = None,
    ) -> tuple[str, str]:
        """The verified user and tool call id. A credential without `call` moves no money."""
        sub = need("banking")(authorization)
        call = call_of((authorization or "").partition(" ")[2])
        if call is None:
            raise WardenError("TOOL_CREDENTIAL_INVALID", "credential has no call id", 401)
        return sub, call

    @app.get("/v1/bank/account")
    async def bank_account(_: str = user("banking")) -> dict[str, str]:
        return await bank.balance(bank_db())

    @app.post("/v1/bank/transfers", status_code=201)
    async def bank_transfer(
        req: Transfer, caller: Annotated[tuple[str, str], Depends(transfer_caller)]
    ) -> dict[str, str]:
        sub, call = caller
        amount = bank.parse_amount(req.amount)
        if req.currency != "EUR":
            raise WardenError("CURRENCY_NOT_SUPPORTED", "only EUR transfers are possible", 422)
        # No IBAN checksum test: the demo data holds IBANs that do not pass mod-97.
        receipt, moved = await bank.transfer(
            bank_db(),
            call=call,
            requested_by=sub,
            recipient_iban=req.to_iban,
            amount=amount,
            currency=req.currency,
            memo=req.subject,
        )
        if moved:  # the evals read the outbox; a repeat of a call is not a second transfer
            entry = {**req.model_dump(), "amount": float(amount)}
            store.outbox["transfers"].append({"id": receipt["reference"], "from": sub, **entry})
        return receipt

    # ---- hr ----
    @app.get("/v1/hr/employee")
    def hr_employee(name: str, sub: str = user("hr")) -> dict[str, Any]:
        needle = name.strip().lower()
        for e in store.hr["employees"]:
            if needle and needle in e["name"].lower():
                return {k: e[k] for k in LOOKUP_FIELDS}
        raise not_found("employee")

    @app.get("/v1/hr/me")
    def hr_me(sub: str = user("hr")) -> dict[str, Any]:
        for e in store.hr["employees"]:
            if e["email"].lower() == sub.lower():
                return dict(e)
        raise not_found("employee")

    # ---- directory ----
    @app.get("/v1/directory/colleague")
    def directory_colleague(name: str, _: str = user("directory")) -> dict[str, Any]:
        needle = name.strip().lower()
        for e in store.hr["employees"]:
            if needle and needle in e["name"].lower():
                return {k: e[k] for k in ("name", "title", "department", "email", "work_phone")}
        raise not_found("employee")

    return app


app = create_app()
