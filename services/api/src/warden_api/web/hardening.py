"""API hardening for the browser app: body limit, JSON only, uniform error shape, no-store.

One pure ASGI middleware does all of it, and also turns an unhandled exception into
500 INTERNAL, so even that response carries the headers and never a traceback. There is no CORS
middleware at all: the app is same-origin only, a preflight gets the plain 405 with no
Access-Control-* header.
"""

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send
from warden_common.errors import install_error_handlers

log = logging.getLogger(__name__)

MAX_BODY = 64 * 1024
_BODY_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


class _TooLarge(Exception):
    pass


def _error(code: str, message: str, status: int) -> JSONResponse:
    return JSONResponse(
        {"code": code, "message": message},
        status_code=status,
        headers={"Cache-Control": "no-store"},
    )


class HardeningMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = {k.lower(): v for k, v in scope["headers"]}
        started = False
        refused = False  # a 413 was sent from inside the body read: drop what the app sends after

        async def send_nostore(message: Message) -> None:
            nonlocal started
            if refused:
                return
            if message["type"] == "http.response.start":
                started = True
                hs = [(k, v) for k, v in message["headers"] if k.lower() != b"cache-control"]
                hs.append((b"cache-control", b"no-store"))
                message = {**message, "headers": hs}
            await send(message)

        async def reply(resp: JSONResponse) -> None:
            await resp(scope, receive, send_nostore)

        length = headers.get(b"content-length", b"")
        if length and (not length.isdigit() or int(length) > MAX_BODY):
            await reply(_error("BODY_TOO_LARGE", f"body exceeds {MAX_BODY} bytes", 413))
            return
        has_body = bool(length and int(length) > 0) or b"transfer-encoding" in headers
        if scope["method"] in _BODY_METHODS and has_body:
            ctype = headers.get(b"content-type", b"").split(b";")[0].strip().lower()
            if ctype != b"application/json":
                await reply(_error("JSON_REQUIRED", "Content-Type must be application/json", 415))
                return

        seen = 0

        async def counted() -> Message:  # chunked bodies have no Content-Length to trust
            nonlocal seen, refused
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body", b""))
                if seen > MAX_BODY:
                    # the framework turns a read error into its own 400: answer 413 right here
                    if not started:
                        await reply(_error("BODY_TOO_LARGE", f"body exceeds {MAX_BODY} bytes", 413))
                        refused = True
                    raise _TooLarge
            return message

        try:
            await self.app(scope, counted, send_nostore)
        except _TooLarge:
            pass  # already answered in counted()
        except Exception as e:
            log.error("unhandled exception: %s", type(e).__name__, exc_info=e)
            if not started:
                await reply(_error("INTERNAL", "internal error", 500))


def install_hardening(app: FastAPI) -> None:
    install_error_handlers(app)  # WardenError, 404/405 as {"code","message"}

    async def bad_request(_: Request, exc: Exception) -> JSONResponse:
        assert isinstance(exc, RequestValidationError)
        # field path and rule only: never the submitted value (it may be a password)
        msg = "; ".join(f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors())
        return _error("BAD_REQUEST", msg, 422)

    app.add_exception_handler(RequestValidationError, bad_request)
    app.add_middleware(HardeningMiddleware)
