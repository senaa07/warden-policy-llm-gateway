"""Standard error body: {"code": "<UPPER_SNAKE>", "message": "<text>"}."""

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

log = logging.getLogger(__name__)

_HTTP_CODES = {404: "NOT_FOUND", 405: "METHOD_NOT_ALLOWED"}


class WardenError(Exception):
    def __init__(self, code: str, message: str, status: int) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


class Unauthenticated(WardenError):
    def __init__(self, message: str = "invalid service token") -> None:
        super().__init__("UNAUTHENTICATED", message, 401)


def _body(code: str, message: str, status: int) -> JSONResponse:
    return JSONResponse({"code": code, "message": message}, status_code=status)


def install_error_handlers(app: FastAPI) -> None:
    async def warden(_: Request, exc: Exception) -> JSONResponse:
        assert isinstance(exc, WardenError)
        return _body(exc.code, exc.message, exc.status)

    async def http(_: Request, exc: Exception) -> JSONResponse:
        assert isinstance(exc, StarletteHTTPException)
        code = _HTTP_CODES.get(exc.status_code, f"HTTP_{exc.status_code}")
        return _body(code, str(exc.detail), exc.status_code)

    async def invalid(_: Request, exc: Exception) -> JSONResponse:
        assert isinstance(exc, RequestValidationError)
        msg = "; ".join(f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors())
        return _body("INVALID_REQUEST", msg, 422)

    async def internal(_: Request, exc: Exception) -> JSONResponse:
        log.error("unhandled exception", exc_info=exc)
        return _body("INTERNAL_ERROR", "internal error", 500)

    app.add_exception_handler(WardenError, warden)
    app.add_exception_handler(StarletteHTTPException, http)
    app.add_exception_handler(RequestValidationError, invalid)
    app.add_exception_handler(Exception, internal)
