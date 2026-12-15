"""Standard error body: {"code": "<UPPER_SNAKE>", "message": "<text>"}."""

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse


class WardenError(Exception):
    def __init__(self, code: str, message: str, status: int) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


class Unauthenticated(WardenError):
    def __init__(self, message: str = "invalid service token") -> None:
        super().__init__("UNAUTHENTICATED", message, 401)


def install_error_handlers(app: FastAPI) -> None:
    async def handle(_: Request, exc: Exception) -> JSONResponse:
        assert isinstance(exc, WardenError)
        return JSONResponse({"code": exc.code, "message": exc.message}, status_code=exc.status)

    app.add_exception_handler(WardenError, handle)
