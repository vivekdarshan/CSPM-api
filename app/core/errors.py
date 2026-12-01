"""Errors returned as problem details (RFC 9457): {title, status, code}."""

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException


class ApiError(Exception):
    def __init__(self, status: int, code: str, title: str, headers: dict[str, str] | None = None):
        super().__init__(title)
        self.status, self.code, self.title, self.headers = status, code, title, headers


def not_found(what: str) -> ApiError:
    """Also used for another tenant's rows, so IDs can't be probed."""
    return ApiError(404, "not_found", f"{what} not found.")


def _problem(status: int, code: str, title: str, headers=None, **extra) -> JSONResponse:
    return JSONResponse(
        {"title": title, "status": status, "code": code, **extra},
        status_code=status,
        headers=headers,
        media_type="application/problem+json",
    )


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    def api_error(_: Request, e: ApiError):
        return _problem(e.status, e.code, e.title, e.headers)

    @app.exception_handler(HTTPException)
    def http_error(_: Request, e: HTTPException):
        return _problem(e.status_code, "http_error", str(e.detail), e.headers)

    @app.exception_handler(RequestValidationError)
    def invalid(_: Request, e: RequestValidationError):
        # Never echo "input": it can contain passwords
        errors = [
            {"field": ".".join(str(p) for p in err["loc"][1:]), "message": err["msg"]}
            for err in e.errors()
        ]
        title = "The request is not valid."
        if errors and errors[0]["field"]:
            title = f"{errors[0]['field']}: {errors[0]['message']}"
        return _problem(422, "invalid_request", title, errors=errors)
