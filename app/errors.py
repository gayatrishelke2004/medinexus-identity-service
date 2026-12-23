"""Every error leaves the service as application/problem+json (RFC 9457)."""

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import DBAPIError, InterfaceError, OperationalError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError
from starlette.exceptions import HTTPException

from app.context import current_correlation_id

log = logging.getLogger(__name__)

RETRY_AFTER_SECONDS = 5

# Connection, resource, operator intervention, sign-in to the database, no such database
_UNAVAILABLE_SQLSTATES = {"08", "53", "57", "28", "3D"}

TITLES = {
    "bad_request": "Bad request",
    "token_missing": "Sign-in required",
    "token_invalid": "Token not accepted",
    "token_expired": "Token expired",
    "permission_denied": "Permission denied",
    "role_missing": "No MediNexus role",
    "user_deactivated": "Account deactivated",
    "caller_not_allowed": "Caller not allowed",
    "not_found": "Not found",
    "method_not_allowed": "Method not allowed",
    "already_exists": "Already exists",
    "idempotency_conflict": "Idempotency key already used",
    "cannot_change_own_role": "You cannot change your own role",
    "last_admin": "Last administrator",
    "validation_error": "Validation failed",
    "upstream_error": "A dependency failed",
    "unavailable": "Temporarily unavailable",
    "internal_error": "Internal error",
}


class ApiError(Exception):
    def __init__(
        self,
        status: int,
        code: str,
        detail: str | None = None,
        *,
        errors: list[dict[str, str]] | None = None,
        actor: Any = None,
    ) -> None:
        super().__init__(code)
        self.status = status
        self.code = code
        self.detail = detail
        self.errors = errors
        self.actor = actor  # who was refused, for the audit entry of a 403


def problem_response(
    request: Request,
    status: int,
    code: str,
    detail: str | None = None,
    errors: list[dict[str, str]] | None = None,
) -> JSONResponse:
    body: dict[str, Any] = {
        "type": f"urn:medinexus:problem:{code}",
        "title": TITLES[code],
        "status": status,
        "code": code,
        "detail": detail,
        "instance": request.url.path,
        "correlation_id": current_correlation_id(),
    }
    if errors is not None:
        body["errors"] = errors
    headers = {}
    if status == 401:
        headers["WWW-Authenticate"] = "Bearer"
    if status in (429, 503):
        headers["Retry-After"] = str(RETRY_AFTER_SECONDS)
    return JSONResponse(body, status_code=status, headers=headers, media_type="application/problem+json")


def _field(loc: tuple[Any, ...]) -> str:
    parts = loc[1:] if loc and loc[0] in ("body", "query", "path", "header") else loc
    return ".".join(str(p) for p in parts) or str(loc[0] if loc else "body")


def install(app: FastAPI) -> None:
    from app.audit import record_denied

    @app.exception_handler(ApiError)
    async def _api_error(request: Request, exc: ApiError) -> JSONResponse:
        if exc.status == 403:
            await record_denied(request, exc)
        return problem_response(request, exc.status, exc.code, exc.detail, exc.errors)

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, exc: RequestValidationError) -> JSONResponse:
        if any(e["type"] == "json_invalid" for e in exc.errors()):
            errors = [{"field": "body", "message": "Not valid JSON"}]
        else:
            errors = [{"field": _field(e["loc"]), "message": e["msg"]} for e in exc.errors()]
        detail = (
            f"{len(errors)} field is invalid" if len(errors) == 1 else f"{len(errors)} fields are invalid"
        )
        return problem_response(request, 422, "validation_error", detail, errors)

    @app.exception_handler(HTTPException)
    async def _http(request: Request, exc: HTTPException) -> JSONResponse:
        code = {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "bad_request")
        response = problem_response(request, exc.status_code, code)
        for name, value in (exc.headers or {}).items():
            response.headers[name] = value
        return response

    async def _database_down(request: Request, exc: Exception) -> JSONResponse:
        log.error("database unavailable: %s", type(exc).__name__)
        return problem_response(request, 503, "unavailable", "The service is temporarily unavailable")

    for kind in (OperationalError, InterfaceError, PoolTimeoutError, OSError):
        app.add_exception_handler(kind, _database_down)

    @app.exception_handler(DBAPIError)
    async def _dbapi(request: Request, exc: DBAPIError) -> JSONResponse:
        state = getattr(exc.orig, "sqlstate", None) or ""
        if exc.connection_invalidated or state[:2] in _UNAVAILABLE_SQLSTATES:
            return await _database_down(request, exc)
        return unexpected(request, exc)


def unexpected(request: Request, exc: Exception) -> JSONResponse:
    log.error("unhandled error", exc_info=exc)
    return problem_response(request, 500, "internal_error", "Something went wrong")
