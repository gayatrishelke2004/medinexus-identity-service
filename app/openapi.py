"""Makes app.openapi() say what contracts/openapi/identity.openapi.yaml says."""

from typing import Annotated, Any

from fastapi import FastAPI, Header
from fastapi.openapi.utils import get_openapi
from pydantic import WithJsonSchema
from pydantic.json_schema import models_json_schema

from app import __version__
from app.schemas import Problem

# Any text is accepted, because an invalid ID is replaced rather than refused. The middleware does the work.
CorrelationId = Annotated[
    str | None,
    Header(alias="X-Correlation-ID", description="Created when absent. Always echoed and propagated."),
    WithJsonSchema({"type": "string", "format": "uuid"}),
]

_CORRELATION_HEADER = {
    "X-Correlation-ID": {
        "schema": {"type": "string", "format": "uuid"},
        "description": "Correlation ID of this request",
    }
}
_RETRY_HEADER = {"Retry-After": {"schema": {"type": "integer"}, "description": "Seconds"}}
_ERRORS = {
    401: "Missing, expired or invalid token",
    403: "The caller's role does not allow this",
    404: "Not found",
    409: "State conflict",
    422: "Validation failed",
    429: "Rate limit reached; see Retry-After",
    502: "A dependency failed",
    503: "Temporarily unavailable",
}


def responses(*extra: int, success: int = 200) -> dict[int | str, dict[str, Any]]:
    result: dict[int | str, dict[str, Any]] = {success: {"description": "OK", "headers": _CORRELATION_HEADER}}
    for status in sorted({401, 403, 422, 429, 503, *extra}):
        result[status] = {
            "description": _ERRORS[status],
            "headers": _CORRELATION_HEADER | (_RETRY_HEADER if status in (429, 503) else {}),
            "content": {"application/problem+json": {"schema": {"$ref": "#/components/schemas/Problem"}}},
        }
    return result


def extras(*, permission: str | None = None, dev_only: bool = False) -> dict[str, Any]:
    extra: dict[str, Any] = {"x-callers": ["user"]}
    if permission:
        extra["x-permission"] = permission
    if dev_only:
        extra["x-dev-only"] = True
    return extra


def install(app: FastAPI) -> None:
    def build() -> dict[str, Any]:
        if app.openapi_schema is None:
            spec = get_openapi(
                title="MediNexus Identity Service",
                version=__version__,
                description="Users, roles and permissions. User ids are Entra object ids (`oid`).",
                routes=app.routes,
            )
            _, problem = models_json_schema(
                [(Problem, "serialization")], ref_template="#/components/schemas/{model}"
            )
            spec["components"]["schemas"] |= problem["$defs"]
            app.openapi_schema = spec
        return app.openapi_schema

    app.openapi = build  # type: ignore[method-assign]
