"""Per-request correlation ID and trace context, readable from anywhere below the middleware."""

import re
from contextvars import ContextVar
from uuid import UUID, uuid4

from opentelemetry import trace
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

correlation_id: ContextVar[str | None] = ContextVar("correlation_id", default=None)
incoming_traceparent: ContextVar[str | None] = ContextVar("incoming_traceparent", default=None)

_TRACEPARENT = re.compile(r"^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$")


def current_correlation_id() -> str:
    value = correlation_id.get()
    if value is None:
        value = str(uuid4())
        correlation_id.set(value)
    return value


def parse_correlation_id(raw: str | None) -> str:
    try:
        return str(UUID(raw)) if raw else str(uuid4())
    except ValueError:
        return str(uuid4())


def current_traceparent() -> str | None:
    if trace.get_current_span().get_span_context().is_valid:
        carrier: dict[str, str] = {}
        TraceContextTextMapPropagator().inject(carrier)
        return carrier.get("traceparent")
    incoming = incoming_traceparent.get()
    return incoming if incoming and _TRACEPARENT.match(incoming) else None
