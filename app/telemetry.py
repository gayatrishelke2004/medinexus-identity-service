"""JSON logs, and OpenTelemetry when OTEL_EXPORTER_OTLP_ENDPOINT is set."""

import json
import logging
import sys
import time
from datetime import UTC, datetime
from typing import Any

from fastapi import FastAPI, Request
from opentelemetry import trace
from sqlalchemy.ext.asyncio import AsyncEngine
from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app import __version__, context
from app.config import Settings
from app.errors import unexpected

access_log = logging.getLogger("app.access")


class JsonFormatter(logging.Formatter):
    def format(self, entry: logging.LogRecord) -> str:
        line: dict[str, Any] = {
            "time": datetime.fromtimestamp(entry.created, UTC).isoformat().replace("+00:00", "Z"),
            "level": entry.levelname.lower(),
            "service": "identity",
            "logger": entry.name,
            "message": entry.getMessage(),
            "correlation_id": context.correlation_id.get(),
        }
        line |= getattr(entry, "fields", {})
        if entry.exc_info:
            line["exception"] = self.formatException(entry.exc_info)
        return json.dumps(line)  # ASCII only, since a Windows console may not print everything


def configure_logging(level: str) -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    logging.basicConfig(level=level.upper(), handlers=[handler], force=True)
    # httpx logs whole URLs, and a Graph lookup has an email address in its URL.
    for name in ("httpx", "azure", "uvicorn.access"):
        logging.getLogger(name).setLevel(logging.WARNING)


class RequestContextMiddleware:
    """Correlation ID in and out, one access log line, and the last resort for unexpected errors."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        cid = context.parse_correlation_id(headers.get("X-Correlation-ID"))
        context.correlation_id.set(cid)
        context.incoming_traceparent.set(headers.get("traceparent"))
        trace.get_current_span().set_attribute("medinexus.correlation_id", cid)
        started = time.perf_counter()
        status = 0

        async def send_with_id(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                MutableHeaders(scope=message)["X-Correlation-ID"] = cid
            await send(message)

        try:
            await self.app(scope, receive, send_with_id)
        except Exception as exc:
            if status:
                raise
            await unexpected(Request(scope), exc)(scope, receive, send_with_id)
        finally:
            if scope["path"] not in ("/health", "/ready"):
                fields = {
                    "method": scope["method"],
                    "path": scope["path"],  # without the query, which can hold a person's name
                    "status": status,
                    "duration_ms": round((time.perf_counter() - started) * 1000, 1),
                }
                access_log.info("request", extra={"fields": fields})


def configure_tracing(app: FastAPI, engine: AsyncEngine, settings: Settings) -> None:
    if not settings.otel_exporter_otlp_endpoint:
        return
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
    from opentelemetry.instrumentation.sqlalchemy import SQLAlchemyInstrumentor
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    resource = Resource.create({"service.name": "medinexus-identity-service", "service.version": __version__})
    provider = TracerProvider(resource=resource)
    endpoint = settings.otel_exporter_otlp_endpoint.rstrip("/") + "/v1/traces"
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=endpoint)))
    trace.set_tracer_provider(provider)
    FastAPIInstrumentor.instrument_app(app, tracer_provider=provider, excluded_urls="health,ready")
    SQLAlchemyInstrumentor().instrument(engine=engine.sync_engine, tracer_provider=provider)
