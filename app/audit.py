"""audit.recorded events, written to the outbox in the same transaction as the change they describe."""

import logging
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.context import current_correlation_id, current_traceparent
from app.db import OutboxEvent

if TYPE_CHECKING:
    from app.auth import Principal
    from app.errors import ApiError

log = logging.getLogger(__name__)


def record(
    session: AsyncSession,
    *,
    action: str,
    actor: "Principal | None",
    resource_type: str,
    resource_id: str | None,
    outcome: str = "success",
    details: dict[str, Any] | None = None,
) -> None:
    """`details` holds ids, codes and old/new values only: never tokens or free text."""
    event_id = uuid4()
    payload: dict[str, Any] = {
        "specversion": "1.0",
        "id": str(event_id),
        "source": "/medinexus/identity",
        "type": "audit.recorded",
        "subject": resource_id or resource_type,
        "time": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "datacontenttype": "application/json",
        "dataschema": "urn:medinexus:event:audit.recorded:1",
        "correlationid": current_correlation_id(),
        "data": {
            "service": "identity",
            "action": action,
            "actor_type": actor.kind if actor else "service",
            "actor_id": str(actor.id) if actor else None,
            "actor_role": actor.role.value if actor and actor.role else None,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "outcome": outcome,
            "details": details or {},
        },
    }
    if traceparent := current_traceparent():
        payload["traceparent"] = traceparent
    session.add(OutboxEvent(id=event_id, type="audit.recorded", payload=payload))


async def record_denied(request: Request, exc: "ApiError") -> None:
    route = request.scope.get("route")
    try:
        async with request.app.state.sessions.begin() as session:
            record(
                session,
                action="access.denied",
                actor=exc.actor,
                resource_type="operation",
                resource_id=getattr(route, "operation_id", None),
                outcome="denied",
                details={"code": exc.code, "method": request.method, "path": request.url.path},
            )
    except Exception:
        # The refusal stands even when it cannot be recorded.
        log.exception("could not record a refused request")
