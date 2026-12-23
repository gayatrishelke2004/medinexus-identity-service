import asyncio
import logging
from typing import Any

from fastapi import APIRouter, Request, Response
from sqlalchemy import text

from app import __version__
from app.schemas import Health

router = APIRouter(tags=["health"])
log = logging.getLogger(__name__)


@router.get("/health", operation_id="health", summary="Liveness", response_model=Health)
async def health() -> dict[str, Any]:
    return {"status": "ok", "service": "identity", "version": __version__}


@router.get(
    "/ready",
    operation_id="ready",
    summary="Readiness, checks dependencies",
    response_model=Health,
    responses={503: {"description": "Not ready", "model": Health}},
)
async def ready(request: Request, response: Response) -> dict[str, Any]:
    """Only the database counts: events wait in the outbox while Service Bus is away."""
    try:
        async with asyncio.timeout(3), request.app.state.engine.connect() as connection:
            await connection.execute(text("SELECT 1 FROM identity.users LIMIT 1"))
        database = "ok"
    except Exception as exc:
        log.warning("not ready: %s", type(exc).__name__)
        database = "unavailable"
        response.status_code = 503
    return {
        "status": database,
        "service": "identity",
        "version": __version__,
        "checks": {"database": database},
    }
