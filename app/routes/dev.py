"""Sign-in without Entra ID. Included only when AUTH_MODE=dev, which production refuses."""

from typing import Any

from fastapi import APIRouter, Request

from app import dev_keys, schemas
from app.openapi import CorrelationId, extras, responses

router = APIRouter(prefix="/api/v1/dev", tags=["dev"])


@router.post(
    "/token",
    operation_id="createDevToken",
    summary="Issue a local development token",
    response_model=schemas.DevToken,
    responses=responses(404),
    openapi_extra=extras(dev_only=True),
)
async def create_dev_token(
    request: Request, body: schemas.DevTokenRequest, x_correlation_id: CorrelationId = None
) -> dict[str, Any]:
    state = request.app.state
    token = dev_keys.user_token(
        state.settings,
        state.dev_key,
        user_id=body.user_id,
        email=body.email,
        display_name=body.display_name,
        role=body.role.value,
    )
    return {"access_token": token, "token_type": "Bearer", "expires_in": dev_keys.USER_TOKEN_SECONDS}


@router.get(
    "/jwks",
    operation_id="getDevJwks",
    summary="Signing keys for local development tokens",
    responses=responses(404),
    openapi_extra=extras(dev_only=True),
)
async def get_dev_jwks(request: Request, x_correlation_id: CorrelationId = None) -> dict[str, Any]:
    return dev_keys.jwks(request.app.state.dev_key)
