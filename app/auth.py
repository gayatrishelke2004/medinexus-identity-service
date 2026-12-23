"""Token validation. The same code runs for Entra ID and AUTH_MODE=dev; only the key source differs."""

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal, Protocol
from uuid import UUID

import httpx
import jwt
from fastapi import Depends, Request
from fastapi.security import HTTPBearer
from fastapi.security.utils import get_authorization_scheme_param

from app.config import Settings
from app.errors import ApiError
from app.permissions import ROLE_PERMISSIONS, Permission, Role

log = logging.getLogger(__name__)

CLOCK_SKEW_SECONDS = 60
SERVICE_ROLE = "Service.Internal"
USER_SCOPE = "access_as_user"


@dataclass(frozen=True)
class Principal:
    kind: Literal["user", "service"]
    id: UUID
    role: Role | None
    issued_at: datetime
    name: str | None = None
    username: str | None = None


class KeySource(Protocol):
    async def get(self, kid: str) -> jwt.PyJWK | None: ...


class StaticKeys:
    def __init__(self, jwks: dict[str, Any]) -> None:
        self._keys = _parse(jwks)

    async def get(self, kid: str) -> jwt.PyJWK | None:
        return self._keys.get(kid)


class RemoteKeys:
    """JWKS from a URL, refreshed daily and, at most every 30 seconds, when a token names an unknown key."""

    MAX_AGE = 24 * 3600
    MIN_INTERVAL = 30

    def __init__(self, url: str, client: httpx.AsyncClient) -> None:
        self._url = url
        self._client = client
        self._keys: dict[str, jwt.PyJWK] = {}
        self._loaded_at = float("-inf")
        self._tried_at = float("-inf")
        self._lock = asyncio.Lock()

    async def get(self, kid: str) -> jwt.PyJWK | None:
        if kid not in self._keys or time.monotonic() - self._loaded_at > self.MAX_AGE:
            async with self._lock:
                await self._refresh(kid)
        return self._keys.get(kid)

    async def _refresh(self, kid: str) -> None:
        now = time.monotonic()
        if kid in self._keys and now - self._loaded_at <= self.MAX_AGE:
            return  # another request refreshed while this one waited
        if self._keys and now - self._tried_at < self.MIN_INTERVAL:
            return
        self._tried_at = now
        try:
            response = await self._client.get(self._url)
            response.raise_for_status()
            self._keys = _parse(response.json())
            self._loaded_at = now
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            log.warning("could not load signing keys: %s", type(exc).__name__)
            if not self._keys:
                raise ApiError(503, "unavailable", "Sign-in cannot be checked right now") from exc


def _parse(jwks: dict[str, Any]) -> dict[str, jwt.PyJWK]:
    return {
        k["kid"]: jwt.PyJWK(k, algorithm="RS256")
        for k in jwks["keys"]
        if k.get("kty") == "RSA" and k.get("use", "sig") == "sig" and "kid" in k
    }


class TokenValidator:
    def __init__(self, settings: Settings, keys: KeySource) -> None:
        self._settings = settings
        self._keys = keys

    async def validate(self, token: str) -> Principal:
        invalid = ApiError(401, "token_invalid", "The access token was not accepted")
        try:
            header = jwt.get_unverified_header(token)
            kid = header.get("kid")
            if header.get("alg") != "RS256" or not isinstance(kid, str):
                raise invalid
            key = await self._keys.get(kid)
            if key is None:
                raise invalid
            claims = jwt.decode(
                token,
                key,
                algorithms=["RS256"],
                audience=self._settings.entra_audience,
                issuer=self._settings.auth_issuer,
                leeway=CLOCK_SKEW_SECONDS,
                options={"require": ["exp", "nbf", "iat", "iss", "aud"]},
            )
            if str(claims.get("tid", "")).lower() != str(self._settings.entra_tenant_id):
                raise invalid
            subject = UUID(claims["oid"])
            issued_at = datetime.fromtimestamp(int(claims["iat"]), UTC)
        except jwt.ExpiredSignatureError as exc:
            raise ApiError(401, "token_expired", "The access token has expired") from exc
        except (jwt.PyJWTError, KeyError, ValueError, TypeError, AttributeError, OverflowError) as exc:
            raise invalid from exc

        roles = claims.get("roles") or []
        if not isinstance(roles, list):
            raise invalid
        if "scp" not in claims:
            if SERVICE_ROLE not in roles:
                raise invalid
            return Principal("service", subject, None, issued_at)
        if USER_SCOPE not in str(claims["scp"]).split():
            raise invalid
        mine = [Role(r) for r in roles if r in set(Role)]
        if len(mine) != 1:
            raise ApiError(
                403,
                "role_missing",
                "Your account needs exactly one MediNexus role. Ask an administrator.",
                actor=Principal("user", subject, None, issued_at),
            )
        return Principal(
            "user", subject, mine[0], issued_at, claims.get("name"), claims.get("preferred_username")
        )


bearer = HTTPBearer(scheme_name="bearerAuth", bearerFormat="JWT", auto_error=False)


async def current_user(request: Request, _: Any = Depends(bearer)) -> Principal:
    """The signed-in person. No operation of this service accepts another service as its caller."""
    scheme, token = get_authorization_scheme_param(request.headers.get("Authorization"))
    if scheme.lower() != "bearer" or not token:
        raise ApiError(401, "token_missing", "Send an access token in the Authorization header")
    principal = await request.app.state.validator.validate(token)
    if principal.kind != "user" or "X-MediNexus-User-Token" in request.headers:
        raise ApiError(403, "caller_not_allowed", "Only signed-in users may call this", actor=principal)
    return principal


def require(permission: Permission) -> Callable[..., Awaitable[Principal]]:
    async def check(request: Request, principal: Principal = Depends(current_user)) -> Principal:
        if principal.role is None or permission not in ROLE_PERMISSIONS[principal.role]:
            await request.app.state.users.refuse_deactivated(principal)
            raise ApiError(403, "permission_denied", "Your role does not allow this", actor=principal)
        # A deactivated administrator keeps a valid token for a while and must not reactivate themselves.
        await request.app.state.users.ensure_active(principal)
        return principal

    return check
