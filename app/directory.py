"""Where people and their role assignments live: Microsoft Graph, or a local stand-in for AUTH_MODE=dev."""

import asyncio
import logging
import random
from dataclasses import dataclass
from typing import Any, Protocol
from uuid import NAMESPACE_URL, UUID, uuid5

import httpx
from azure.core.credentials_async import AsyncTokenCredential
from azure.core.exceptions import AzureError

from app.permissions import Role

log = logging.getLogger(__name__)

GRAPH = "https://graph.microsoft.com"


class DirectoryError(Exception):
    """The directory refused or failed. The message is safe to store and to log."""


@dataclass(frozen=True)
class DirectoryUser:
    id: UUID
    display_name: str


class Directory(Protocol):
    needs_sync: bool

    async def find_user(self, email: str) -> DirectoryUser | None: ...

    async def set_role(self, user_id: UUID, role: Role | None) -> None: ...


class DevDirectory:
    """Knows everybody. An email always gives the same user ID."""

    needs_sync = False

    async def find_user(self, email: str) -> DirectoryUser | None:
        name = email.split("@")[0].replace(".", " ").replace("_", " ").title()
        return DirectoryUser(uuid5(NAMESPACE_URL, f"urn:medinexus:dev:user:{email.lower()}"), name)

    async def set_role(self, user_id: UUID, role: Role | None) -> None:
        return None


class GraphDirectory:
    """App role assignments on the medinexus-api enterprise application, through Microsoft Graph."""

    needs_sync = True

    def __init__(
        self, client: httpx.AsyncClient, credential: AsyncTokenCredential, service_principal_id: UUID
    ) -> None:
        self._client = client
        self._credential = credential
        self._resource = str(service_principal_id)
        self._role_ids: dict[Role, str] | None = None

    async def find_user(self, email: str) -> DirectoryUser | None:
        quoted = email.replace("'", "''")
        found = (
            await self._call(
                "GET",
                "/users",
                params={
                    "$filter": f"mail eq '{quoted}' or userPrincipalName eq '{quoted}'",
                    "$select": "id,displayName,userPrincipalName",
                },
            )
        )["value"]
        # A sign-in name is unique, a mail address might not be. Never guess whom to give a role.
        exact = [u for u in found if (u.get("userPrincipalName") or "").lower() == email.lower()] or found
        if len(exact) != 1:
            return None
        return DirectoryUser(UUID(exact[0]["id"]), exact[0].get("displayName") or email)

    async def set_role(self, user_id: UUID, role: Role | None) -> None:
        role_ids = await self._roles()
        wanted = role_ids[role] if role else None
        path = f"/users/{user_id}/appRoleAssignments"
        current = (await self._call("GET", path, params={"$filter": f"resourceId eq {self._resource}"}))[
            "value"
        ]
        # Remove first: if the second step fails the person has no role, never two or the old one.
        for assignment in current:
            if assignment["appRoleId"] in role_ids.values() and assignment["appRoleId"] != wanted:
                await self._call("DELETE", f"{path}/{assignment['id']}")
        if wanted and all(a["appRoleId"] != wanted for a in current):
            await self._call(
                "POST",
                path,
                json={"principalId": str(user_id), "resourceId": self._resource, "appRoleId": wanted},
            )

    async def _roles(self) -> dict[Role, str]:
        if self._role_ids is None:
            principal = await self._call(
                "GET", f"/servicePrincipals/{self._resource}", params={"$select": "id,appRoles"}
            )
            by_value = {r.get("value"): r["id"] for r in principal["appRoles"] if r.get("isEnabled", True)}
            missing = [r.value for r in Role if r.value not in by_value]
            if missing:
                raise DirectoryError(f"The Entra application lacks the app roles {', '.join(missing)}")
            self._role_ids = {r: by_value[r.value] for r in Role}
        return self._role_ids

    async def _call(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        # A POST is not repeated: its first attempt may have been carried out.
        attempts = 1 if method == "POST" else 3
        for attempt in range(1, attempts + 1):
            try:
                token = await self._credential.get_token(f"{GRAPH}/.default")
                response = await self._client.request(
                    method,
                    f"{GRAPH}/v1.0{path}",
                    headers={"Authorization": f"Bearer {token.token}"},
                    **kwargs,
                )
            except AzureError as exc:
                raise DirectoryError("Could not sign in to Microsoft Graph") from exc
            except httpx.HTTPError as exc:
                if attempt == attempts or not isinstance(exc, httpx.TransportError):
                    raise DirectoryError(f"Microsoft Graph is unreachable ({type(exc).__name__})") from exc
            else:
                if response.is_success:
                    return response.json() if response.content else {}
                if method == "DELETE" and response.status_code == 404:
                    return {}
                if response.status_code not in (429, 502, 503) or attempt == attempts:
                    raise DirectoryError(f"Microsoft Graph answered {response.status_code}{_code(response)}")
            await asyncio.sleep(0.3 * 2**attempt * random.uniform(0.5, 1.5))  # noqa: S311
        raise AssertionError("unreachable")


def _code(response: httpx.Response) -> str:
    try:
        return f" ({response.json()['error']['code']})"
    except (ValueError, KeyError, TypeError):
        return ""
