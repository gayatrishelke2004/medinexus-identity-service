"""Role assignment in Entra ID, against an in-memory imitation of the few Graph calls the service makes."""

import json
import re
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest
from azure.core.exceptions import ClientAuthenticationError
from conftest import ADMIN, assert_problem

from app.directory import DirectoryError, GraphDirectory
from app.permissions import Role
from app.users import Users

SERVICE_PRINCIPAL = uuid4()


class FakeGraph:
    def __init__(self):
        self.role_ids = {r.value: str(uuid4()) for r in Role}
        self.people: list[dict] = []
        self.assignments: dict[str, dict] = {}
        self.fail: list[tuple[str, int]] = []
        self.calls: list[str] = []

    def person(self, email, name="Priya", **extra):
        self.people.append(
            {"id": str(uuid4()), "displayName": name, "userPrincipalName": email, "mail": email} | extra
        )
        return self.people[-1]["id"]

    def assign(self, user_id, role_id):
        self.assignments[f"a{len(self.assignments)}-{uuid4().hex}"] = {"user": user_id, "appRoleId": role_id}

    def roles_of(self, user_id):
        names = {v: k for k, v in self.role_ids.items()}
        return [
            names.get(a["appRoleId"], "other") for a in self.assignments.values() if a["user"] == str(user_id)
        ]

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix("/v1.0")
        self.calls.append(f"{request.method} {path}")
        assert request.headers["Authorization"] == "Bearer graph-token"
        for i, (method, status) in enumerate(self.fail):
            if method == request.method:
                del self.fail[i]
                return httpx.Response(status, json={"error": {"code": "Boom", "message": "secret detail"}})
        if path == "/users":
            wanted = re.match(r"mail eq '(.*)' or userPrincipalName eq '\1'$", request.url.params["$filter"])
            email = wanted[1].replace("''", "'").lower()
            return httpx.Response(
                200, json={"value": [p for p in self.people if email in (p["mail"], p["userPrincipalName"])]}
            )
        if path == f"/servicePrincipals/{SERVICE_PRINCIPAL}":
            roles = [{"id": i, "value": v, "isEnabled": True} for v, i in self.role_ids.items()]
            return httpx.Response(200, json={"appRoles": roles})
        user_id, assignment = re.match(r"/users/([^/]+)/appRoleAssignments/?(.*)", path).groups()
        if request.method == "GET":
            assert request.url.params["$filter"] == f"resourceId eq {SERVICE_PRINCIPAL}"
            mine = [{"id": i, **a} for i, a in self.assignments.items() if a["user"] == user_id]
            return httpx.Response(200, json={"value": mine})
        if request.method == "DELETE":
            del self.assignments[assignment]
            return httpx.Response(204)
        body = json.loads(request.content)
        assert (body["principalId"], body["resourceId"]) == (user_id, str(SERVICE_PRINCIPAL))
        self.assign(user_id, body["appRoleId"])
        return httpx.Response(201, json={})


class Credential:
    async def get_token(self, *scopes, **_):
        assert scopes == ("https://graph.microsoft.com/.default",)
        return SimpleNamespace(token="graph-token")


@pytest.fixture
async def graph(app, monkeypatch):
    async def no_wait(_):
        return None

    monkeypatch.setattr("app.directory.asyncio", SimpleNamespace(sleep=no_wait))
    fake = FakeGraph()
    async with httpx.AsyncClient(transport=httpx.MockTransport(fake)) as client:
        fake.directory = GraphDirectory(client, Credential(), SERVICE_PRINCIPAL)
        usual, app.state.users = app.state.users, Users(app.state.sessions, fake.directory)
        yield fake
        app.state.users = usual


async def test_create_assigns_the_role(api, graph):
    user_id = graph.person("o'neil@example.com", "Pat O'Neil")
    user = await api.add("o'neil@example.com", "claims_staff")
    assert (user["id"], user["display_name"], user["role_sync_status"]) == (user_id, "Pat O'Neil", "synced")
    assert graph.roles_of(user_id) == ["claims_staff"]


async def test_create_needs_one_known_person(api, graph):
    graph.person("a@example.com", mail="shared@example.com")
    graph.person("b@example.com", mail="shared@example.com")
    for email in ("nobody@example.com", "shared@example.com"):
        body = {"email": email, "role": "clinician"}
        assert_problem(
            await api.client.post("/api/v1/users", json=body, headers=await api.auth()), 404, "not_found"
        )


async def test_replay_returns_the_synced_answer(api, graph):
    graph.person("p@example.com")
    headers = await api.auth() | {"Idempotency-Key": str(uuid4())}
    body = {"email": "p@example.com", "role": "clinician"}
    first = await api.client.post("/api/v1/users", json=body, headers=headers)
    calls = len(graph.calls)
    second = await api.client.post("/api/v1/users", json=body, headers=headers)
    assert first.json()["role_sync_status"] == "synced"
    assert second.json() == first.json()
    assert len(graph.calls) == calls


async def test_role_change_and_deactivation(api, graph):
    user_id = graph.person("p@example.com")
    graph.assign(user_id, str(uuid4()))  # a role of the same application that is not ours
    await api.add("p@example.com", "clinician")
    path, headers = f"/api/v1/users/{user_id}", await api.auth()
    await api.client.patch(f"{path}/role", json={"role": "claims_staff"}, headers=headers)
    assert graph.roles_of(user_id) == ["other", "claims_staff"]
    await api.client.patch(path, json={"is_active": False}, headers=headers)
    assert graph.roles_of(user_id) == ["other"]
    # A role given to a deactivated person waits for the reactivation.
    await api.client.patch(f"{path}/role", json={"role": "clinician"}, headers=headers)
    assert graph.roles_of(user_id) == ["other"]
    response = await api.client.patch(path, json={"is_active": True}, headers=headers)
    assert response.json()["role_sync_status"] == "synced"
    assert graph.roles_of(user_id) == ["other", "clinician"]


async def test_failed_sync_is_visible_and_can_be_retried(api, graph):
    user_id = graph.person("p@example.com")
    await api.add("p@example.com", "clinician")
    graph.fail = [("POST", 403)]
    path, headers = f"/api/v1/users/{user_id}/role", await api.auth()
    response = await api.client.patch(path, json={"role": "claims_staff"}, headers=headers)
    assert response.status_code == 200
    assert (response.json()["role"], response.json()["role_sync_status"]) == ("claims_staff", "failed")
    assert graph.roles_of(user_id) == []  # never the old role, never two
    (row,) = await api.rows("SELECT role_sync_error FROM identity.users WHERE id = :id", id=user_id)
    assert row["role_sync_error"] == "Microsoft Graph answered 403 (Boom)"
    event = (await api.events())[-1]["data"]
    assert (event["action"], event["outcome"]) == ("user.role_sync_failed", "failure")

    response = await api.client.patch(path, json={"role": "claims_staff"}, headers=headers)
    assert response.json()["role_sync_status"] == "synced"
    assert graph.roles_of(user_id) == ["claims_staff"]


async def test_failed_deactivation_can_be_retried(api, graph):
    user_id = graph.person("p@example.com")
    await api.add("p@example.com", "clinician")
    graph.fail = [("DELETE", 500)]
    path, headers = f"/api/v1/users/{user_id}", await api.auth()
    response = await api.client.patch(path, json={"is_active": False}, headers=headers)
    assert (response.json()["is_active"], response.json()["role_sync_status"]) == (False, "failed")
    response = await api.client.patch(path, json={"is_active": False}, headers=headers)
    assert response.json()["role_sync_status"] == "synced"
    assert graph.roles_of(user_id) == []


async def test_lookup_retries_then_gives_502(api, graph):
    graph.person("p@example.com")
    graph.fail = [("GET", 503), ("GET", 429)]
    await api.add("p@example.com")
    graph.fail = [("GET", 503)] * 3
    body = {"email": "q@example.com", "role": "clinician"}
    assert_problem(
        await api.client.post("/api/v1/users", json=body, headers=await api.auth()), 502, "upstream_error"
    )


async def test_missing_app_roles_and_sign_in_failure(graph):
    del graph.role_ids["clinician"]
    with pytest.raises(DirectoryError, match="lacks the app roles clinician"):
        await graph.directory.set_role(ADMIN, Role.claims_staff)

    class Broken:
        async def get_token(self, *_, **__):
            raise ClientAuthenticationError("tenant secrets")

    graph.directory._credential = Broken()
    with pytest.raises(DirectoryError, match="^Could not sign in to Microsoft Graph$"):
        await graph.directory.find_user("p@example.com")
