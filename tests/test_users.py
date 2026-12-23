import asyncio
from uuid import UUID, uuid4

import pytest
from conftest import ADMIN, assert_problem

from app.permissions import ROLE_PERMISSIONS, Role

NURSE = UUID("7b0c2c1e-3f5a-4a55-9d0e-1d2f3a4b5c01")


async def test_first_sign_in(api):
    headers = await api.auth("clinician", NURSE, email="mina@example.com", display_name="Mina")
    first = (await api.client.get("/api/v1/me", headers=headers)).json()
    assert first["user"]["id"] == str(NURSE)
    assert first["user"]["role"] == "clinician"
    assert first["user"]["last_seen_at"].endswith("Z")
    assert sorted(first["permissions"]) == ["chat.use", "research.use"]
    await api.client.get("/api/v1/me", headers=headers)
    assert await api.actions() == ["user.created"]


async def test_parallel_first_sign_in(api):
    headers = await api.auth("clinician", NURSE)
    responses = await asyncio.gather(*(api.client.get("/api/v1/me", headers=headers) for _ in range(8)))
    assert {r.status_code for r in responses} == {200}
    assert await api.actions() == ["user.created"]


async def test_reused_email_does_not_lock_the_new_person_out(api):
    await api.client.get("/api/v1/me", headers=await api.auth("clinician", NURSE, email="desk@example.com"))
    new = uuid4()
    response = await api.client.get(
        "/api/v1/me", headers=await api.auth("clinician", new, email="Desk@example.com")
    )
    assert response.status_code == 200
    old = (await api.client.get(f"/api/v1/users/{NURSE}", headers=await api.auth())).json()
    assert old["email"] == f"{NURSE}@replaced.invalid"


@pytest.mark.parametrize("role", [r for r in Role if r != Role.reviewer_admin])
async def test_only_admins_manage_users(api, role):
    headers = await api.auth(role.value, NURSE)
    calls = [
        ("GET", "/api/v1/users", None),
        ("POST", "/api/v1/users", {"email": "a@example.com", "role": "clinician"}),
        ("GET", f"/api/v1/users/{ADMIN}", None),
        ("PATCH", f"/api/v1/users/{ADMIN}", {"is_active": False}),
        ("PATCH", f"/api/v1/users/{ADMIN}/role", {"role": "clinician"}),
        ("GET", "/api/v1/roles", None),
    ]
    for method, path, body in calls:
        assert_problem(
            await api.client.request(method, path, json=body, headers=headers), 403, "permission_denied"
        )
    events = await api.events()
    assert [e["data"]["action"] for e in events] == ["access.denied"] * len(calls)
    assert events[0]["data"]["resource_id"] == "listUsers"
    assert events[0]["data"]["actor_role"] == role.value


async def test_create_user(api):
    created = await api.add("omar@example.com", "claims_staff")
    assert created["display_name"] == "Omar"
    assert created["role_sync_status"] == "synced"
    assert await api.actions() == ["user.created", "user.created"]  # the admin's own first call, then Omar
    body = {"email": "OMAR@example.com", "role": "clinician"}
    assert_problem(
        await api.client.post("/api/v1/users", json=body, headers=await api.auth()), 409, "already_exists"
    )


async def test_idempotent_create(api):
    key = str(uuid4())
    headers = await api.auth() | {"Idempotency-Key": key}
    body = {"email": "omar@example.com", "role": "claims_staff"}

    async def post(json, headers=headers):
        return await api.client.post("/api/v1/users", json=json, headers=headers)

    responses = await asyncio.gather(*(post(body) for _ in range(5)))
    assert [r.status_code for r in responses] == [201] * 5, [r.text for r in responses]
    assert all(r.json() == responses[0].json() for r in responses)
    assert len(await api.rows("SELECT 1 FROM identity.users WHERE email = 'omar@example.com'")) == 1
    assert_problem(await post(body | {"role": "clinician"}), 409, "idempotency_conflict")
    # The key belongs to the person who used it.
    other = await api.auth(user_id=uuid4()) | {"Idempotency-Key": key}
    assert_problem(await post(body, other), 409, "already_exists")
    await api.execute("UPDATE identity.idempotency_keys SET created_at = now() - interval '25 hours'")
    assert_problem(await post(body), 409, "already_exists")
    assert_problem(await post(body, headers | {"Idempotency-Key": "nope"}), 422, "validation_error")


async def test_change_role(api):
    user = await api.add("omar@example.com")
    path = f"/api/v1/users/{user['id']}/role"
    body = {"role": "knowledge_manager", "reason": "New position"}
    response = await api.client.patch(path, json=body, headers=await api.auth())
    assert response.json()["role"] == "knowledge_manager"
    assert response.json()["role_sync_status"] == "synced"
    history = await api.rows("SELECT * FROM identity.role_changes ORDER BY changed_at")
    assert [(h["old_role"], h["new_role"], h["reason"]) for h in history] == [
        (None, "clinician", None),
        ("clinician", "knowledge_manager", "New position"),
    ]
    event = (await api.events())[-1]["data"]
    assert (event["action"], event["resource_id"]) == ("user.role_changed", user["id"])
    assert event["details"] == {"from": "clinician", "to": "knowledge_manager"}
    # The same role again changes nothing.
    await api.client.patch(path, json=body, headers=await api.auth())
    assert len(await api.rows("SELECT 1 FROM identity.role_changes")) == 2


async def test_old_token_does_not_undo_a_role_change(api):
    old_token = await api.auth("reviewer_admin", NURSE)
    await api.client.get("/api/v1/me", headers=old_token)
    await api.client.patch(
        f"/api/v1/users/{NURSE}/role", json={"role": "clinician"}, headers=await api.auth()
    )
    me = (await api.client.get("/api/v1/me", headers=old_token)).json()
    assert me["user"]["role"] == "clinician"
    assert "users.manage" in me["permissions"]  # the token still counts until it expires


async def test_role_changed_in_entra_wins(api):
    await api.client.get("/api/v1/me", headers=await api.auth("clinician", NURSE))
    newer = await api.auth("knowledge_manager", NURSE)
    me = (await api.client.get("/api/v1/me", headers=newer)).json()
    assert me["user"]["role"] == "knowledge_manager"
    event = (await api.events())[-1]["data"]
    assert event["details"] == {"from": "clinician", "to": "knowledge_manager", "origin": "entra"}
    # Also after an earlier change here, once that change has had time to reach Entra ID.
    await api.execute("UPDATE identity.role_changes SET changed_at = now() - interval '10 minutes'")
    me = (await api.client.get("/api/v1/me", headers=await api.auth("claims_staff", NURSE))).json()
    assert me["user"]["role"] == "claims_staff"
    # But not while our own change is still on its way there.
    await api.execute("UPDATE identity.role_changes SET changed_at = now() - interval '10 minutes'")
    await api.execute("UPDATE identity.users SET role_sync_status = 'failed'")
    me = (await api.client.get("/api/v1/me", headers=await api.auth("clinician", NURSE))).json()
    assert me["user"]["role"] == "claims_staff"


async def test_own_role_and_last_admin(api):
    headers = await api.auth()
    own = f"/api/v1/users/{ADMIN}"
    assert_problem(
        await api.client.patch(f"{own}/role", json={"role": "clinician"}, headers=headers),
        409,
        "cannot_change_own_role",
    )
    assert_problem(
        await api.client.patch(own, json={"is_active": False}, headers=headers), 409, "cannot_change_own_role"
    )
    second = await api.add("second@example.com", "reviewer_admin")
    # Only a token that outlived its role can get here: its holder is no longer an administrator.
    await api.execute("UPDATE identity.users SET role = 'clinician' WHERE id = :id", id=ADMIN)
    path = f"/api/v1/users/{second['id']}"
    assert_problem(
        await api.client.patch(f"{path}/role", json={"role": "clinician"}, headers=headers), 409, "last_admin"
    )
    assert_problem(
        await api.client.patch(path, json={"is_active": False}, headers=headers), 409, "last_admin"
    )


async def test_admins_cannot_remove_each_other(api):
    second = uuid4()
    tokens = {ADMIN: await api.auth(), second: await api.auth(user_id=second)}
    for headers in tokens.values():
        await api.client.get("/api/v1/me", headers=headers)

    async def demote(actor, target):
        path = f"/api/v1/users/{target}/role"
        return await api.client.patch(path, json={"role": "clinician"}, headers=tokens[actor])

    responses = await asyncio.gather(demote(ADMIN, second), demote(second, ADMIN))
    assert sorted(r.status_code for r in responses) == [200, 409]
    admins = await api.rows("SELECT 1 FROM identity.users WHERE role = 'reviewer_admin' AND is_active")
    assert len(admins) == 1


async def test_deactivated_people_are_out_at_once(api):
    second = uuid4()
    theirs = await api.auth(user_id=second)
    await api.client.get("/api/v1/me", headers=theirs)
    path = f"/api/v1/users/{second}"
    response = await api.client.patch(path, json={"is_active": False}, headers=await api.auth())
    assert response.json()["is_active"] is False
    assert_problem(await api.client.get("/api/v1/me", headers=theirs), 403, "user_deactivated")
    # The token is still valid and says administrator.
    assert_problem(
        await api.client.patch(path, json={"is_active": True}, headers=theirs), 403, "user_deactivated"
    )
    response = await api.client.patch(path, json={"is_active": True}, headers=await api.auth())
    assert response.json()["role"] == "reviewer_admin"
    assert (await api.client.get("/api/v1/me", headers=theirs)).status_code == 200
    actions = await api.actions()
    assert actions.count("user.deactivated") == actions.count("user.reactivated") == 1


async def test_deactivated_person_without_admin_rights(api):
    theirs = await api.auth("clinician", NURSE)
    await api.client.get("/api/v1/me", headers=theirs)
    await api.client.patch(f"/api/v1/users/{NURSE}", json={"is_active": False}, headers=await api.auth())
    for path in ("/api/v1/me", "/api/v1/users"):
        assert_problem(await api.client.get(path, headers=theirs), 403, "user_deactivated")


async def test_rename_and_empty_patch(api):
    user = await api.add("omar@example.com")
    path = f"/api/v1/users/{user['id']}"
    renamed = await api.client.patch(path, json={"display_name": "  Omar K  "}, headers=await api.auth())
    assert renamed.json()["display_name"] == "Omar K"
    assert renamed.json()["updated_at"] > user["updated_at"]
    assert (await api.client.patch(path, json={}, headers=await api.auth())).json() == renamed.json()


@pytest.mark.parametrize(
    ("method", "suffix", "body", "field"),
    [
        ("PATCH", "", {"display_name": None}, "display_name"),
        ("PATCH", "", {"display_name": " "}, "display_name"),
        ("PATCH", "", {"display_name": "a\u0000"}, "display_name"),
        ("PATCH", "", {"is_active": None}, "is_active"),
        ("PATCH", "", {"role": "clinician"}, "role"),
        ("PATCH", "/role", {"role": "boss"}, "role"),
        ("PATCH", "/role", {}, "role"),
        ("PATCH", "/role", {"role": "clinician", "reason": "x" * 501}, "reason"),
    ],
)
async def test_invalid_bodies(api, method, suffix, body, field):
    path = f"/api/v1/users/{ADMIN}{suffix}"
    problem = assert_problem(
        await api.client.request(method, path, json=body, headers=await api.auth()), 422, "validation_error"
    )
    assert [e["field"] for e in problem["errors"]] == [field]


async def test_list_filters_and_pages(api):
    headers = await api.auth(display_name="Zed", email="zed@example.com")
    for name in ("Bea", "adam", "Cara", "50% Off", "Dan"):
        await api.add(f"{name.replace('% ', '')}@example.com", display_name=name)

    async def get(**params):
        response = await api.client.get("/api/v1/users", params=params, headers=headers)
        assert response.status_code == 200, response.text
        return response.json()

    names, cursor = [], None
    while True:
        page = await get(limit=2, **({"cursor": cursor} if cursor else {}))
        names += [u["display_name"] for u in page["items"]]
        cursor = page["next_cursor"]
        if cursor is None:
            break
    assert len(names) == 6
    assert [n for n in names if n[0].isalpha() and not n.startswith("Person")] == [
        "adam",
        "Bea",
        "Cara",
        "Dan",
    ]
    assert [u["display_name"] for u in (await get(q="%"))["items"]] == ["50% Off"]
    assert [u["display_name"] for u in (await get(q="CARA@"))["items"]] == ["Cara"]
    assert [u["id"] for u in (await get(role="reviewer_admin"))["items"]] == [str(ADMIN)]
    assert (await get(is_active="false"))["items"] == []
    for bad in (
        {"cursor": "zzz"},
        {"cursor": "WzEsMl0="},
        {"limit": 0},
        {"limit": 101},
        {"role": "x"},
        {"q": "\0"},
    ):
        response = await api.client.get("/api/v1/users", params=bad, headers=headers)
        assert_problem(response, 422, "validation_error")


async def test_roles(api):
    items = (await api.client.get("/api/v1/roles", headers=await api.auth())).json()["items"]
    assert {i["role"]: set(i["permissions"]) for i in items} == {
        r: set(p) for r, p in ROLE_PERMISSIONS.items()
    }


async def test_unknown_user(api):
    headers = await api.auth()
    assert_problem(await api.client.get(f"/api/v1/users/{uuid4()}", headers=headers), 404, "not_found")
    assert_problem(await api.client.get("/api/v1/users/nope", headers=headers), 422, "validation_error")
