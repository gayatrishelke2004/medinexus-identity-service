from datetime import UTC, datetime, timedelta
from uuid import uuid4

import httpx
import jwt
import pytest
from conftest import ADMIN, AUDIENCE, TENANT, assert_problem, make_settings
from cryptography.hazmat.primitives.asymmetric import rsa
from pydantic import ValidationError

from app import dev_keys
from app.auth import RemoteKeys, TokenValidator
from app.errors import ApiError
from app.main import create_app


def sign(app, key=None, headers=None, algorithm="RS256", **changes):
    now = datetime.now(UTC)
    claims = {
        "iss": "medinexus-dev",
        "aud": AUDIENCE,
        "tid": TENANT,
        "oid": str(ADMIN),
        "scp": "openid access_as_user",
        "roles": ["reviewer_admin"],
        "name": "Asha Rao",
        "preferred_username": "asha@example.com",
        "iat": now,
        "nbf": now,
        "exp": now + timedelta(hours=1),
    } | changes
    claims = {k: v for k, v in claims.items() if v is not None}
    headers = {"kid": dev_keys.KID} | (headers or {})
    return jwt.encode(claims, key or app.state.dev_key, algorithm=algorithm, headers=headers)


async def me(api, token, **headers):
    return await api.client.get("/api/v1/me", headers={"Authorization": f"Bearer {token}"} | headers)


async def test_valid_token(api, app):
    response = await me(api, sign(app))
    assert response.status_code == 200
    assert response.json()["user"]["email"] == "asha@example.com"


async def test_missing_token(api):
    for headers in ({}, {"Authorization": "Basic abc"}, {"Authorization": "Bearer "}):
        response = await api.client.get("/api/v1/me", headers=headers)
        assert_problem(response, 401, "token_missing")
        assert response.headers["WWW-Authenticate"] == "Bearer"


@pytest.mark.parametrize(
    "changes",
    [
        {"iss": "https://login.microsoftonline.com/other/v2.0"},
        {"aud": str(uuid4())},
        {"tid": str(uuid4())},
        {"tid": None},
        {"oid": None},
        {"oid": "not-a-uuid"},
        {"oid": 5},
        {"nbf": datetime.now(UTC) + timedelta(minutes=30)},
        {"nbf": None},
        {"iat": None},
        {"exp": None},
        {"scp": "something_else"},
        {"scp": None},  # neither a user token nor a service token
        {"roles": "reviewer_admin"},
        {"headers": {"kid": "unknown"}},
    ],
    ids=str,
)
async def test_refused_tokens(api, app, changes):
    assert_problem(await me(api, sign(app, **changes)), 401, "token_invalid")


async def test_forged_tokens(api, app):
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert_problem(await me(api, sign(app, key=other)), 401, "token_invalid")
    assert_problem(await me(api, sign(app, key="x" * 64, algorithm="HS256")), 401, "token_invalid")
    unsigned = jwt.encode({"oid": str(ADMIN)}, None, algorithm="none", headers={"kid": dev_keys.KID})
    assert_problem(await me(api, unsigned), 401, "token_invalid")
    assert_problem(await me(api, "garbage"), 401, "token_invalid")


async def test_expiry_and_clock_skew(api, app):
    now = datetime.now(UTC)
    assert (await me(api, sign(app, exp=now - timedelta(seconds=30)))).status_code == 200
    assert_problem(await me(api, sign(app, exp=now - timedelta(seconds=90))), 401, "token_expired")


@pytest.mark.parametrize("roles", [None, [], ["Other.Role"], ["clinician", "claims_staff"]], ids=str)
async def test_needs_exactly_one_role(api, app, roles):
    assert_problem(await me(api, sign(app, roles=roles)), 403, "role_missing")
    (event,) = await api.events()
    assert event["data"]["action"] == "access.denied"
    assert event["data"]["actor_id"] == str(ADMIN)
    assert event["data"]["details"]["code"] == "role_missing"
    assert await api.rows("SELECT 1 FROM identity.users") == []


async def test_services_may_not_call(api, app, settings):
    token = dev_keys.service_token(settings, app.state.dev_key, "orchestration")
    assert_problem(await me(api, token), 403, "caller_not_allowed")
    user = await api.token()
    response = await me(api, token, **{"X-MediNexus-User-Token": user})
    assert_problem(response, 403, "caller_not_allowed")
    response = await me(api, user, **{"X-MediNexus-User-Token": user})
    assert_problem(response, 403, "caller_not_allowed")
    assert [e["data"]["actor_type"] for e in await api.events()] == ["service", "service", "user"]


async def test_published_dev_keys_verify_a_service_token(api, app, settings):
    jwks = (await api.client.get("/api/v1/dev/jwks")).json()
    assert "d" not in jwks["keys"][0]
    token = dev_keys.service_token(settings, app.state.dev_key, "document")
    claims = jwt.decode(
        token, jwt.PyJWK(jwks["keys"][0]), algorithms=["RS256"], audience=AUDIENCE, issuer="medinexus-dev"
    )
    assert claims["azp"] == "dev-document"
    assert claims["roles"] == ["Service.Internal"]
    assert "scp" not in claims


async def test_remote_keys(app, settings):
    calls, broken = 0, False

    def answer(_):
        nonlocal calls
        calls += 1
        return httpx.Response(500) if broken else httpx.Response(200, json=dev_keys.jwks(app.state.dev_key))

    async with httpx.AsyncClient(transport=httpx.MockTransport(answer)) as client:
        keys = RemoteKeys("https://keys.example/jwks", client)
        validator = TokenValidator(settings, keys)
        assert (await validator.validate(sign(app))).id == ADMIN
        await validator.validate(sign(app))
        for _ in range(3):  # unknown keys cannot make the service hammer the key server
            with pytest.raises(ApiError, match="token_invalid"):
                await validator.validate(sign(app, headers={"kid": "nope"}))
        assert calls == 1
        broken = True
        keys._loaded_at -= 2 * keys.MAX_AGE
        keys._tried_at -= 60
        assert (await validator.validate(sign(app))).id == ADMIN  # old keys outlive an outage
        assert calls == 2
        with pytest.raises(ApiError, match="unavailable"):
            await TokenValidator(settings, RemoteKeys("https://keys.example/jwks", client)).validate(
                sign(app)
            )


def test_settings_guards(tmp_path):
    url = "postgresql://localhost/x"
    with pytest.raises(ValidationError, match="AUTH_MODE=dev is not allowed"):
        make_settings(url, tmp_path, environment="production")
    with pytest.raises(ValidationError, match="ENTRA_SERVICE_PRINCIPAL_ID"):
        make_settings(url, tmp_path, auth_mode="entra")
    entra = {"auth_mode": "entra", "entra_service_principal_id": str(uuid4()), "environment": "production"}
    with pytest.raises(ValidationError, match="SERVICEBUS_CONNECTION"):
        make_settings(url, tmp_path, **entra)
    ok = make_settings(url + "?sslmode=require", tmp_path, **entra, servicebus_connection="ns.example")
    assert ok.auth_issuer == f"https://login.microsoftonline.com/{TENANT}/v2.0"
    assert ok.auth_jwks_url == f"https://login.microsoftonline.com/{TENANT}/discovery/v2.0/keys"
    assert dict(ok.sqlalchemy_url("asyncpg").query) == {"ssl": "require"}
    assert dict(ok.sqlalchemy_url("psycopg").query) == {"sslmode": "require"}


async def test_no_dev_routes_with_entra(settings, tmp_path):
    app = create_app(
        make_settings(
            settings.database_url, tmp_path, auth_mode="entra", entra_service_principal_id=str(uuid4())
        )
    )
    assert not [p for p in app.openapi()["paths"] if "/dev/" in p]
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://x") as client:
        assert_problem(await client.post("/api/v1/dev/token", json={}), 404, "not_found")
        assert_problem(await client.get("/api/v1/dev/jwks"), 404, "not_found")
    await app.state.engine.dispose()
