"""Tests run against a real PostgreSQL. TEST_DATABASE_URL names a server where databases may be created."""

import os
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from uuid import UUID, uuid4

import httpx
import psycopg
import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from psycopg import sql
from sqlalchemy import text

from app.config import Settings
from app.main import create_app

ROOT = Path(__file__).parent.parent
SERVER = os.environ.get("TEST_DATABASE_URL", "postgresql://postgres:postgres@localhost:5432/postgres")
TENANT = "00000000-0000-4000-8000-000000000001"
AUDIENCE = "00000000-0000-4000-8000-000000000002"
ADMIN = UUID("0f9a1b77-52c4-4c0a-8a3c-6f1f0e2d3c02")


@pytest.fixture(scope="session")
def new_database() -> Iterator:
    """Creates empty databases with random names and drops exactly those at the end."""
    names: list[str] = []

    def create() -> str:
        name = f"identity_test_{uuid4().hex[:12]}"
        with psycopg.connect(SERVER, autocommit=True) as connection:
            connection.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
        names.append(name)
        parts = httpx.URL(SERVER)
        return str(parts.copy_with(path=f"/{name}"))

    yield create
    with psycopg.connect(SERVER, autocommit=True) as connection:
        for name in names:
            connection.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(name)))


def make_settings(database_url: str, tmp: Path, **changes: object) -> Settings:
    values = {
        "environment": "test",
        "database_url": database_url,
        "auth_mode": "dev",
        "entra_tenant_id": TENANT,
        "entra_audience": AUDIENCE,
        "dev_key_path": str(tmp / "key.pem"),
    }
    return Settings(_env_file=None, **(values | changes))


def migrate(settings: Settings) -> None:
    config = Config(str(ROOT / "alembic.ini"))
    config.attributes["url"] = settings.sqlalchemy_url("psycopg")
    command.upgrade(config, "head")


@pytest.fixture(scope="session")
def settings(new_database, tmp_path_factory) -> Settings:
    settings = make_settings(new_database(), tmp_path_factory.mktemp("keys"))
    migrate(settings)
    return settings


@pytest.fixture(scope="session")
async def app(settings: Settings) -> AsyncIterator[FastAPI]:
    # The lifespan is not run, so no background task touches the outbox during a test.
    app = create_app(settings)
    yield app
    await app.state.engine.dispose()


class Api:
    def __init__(self, client: httpx.AsyncClient, app: FastAPI) -> None:
        self.client = client
        self.app = app

    async def token(self, role: str = "reviewer_admin", user_id: UUID = ADMIN, **changes: str) -> str:
        body = {
            "user_id": str(user_id),
            "email": f"{user_id}@example.com",
            "display_name": f"Person {str(user_id)[:4]}",
            "role": role,
        }
        response = await self.client.post("/api/v1/dev/token", json=body | changes)
        assert response.status_code == 200, response.text
        return response.json()["access_token"]

    async def auth(self, role: str = "reviewer_admin", user_id: UUID = ADMIN, **changes: str) -> dict:
        return {"Authorization": f"Bearer {await self.token(role, user_id, **changes)}"}

    async def add(self, email: str, role: str = "clinician", **changes: str) -> dict:
        body = {"email": email, "role": role} | changes
        response = await self.client.post("/api/v1/users", json=body, headers=await self.auth())
        assert response.status_code == 201, response.text
        return response.json()

    async def rows(self, query: str, **params: object) -> list:
        async with self.app.state.engine.connect() as connection:
            return list((await connection.execute(text(query), params)).mappings())

    async def execute(self, query: str, **params: object) -> None:
        async with self.app.state.engine.begin() as connection:
            await connection.execute(text(query), params)

    async def events(self) -> list[dict]:
        rows = await self.rows(
            "SELECT payload FROM identity.outbox_events ORDER BY created_at, payload->>'time'"
        )
        return [r["payload"] for r in rows]

    async def actions(self) -> list[str]:
        return [e["data"]["action"] for e in await self.events()]


def client_for(app: FastAPI) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://identity")


@pytest.fixture
async def api(app: FastAPI) -> AsyncIterator[Api]:
    async with client_for(app) as client:
        api = Api(client, app)
        await api.execute(
            "TRUNCATE identity.users, identity.role_changes, identity.outbox_events, identity.idempotency_keys"
        )
        yield api


def assert_problem(response: httpx.Response, status: int, code: str) -> dict:
    assert response.status_code == status, response.text
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert (body["code"], body["status"], body["type"]) == (code, status, f"urn:medinexus:problem:{code}")
    assert body["correlation_id"] == response.headers["X-Correlation-ID"]
    return body
