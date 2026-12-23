# MediNexus Identity Service

Users, roles and permissions of MediNexus AI (FR-01 and FR-02). FastAPI, PostgreSQL schema `identity`, port 8001.
Built to contract version 1.0.0; the files it uses are copied into `contracts/`.

## Run it on one machine

Needs Python 3.12 or later, [uv](https://docs.astral.sh/uv/) and PostgreSQL 16. No Azure account.

```bash
docker run -d --name medinexus-db -p 5432:5432 -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=medinexus postgres:16
cp .env.example .env
uv sync
uv run alembic upgrade head
uv run uvicorn --factory app.main:create_app --port 8001
```

Sign in as an administrator, then list users. API documentation is at <http://localhost:8001/docs>.

Linux and macOS:

```bash
TOKEN=$(curl -s localhost:8001/api/v1/dev/token -H 'Content-Type: application/json' -d '{
  "user_id": "0f9a1b77-52c4-4c0a-8a3c-6f1f0e2d3c02", "email": "admin@example.com",
  "display_name": "Local Admin", "role": "reviewer_admin"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
curl -s localhost:8001/api/v1/users -H "Authorization: Bearer $TOKEN"
```

Windows PowerShell (the commands above work there as they are):

```powershell
$body = '{"user_id": "0f9a1b77-52c4-4c0a-8a3c-6f1f0e2d3c02", "email": "admin@example.com", "display_name": "Local Admin", "role": "reviewer_admin"}'
$token = (Invoke-RestMethod -Method Post http://localhost:8001/api/v1/dev/token -ContentType 'application/json' -Body $body).access_token
Invoke-RestMethod http://localhost:8001/api/v1/users -Headers @{ Authorization = "Bearer $token" } | ConvertTo-Json -Depth 5
```

### For the other services

Set `AUTH_MODE=dev`, `AUTH_ISSUER=medinexus-dev`, `AUTH_JWKS_URL=http://localhost:8001/api/v1/dev/jwks` and the same
`ENTRA_TENANT_ID` and `ENTRA_AUDIENCE` as here. A service that calls others also needs its own token, valid for 30 days:

```bash
uv run python -m app.dev_service_token orchestration   # DEV_SERVICE_TOKEN; its azp is dev-orchestration
```

The signing key is created in `.dev/` on first use. Deleting it makes all local tokens invalid.

## Tests

```bash
uv run pytest                 # needs a PostgreSQL server, pg_dump, and the right to create databases
uv run ruff check . && uv run mypy app
```

`TEST_DATABASE_URL` names the server (default `postgresql://postgres:postgres@localhost:5432/postgres`). The tests create
databases named `identity_test_<random>` and drop them again.

**Tested only against stand-ins:** Microsoft Graph (an in-memory imitation), Entra ID tokens (signed by the local key,
same validation code) and Azure Service Bus (a fake publisher). PostgreSQL is real.

## How it behaves

- **The token decides.** Every request is checked against the role in the token. A role changed here is written to the
  database, then to the Entra app role assignment, and applies from the person's next token (up to about an hour).
- **When Entra ID refuses a role change**, the answer is 200 with `role_sync_status: failed`. Sending the same role, or
  the same `is_active`, again retries. The old role is removed before the new one is added, so a failure leaves a person
  with no role rather than too much. A `pending` that stays means the service stopped halfway; retry it the same way.
- **Roles changed directly in Entra ID** are taken over at the next `GET /me`, but only from a token issued at least five
  minutes after the last change made here. Otherwise an older token would undo that change.
- **Deactivated people** are refused by this service at once (403 `user_deactivated`). The other services accept their current token until it
  expires, because they do not ask Identity.
- **Nobody changes their own role or deactivates themselves**, and the last active administrator cannot be removed.
- **Audit:** every change and every 403 is stored in `identity.outbox_events` in the same transaction as the change, and
  sent as `audit.recorded`: to Service Bus, or by HTTP to `DEV_EVENT_TARGETS` when running locally without it.

## With Entra ID

1. The app registration `medinexus-api` needs the scope `access_as_user`, access token version 2, and six app roles whose
   values are the role slugs in `app/permissions.py`.
2. Grant this service's managed identity the Microsoft Graph application permissions `AppRoleAssignment.ReadWrite.All`,
   `Application.Read.All` and `User.Read.All`. The first is powerful: it allows assigning app roles of any application.
3. Assign `reviewer_admin` to the first administrator in the Entra portal. Their first sign-in creates their user here.
4. Set the variables described in `.env.example`, with `AUTH_MODE=entra`.

Assign roles to people directly, not to groups: the service cannot remove a role that comes from a group.

## Layout

| Path | Content |
|---|---|
| `app/users.py` | Sign-in, administration, role synchronization, idempotency |
| `app/auth.py` | Token validation and permission checks |
| `app/directory.py` | Microsoft Graph and its local stand-in |
| `app/audit.py`, `app/outbox.py` | Audit events and their delivery |
| `app/dev_keys.py`, `app/routes/dev.py` | Local sign-in, never in production |
| `migrations/` | Alembic; version 0001 equals `contracts/db/identity.sql` |
