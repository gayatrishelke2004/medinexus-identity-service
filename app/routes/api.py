from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query, Request
from fastapi.responses import JSONResponse

from app import schemas
from app.auth import Principal, current_user, require
from app.db import User
from app.openapi import CorrelationId, extras, responses
from app.permissions import ROLE_LABELS, Permission, Role, permissions_of
from app.users import Users

router = APIRouter(prefix="/api/v1")

Admin = Annotated[Principal, Depends(require(Permission.users_manage))]


async def _users(request: Request) -> Users:
    return request.app.state.users


UsersService = Annotated[Users, Depends(_users)]
_ADMIN = extras(permission=Permission.users_manage.value)


@router.get(
    "/me",
    operation_id="getMe",
    summary="Current user, role and permissions",
    tags=["me"],
    response_model=schemas.Me,
    responses=responses(),
    openapi_extra=extras(),
)
async def get_me(
    users: UsersService,
    principal: Annotated[Principal, Depends(current_user)],
    x_correlation_id: CorrelationId = None,
) -> dict[str, Any]:
    user = await users.sign_in(principal)
    assert principal.role is not None  # noqa: S101 - current_user returns only users with a role
    return {"user": user, "permissions": permissions_of(principal.role)}


@router.get(
    "/users",
    operation_id="listUsers",
    summary="List users",
    tags=["users"],
    response_model=schemas.UserPage,
    responses=responses(),
    openapi_extra=_ADMIN,
)
async def list_users(
    users: UsersService,
    _: Admin,
    role: Role | None = None,
    is_active: bool | None = None,
    q: Annotated[schemas.SafeStr | None, Query(description="Matches name or email")] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    cursor: str | None = None,
    x_correlation_id: CorrelationId = None,
) -> dict[str, Any]:
    items, next_cursor = await users.list(role=role, is_active=is_active, q=q, limit=limit, cursor=cursor)
    return {"items": items, "next_cursor": next_cursor}


@router.post(
    "/users",
    operation_id="createUser",
    summary="Add a user and assign a role",
    tags=["users"],
    status_code=201,
    response_model=schemas.User,
    responses=responses(404, 409, 502, success=201),
    openapi_extra=_ADMIN,
)
async def create_user(
    users: UsersService,
    admin: Admin,
    body: schemas.UserCreate,
    idempotency_key: Annotated[
        UUID | None, Header(description="Replays the first response for 24 hours.")
    ] = None,
    x_correlation_id: CorrelationId = None,
) -> JSONResponse:
    return JSONResponse(await users.create(body, admin, idempotency_key), status_code=201)


@router.get(
    "/users/{user_id}",
    operation_id="getUser",
    summary="One user",
    tags=["users"],
    response_model=schemas.User,
    responses=responses(404),
    openapi_extra=_ADMIN,
)
async def get_user(
    users: UsersService, _: Admin, user_id: UUID, x_correlation_id: CorrelationId = None
) -> User:
    return await users.get(user_id)


@router.patch(
    "/users/{user_id}",
    operation_id="updateUser",
    summary="Rename, deactivate or reactivate a user",
    tags=["users"],
    response_model=schemas.User,
    responses=responses(404, 409, 502),
    openapi_extra=_ADMIN,
)
async def update_user(
    users: UsersService,
    admin: Admin,
    user_id: UUID,
    body: schemas.UserUpdate,
    x_correlation_id: CorrelationId = None,
) -> User:
    return await users.update(user_id, body, admin)


@router.patch(
    "/users/{user_id}/role",
    operation_id="changeUserRole",
    summary="Change a user's role",
    description="Writes the database, then assigns the matching Entra app role. When Entra ID refuses, the "
    "answer is still 200 with `role_sync_status: failed`; sending the same role again retries.",
    tags=["users"],
    response_model=schemas.User,
    responses=responses(404, 409, 502),
    openapi_extra=_ADMIN,
)
async def change_user_role(
    users: UsersService,
    admin: Admin,
    user_id: UUID,
    body: schemas.RoleChange,
    x_correlation_id: CorrelationId = None,
) -> User:
    return await users.change_role(user_id, body, admin)


@router.get(
    "/roles",
    operation_id="listRoles",
    summary="Roles and their permissions",
    tags=["roles"],
    response_model=schemas.RoleList,
    responses=responses(),
    openapi_extra=_ADMIN,
)
async def list_roles(_: Admin, x_correlation_id: CorrelationId = None) -> dict[str, Any]:
    return {"items": [{"role": r, "label": ROLE_LABELS[r], "permissions": permissions_of(r)} for r in Role]}
