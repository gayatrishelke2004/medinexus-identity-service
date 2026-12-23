from datetime import UTC, datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    PlainSerializer,
    StringConstraints,
)

from app.permissions import Permission, Role


def _no_nul(value: str) -> str:
    if "\x00" in value:
        raise ValueError("Must not contain a NUL character")  # PostgreSQL cannot store it
    return value


SafeStr = Annotated[str, AfterValidator(_no_nul)]
NameStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1), AfterValidator(_no_nul)]
UtcTime = Annotated[
    datetime,
    PlainSerializer(
        lambda t: t.astimezone(UTC).isoformat().replace("+00:00", "Z"), return_type=str, when_used="json"
    ),
    Field(json_schema_extra={"format": "date-time"}),
]


class FieldError(BaseModel):
    field: str
    message: str


class Problem(BaseModel):
    type: str
    title: str
    status: int
    code: str
    detail: str | None = None
    instance: str | None = None
    correlation_id: UUID
    errors: list[FieldError] = Field(default=[])


class Health(BaseModel):
    status: Literal["ok", "degraded", "unavailable"]
    service: Literal["identity", "document", "knowledge", "orchestration", "workflow", "audit"]
    version: str
    checks: dict[str, Literal["ok", "unavailable"]] = Field(default={})


class User(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    email: str
    display_name: str
    role: Role | None
    is_active: bool
    role_sync_status: Literal["pending", "synced", "failed"]
    last_seen_at: UtcTime | None
    created_at: UtcTime
    updated_at: UtcTime


class Me(BaseModel):
    user: User
    permissions: list[Permission]


class UserPage(BaseModel):
    items: list[User]
    next_cursor: str | None


class _Request(BaseModel):
    model_config = ConfigDict(extra="forbid")


# In the request models a default of None only means "not sent": an explicit null is refused.
_NOT_SENT: Any = None


class UserCreate(_Request):
    email: EmailStr
    role: Role
    display_name: Annotated[SafeStr, StringConstraints(strip_whitespace=True)] = _NOT_SENT


class UserUpdate(_Request):
    display_name: NameStr = _NOT_SENT
    is_active: bool = _NOT_SENT


class RoleChange(_Request):
    role: Role
    reason: Annotated[SafeStr, Field(max_length=500)] = _NOT_SENT


class RoleInfo(BaseModel):
    role: Role
    label: str
    permissions: list[Permission]


class RoleList(BaseModel):
    items: list[RoleInfo]


class DevTokenRequest(_Request):
    user_id: UUID
    email: SafeStr
    display_name: SafeStr
    role: Role


class DevToken(BaseModel):
    access_token: str
    token_type: Literal["Bearer"]
    expires_in: int
