"""Users and their roles. The token decides what a person may do now; this service decides what comes next."""

import base64
import binascii
import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import delete, func, literal, or_, select, tuple_, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app import schemas
from app.audit import record
from app.auth import Principal
from app.db import IdempotencyKey, RoleChangeRow, User
from app.directory import Directory, DirectoryError
from app.errors import ApiError
from app.permissions import Role

IDEMPOTENCY_LIFETIME = timedelta(hours=24)

# After a role change here, tokens issued earlier still carry the old role, and Entra ID may need a few
# minutes to put the new one into fresh tokens. Until then a differing token is out of date, not news.
ROLE_PROPAGATION = timedelta(minutes=5)

# Advisory lock namespaces
_ADMIN_LOCK = 7_301
_SYNC_LOCK = 7_302


class Users:
    def __init__(self, sessions: async_sessionmaker[AsyncSession], directory: Directory) -> None:
        self._sessions = sessions
        self._directory = directory

    # Signing in

    async def sign_in(self, principal: Principal) -> User:
        """GET /me: creates the row the first time and follows role changes made directly in Entra ID."""
        async with self._sessions.begin() as session:
            user = await self._own_row(session, principal)
            token_role = principal.role
            if user.role != token_role and user.role_sync_status == "synced":
                last_change = await session.scalar(
                    select(func.max(RoleChangeRow.changed_at)).where(RoleChangeRow.user_id == user.id)
                )
                if last_change is None or principal.issued_at >= last_change + ROLE_PROPAGATION:
                    _change_role(session, user, token_role, principal, "Changed in Entra ID")
                    record(
                        session,
                        action="user.role_changed",
                        actor=principal,
                        resource_type="user",
                        resource_id=str(user.id),
                        details={"from": user.role, "to": token_role, "origin": "entra"},
                    )
                    user.role = token_role
            user.last_seen_at = datetime.now(UTC)
            await session.flush()
            await session.refresh(user)
            return user

    async def ensure_active(self, principal: Principal) -> None:
        async with self._sessions.begin() as session:
            await self._own_row(session, principal)

    async def refuse_deactivated(self, principal: Principal) -> None:
        async with self._sessions() as session:
            if await session.scalar(select(User.is_active).where(User.id == principal.id)) is False:
                raise _deactivated(principal)

    async def _own_row(self, session: AsyncSession, principal: Principal) -> User:
        user = await session.get(User, principal.id, with_for_update={"key_share": True})
        if user is None:
            email = principal.username or f"{principal.id}@unknown.invalid"
            await self._release_email(session, email, principal)
            created = await session.scalar(
                insert(User)
                .values(
                    id=principal.id,
                    email=email,
                    display_name=principal.name or email,
                    role=principal.role,
                    role_sync_status="synced",
                )
                .on_conflict_do_nothing(index_elements=[User.id])
                .returning(User.id)
            )
            user = await session.get_one(User, principal.id, with_for_update={"key_share": True})
            if created:
                record(
                    session,
                    action="user.created",
                    actor=principal,
                    resource_type="user",
                    resource_id=str(user.id),
                    details={"role": user.role, "origin": "first_sign_in"},
                )
        if not user.is_active:
            raise _deactivated(principal)
        return user

    async def _release_email(self, session: AsyncSession, email: str, principal: Principal) -> None:
        """Entra ID gave this sign-in name to a new account, so the old account's row no longer owns it."""
        previous = await session.scalar(
            select(User)
            .where(func.lower(User.email) == func.lower(email), User.id != principal.id)
            .with_for_update()
        )
        if previous:
            previous.email = f"{previous.id}@replaced.invalid"
            await session.flush()
            record(
                session,
                action="user.email_released",
                actor=principal,
                resource_type="user",
                resource_id=str(previous.id),
                details={"now_used_by": str(principal.id)},
            )

    # Administration

    async def list(
        self, *, role: Role | None, is_active: bool | None, q: str | None, limit: int, cursor: str | None
    ) -> tuple[list[User], str | None]:
        name = func.lower(User.display_name)
        query = select(User, name).order_by(name, User.id).limit(limit + 1)
        if role is not None:
            query = query.where(User.role == role)
        if is_active is not None:
            query = query.where(User.is_active == is_active)
        if q:
            query = query.where(
                or_(User.display_name.icontains(q, autoescape=True), User.email.icontains(q, autoescape=True))
            )
        if cursor:
            after_name, after_id = _decode_cursor(cursor)
            query = query.where(tuple_(name, User.id) > tuple_(literal(after_name), literal(after_id)))
        async with self._sessions() as session:
            rows = (await session.execute(query)).all()
        more = len(rows) > limit
        rows = rows[:limit]
        return [r[0] for r in rows], _encode_cursor(rows[-1][1], rows[-1][0].id) if more else None

    async def get(self, user_id: UUID) -> User:
        async with self._sessions() as session:
            return await _find(session, user_id)

    async def create(self, body: schemas.UserCreate, actor: Principal, key: UUID | None) -> dict[str, Any]:
        canonical = body.model_dump_json(exclude_unset=True)
        digest = hashlib.sha256(canonical.encode()).hexdigest()
        if key and (replay := await self._replay(key, actor, digest)):
            return replay

        try:
            person = await self._directory.find_user(body.email)
        except DirectoryError as exc:
            raise ApiError(
                502, "upstream_error", "Entra ID could not be reached to look up this person"
            ) from exc
        if person is None:
            raise ApiError(404, "not_found", "No single person with this email exists in Entra ID")

        try:
            async with self._sessions.begin() as session:
                if key and not await self._claim_key(session, key, actor, digest):
                    raise _KeyTaken
                user = User(
                    id=person.id,
                    email=body.email,
                    display_name=body.display_name or person.display_name,
                    role=body.role,
                    is_active=True,
                    role_sync_status=self._new_status(),
                    created_by=actor.id,
                )
                session.add(user)
                await session.flush()
                _change_role(session, user, body.role, actor, None, old=None)
                record(
                    session,
                    action="user.created",
                    actor=actor,
                    resource_type="user",
                    resource_id=str(user.id),
                    details={"role": body.role},
                )
                await session.refresh(user)
                response = _as_json(user)
                if key:
                    await self._store_response(session, key, actor, response)
        except _KeyTaken:
            replay = await self._replay(key, actor, digest) if key else None
            if replay is None:
                raise ApiError(503, "unavailable", "Try again") from None
            return replay
        except IntegrityError as exc:
            raise ApiError(409, "already_exists", "This person is already a MediNexus user") from exc

        if self._directory.needs_sync:
            response = _as_json(await self._sync(user.id, actor))
            if key:
                async with self._sessions.begin() as session:
                    await self._store_response(session, key, actor, response)
        return response

    async def update(self, user_id: UUID, body: schemas.UserUpdate, actor: Principal) -> User:
        sent = body.model_fields_set
        sync = False
        async with self._sessions.begin() as session:
            if "is_active" in sent:
                await _lock_admins(session)
            user = await _find(session, user_id, lock=True)
            if "display_name" in sent and body.display_name != user.display_name:
                user.display_name = body.display_name
                record(
                    session,
                    action="user.updated",
                    actor=actor,
                    resource_type="user",
                    resource_id=str(user.id),
                    details={"fields": ["display_name"]},
                )
            changed = "is_active" in sent and body.is_active != user.is_active
            if changed:
                if user_id == actor.id:
                    raise ApiError(409, "cannot_change_own_role", "You cannot deactivate your own account")
                if not body.is_active:
                    await _keep_one_admin(session, user)
                user.is_active = body.is_active
                old, new = (None, user.role) if body.is_active else (user.role, None)
                _change_role(session, user, new, actor, None, old=old)
                record(
                    session,
                    action="user.reactivated" if body.is_active else "user.deactivated",
                    actor=actor,
                    resource_type="user",
                    resource_id=str(user.id),
                )
            # Sending the current value again retries a role update that did not reach Entra ID.
            sync = "is_active" in sent and self._directory.needs_sync
            sync = sync and (changed or user.role_sync_status != "synced")
            if sync:
                user.role_sync_status, user.role_sync_error = "pending", None
            await session.flush()
            await session.refresh(user)
        return await self._sync(user_id, actor) if sync else user

    async def change_role(self, user_id: UUID, body: schemas.RoleChange, actor: Principal) -> User:
        if user_id == actor.id:
            raise ApiError(409, "cannot_change_own_role", "Another administrator must change your role")
        async with self._sessions.begin() as session:
            await _lock_admins(session)
            user = await _find(session, user_id, lock=True)
            if user.role == body.role and user.role_sync_status == "synced":
                return user
            if body.role != Role.reviewer_admin:
                await _keep_one_admin(session, user)
            # The same role again is a retry, and is stored so that older tokens stay out of date.
            _change_role(session, user, body.role, actor, body.reason)
            record(
                session,
                action="user.role_changed",
                actor=actor,
                resource_type="user",
                resource_id=str(user.id),
                details={"from": user.role, "to": body.role},
            )
            user.role = body.role
            user.role_sync_status, user.role_sync_error = self._new_status(), None
            await session.flush()
            await session.refresh(user)
        return await self._sync(user_id, actor) if self._directory.needs_sync else user

    # Entra ID role assignment

    def _new_status(self) -> str:
        return "pending" if self._directory.needs_sync else "synced"

    async def _sync(self, user_id: UUID, actor: Principal) -> User:
        """Makes Entra ID match the row. One at a time per user, always from the newest committed row."""
        async with self._sessions.begin() as session:
            lock = func.pg_advisory_xact_lock(_SYNC_LOCK, func.hashtext(str(user_id)))
            await session.execute(select(lock))
            user = await _find(session, user_id)
            role, active = user.role, user.is_active
            try:
                await self._directory.set_role(user_id, Role(role) if role and active else None)
                status, error = "synced", None
            except DirectoryError as exc:
                status, error = "failed", str(exc)
            # If the row changed meanwhile, that change runs its own sync after this one.
            await session.execute(
                update(User)
                .where(User.id == user_id, User.role.is_not_distinct_from(role), User.is_active == active)
                .values(role_sync_status=status, role_sync_error=error)
                .execution_options(synchronize_session=False)
            )
            if error:
                record(
                    session,
                    action="user.role_sync_failed",
                    actor=actor,
                    resource_type="user",
                    resource_id=str(user_id),
                    outcome="failure",
                    details={"role": role if active else None, "error": error},
                )
            await session.flush()
            await session.refresh(user)
            return user

    # Idempotency

    async def _replay(self, key: UUID, actor: Principal, digest: str) -> dict[str, Any] | None:
        async with self._sessions() as session:
            row = await session.get(IdempotencyKey, (key, str(actor.id), "createUser"))
        if row is None or row.created_at < datetime.now(UTC) - IDEMPOTENCY_LIFETIME:
            return None
        if row.request_sha256 != digest:
            raise ApiError(409, "idempotency_conflict", "This key was used with a different request")
        return row.response_body

    async def _claim_key(self, session: AsyncSession, key: UUID, actor: Principal, digest: str) -> bool:
        """False when a parallel request with this key was first; waits until that request has committed."""
        await purge_idempotency_keys(session, key)
        claimed = await session.scalar(
            insert(IdempotencyKey)
            .values(key=key, actor_id=str(actor.id), operation="createUser", request_sha256=digest)
            .on_conflict_do_nothing()
            .returning(IdempotencyKey.key)
        )
        return claimed is not None

    async def _store_response(
        self, session: AsyncSession, key: UUID, actor: Principal, response: dict[str, Any]
    ) -> None:
        await session.execute(
            update(IdempotencyKey)
            .where(
                IdempotencyKey.key == key,
                IdempotencyKey.actor_id == str(actor.id),
                IdempotencyKey.operation == "createUser",
            )
            .values(response_status=201, response_body=response)
        )


class _KeyTaken(Exception):
    pass


async def purge_idempotency_keys(session: AsyncSession, key: UUID | None = None) -> None:
    query = delete(IdempotencyKey).where(IdempotencyKey.created_at < datetime.now(UTC) - IDEMPOTENCY_LIFETIME)
    await session.execute(query.where(IdempotencyKey.key == key) if key else query)


def _deactivated(principal: Principal) -> ApiError:
    return ApiError(403, "user_deactivated", "Your account is deactivated", actor=principal)


async def _find(session: AsyncSession, user_id: UUID, *, lock: bool = False) -> User:
    user = await session.get(User, user_id, with_for_update={"key_share": True} if lock else None)
    if user is None:
        raise ApiError(404, "not_found", "No such user")
    return user


async def _lock_admins(session: AsyncSession) -> None:
    """Serializes changes that could remove an administrator, so two of them cannot remove each other."""
    await session.execute(select(func.pg_advisory_xact_lock(_ADMIN_LOCK)))


async def _keep_one_admin(session: AsyncSession, user: User) -> None:
    if user.role != Role.reviewer_admin or not user.is_active:
        return
    others = await session.scalar(
        select(func.count())
        .select_from(User)
        .where(User.role == Role.reviewer_admin, User.is_active, User.id != user.id)
    )
    if not others:
        raise ApiError(409, "last_admin", "This is the last active administrator")


_CURRENT: Any = object()


def _change_role(
    session: AsyncSession,
    user: User,
    new: str | None,
    actor: Principal,
    reason: str | None,
    *,
    old: str | None = _CURRENT,
) -> None:
    session.add(
        RoleChangeRow(
            user_id=user.id,
            old_role=user.role if old is _CURRENT else old,
            new_role=new,
            reason=reason,
            changed_by=actor.id,
        )
    )


def _as_json(user: User) -> dict[str, Any]:
    return schemas.User.model_validate(user).model_dump(mode="json")


def _encode_cursor(name: str, user_id: UUID) -> str:
    return base64.urlsafe_b64encode(json.dumps([name, str(user_id)]).encode()).decode()


def _decode_cursor(cursor: str) -> tuple[str, UUID]:
    try:
        name, user_id = json.loads(base64.urlsafe_b64decode(cursor.encode()))
        if not isinstance(name, str) or "\x00" in name:
            raise ValueError
        return name, UUID(user_id)
    except (ValueError, TypeError, AttributeError, binascii.Error) as exc:
        raise ApiError(
            422,
            "validation_error",
            "1 field is invalid",
            errors=[{"field": "cursor", "message": "Not a cursor from this list"}],
        ) from exc
