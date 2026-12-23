"""Publishes stored events: to Service Bus, or over HTTP for local work without it (conventions.md section 3).

At least once in both modes: a crash after sending sends the event again.
"""

import asyncio
import json
import logging
import random
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Protocol
from uuid import UUID

import httpx
from azure.identity.aio import DefaultAzureCredential
from azure.servicebus import ServiceBusMessage
from azure.servicebus.aio import ServiceBusClient, ServiceBusSender
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db import OutboxEvent
from app.users import purge_idempotency_keys

log = logging.getLogger(__name__)

IDLE_SECONDS = 2
MAX_BACKOFF_SECONDS = 60
SEND_TIMEOUT_SECONDS = 10


class Publisher(Protocol):
    async def send(self, topic: str, event: dict[str, Any]) -> None: ...

    async def close(self) -> None: ...


def to_message(event: dict[str, Any]) -> ServiceBusMessage:
    return ServiceBusMessage(
        json.dumps(event, ensure_ascii=False).encode(),
        content_type="application/cloudevents+json",
        message_id=event["id"],
        correlation_id=event["correlationid"],
        subject=event["type"],
    )


class ServiceBusPublisher:
    def __init__(self, connection: str) -> None:
        """`connection` is a connection string, or a namespace host name to use the managed identity."""
        self._credential: DefaultAzureCredential | None = None
        if "Endpoint=" in connection:
            self._client = ServiceBusClient.from_connection_string(connection)
        else:
            self._credential = DefaultAzureCredential()
            self._client = ServiceBusClient(connection, self._credential)
        self._senders: dict[str, ServiceBusSender] = {}

    async def send(self, topic: str, event: dict[str, Any]) -> None:
        sender = self._senders.get(topic)
        if sender is None:
            sender = self._senders[topic] = self._client.get_topic_sender(topic)
        await sender.send_messages(to_message(event), timeout=SEND_TIMEOUT_SECONDS)

    async def close(self) -> None:
        await self._client.close()
        if self._credential:
            await self._credential.close()


async def publish_batch(sessions: async_sessionmaker[AsyncSession], publisher: Publisher) -> tuple[int, bool]:
    """Sends up to 50 events. Returns how many were sent and whether all went well."""
    sent = 0
    async with sessions.begin() as session:
        events = await session.scalars(
            select(OutboxEvent)
            .where(OutboxEvent.published_at.is_(None))
            .order_by(OutboxEvent.attempts, OutboxEvent.created_at)  # one bad event cannot hold up the rest
            .limit(50)
            .with_for_update(skip_locked=True)
        )
        for event in events:
            event.attempts += 1
            try:
                await publisher.send(event.type, event.payload)
            except Exception as exc:
                log.warning("event %s not sent, attempt %d: %s", event.id, event.attempts, type(exc).__name__)
                return sent, False
            event.published_at = datetime.now(UTC)
            sent += 1
    return sent, True


class LocalDelivery:
    """Posts events to the Audit service. After 5 attempts, or a refusal, an event stays unpublished."""

    MAX_ATTEMPTS = 5

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        client: httpx.AsyncClient,
        audit_url: str | None,
        token: Callable[[], str],
    ) -> None:
        self._sessions = sessions
        self._client = client
        self._audit_url = audit_url
        self._token = token
        self._not_before: dict[UUID, float] = {}

    async def start(self) -> None:
        if self._audit_url is None:
            log.warning("DEV_EVENT_TARGETS has no audit entry: events for Audit are skipped")
        async with self._sessions.begin() as session:
            await session.execute(
                update(OutboxEvent).where(OutboxEvent.published_at.is_(None)).values(attempts=0)
            )

    async def deliver(self) -> int:
        """Tries every event that is due, and returns how many were delivered."""
        now = asyncio.get_running_loop().time()
        self._not_before = {i: t for i, t in self._not_before.items() if t > now}
        sent = 0
        async with self._sessions.begin() as session:
            events = await session.scalars(
                select(OutboxEvent)
                .where(
                    OutboxEvent.published_at.is_(None),
                    OutboxEvent.attempts < self.MAX_ATTEMPTS,
                    OutboxEvent.id.not_in(list(self._not_before)),
                )
                .order_by(OutboxEvent.created_at)
                .limit(50)
                .with_for_update(skip_locked=True)
            )
            for event in events:
                result = await self._post(event.payload)
                if result in (None, 202):
                    event.published_at = datetime.now(UTC)
                    sent += 1
                    continue
                event.attempts = self.MAX_ATTEMPTS if result in (403, 422) else event.attempts + 1
                if event.attempts >= self.MAX_ATTEMPTS:
                    log.error("event %s given up, last result: %s", event.id, result)
                else:
                    self._not_before[event.id] = now + 2 ** (event.attempts - 1)
        return sent

    async def _post(self, payload: dict[str, Any]) -> int | str | None:
        if self._audit_url is None:
            return None
        try:
            response = await self._client.post(
                f"{self._audit_url}/api/v1/dev/events",
                content=json.dumps(payload, ensure_ascii=False).encode(),
                headers={
                    "Content-Type": "application/cloudevents+json",
                    "Authorization": f"Bearer {self._token()}",
                    "X-Correlation-ID": payload["correlationid"],
                },
            )
            return response.status_code
        except httpx.HTTPError as exc:
            return type(exc).__name__


async def run_local_relay(delivery: LocalDelivery) -> None:
    started = False
    while True:
        try:
            if not started:
                await delivery.start()
                started = True
            await delivery.deliver()
        except Exception:
            log.exception("local event delivery failed")
        await asyncio.sleep(1)


async def run_relay(sessions: async_sessionmaker[AsyncSession], publisher: Publisher) -> None:
    delay: float = IDLE_SECONDS
    while True:
        try:
            sent, ok = await publish_batch(sessions, publisher)
        except Exception:
            log.exception("outbox relay failed")
            sent, ok = 0, False
        if ok:
            delay = 0 if sent else IDLE_SECONDS
        else:
            delay = min(max(delay, IDLE_SECONDS) * 2, MAX_BACKOFF_SECONDS)
        await asyncio.sleep(delay * random.uniform(0.8, 1.2))  # noqa: S311


async def run_purge(sessions: async_sessionmaker[AsyncSession]) -> None:
    """Deletes idempotency keys older than 24 hours, once an hour."""
    while True:
        try:
            async with sessions.begin() as session:
                await purge_idempotency_keys(session)
        except Exception as exc:
            log.warning("could not purge idempotency keys: %s", type(exc).__name__)
        await asyncio.sleep(3600)
