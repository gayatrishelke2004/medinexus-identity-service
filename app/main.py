import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator

import httpx
from azure.identity.aio import DefaultAzureCredential
from fastapi import FastAPI

from app import __version__, dev_keys, errors, openapi
from app.auth import KeySource, RemoteKeys, StaticKeys, TokenValidator
from app.config import Settings, get_settings
from app.db import make_engine, make_sessionmaker
from app.directory import DevDirectory, Directory, GraphDirectory
from app.outbox import LocalDelivery, ServiceBusPublisher, run_local_relay, run_purge, run_relay
from app.routes import api, dev, health
from app.telemetry import RequestContextMiddleware, configure_logging, configure_tracing
from app.users import Users

log = logging.getLogger(__name__)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level)
    engine = make_engine(settings)
    sessions = make_sessionmaker(engine)
    http = httpx.AsyncClient(timeout=httpx.Timeout(10, connect=2))

    credential: DefaultAzureCredential | None = None
    keys: KeySource
    directory: Directory
    if settings.auth_mode == "dev":
        dev_key = dev_keys.load_or_create_key(settings.dev_key_path)
        keys = StaticKeys(dev_keys.jwks(dev_key))
        directory = DevDirectory()
    else:
        assert settings.entra_service_principal_id is not None  # noqa: S101 - checked by Settings
        credential = DefaultAzureCredential(managed_identity_client_id=settings.graph_client_id)
        keys = RemoteKeys(settings.auth_jwks_url, http)
        directory = GraphDirectory(http, credential, settings.entra_service_principal_id)

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        publisher = None
        tasks = [asyncio.create_task(run_purge(sessions))]
        if settings.servicebus_connection:
            publisher = ServiceBusPublisher(settings.servicebus_connection)
            tasks.append(asyncio.create_task(run_relay(sessions, publisher)))
        elif settings.local_events:
            delivery = LocalDelivery(
                sessions,
                http,
                settings.event_target("audit"),
                lambda: dev_keys.service_token(settings, dev_key, "identity"),
            )
            tasks.append(asyncio.create_task(run_local_relay(delivery)))
        else:
            log.warning("SERVICEBUS_CONNECTION is not set: events stay in identity.outbox_events")
        yield
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        if publisher:
            await publisher.close()
        if credential:
            await credential.close()
        await http.aclose()
        await engine.dispose()

    app = FastAPI(title="MediNexus Identity Service", version=__version__, lifespan=lifespan)
    app.state.settings = settings
    app.state.engine = engine
    app.state.sessions = sessions
    app.state.validator = TokenValidator(settings, keys)
    app.state.users = Users(sessions, directory)

    app.add_middleware(RequestContextMiddleware)
    errors.install(app)
    app.include_router(api.router)
    app.include_router(health.router)
    if settings.auth_mode == "dev":
        app.state.dev_key = dev_key
        app.include_router(dev.router)
        log.warning("AUTH_MODE=dev: anyone who can reach this service can sign in as anyone")
    openapi.install(app)
    configure_tracing(app, engine, settings)
    return app
