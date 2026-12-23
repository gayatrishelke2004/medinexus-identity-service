from functools import lru_cache
from typing import Literal
from uuid import UUID

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import URL, make_url

DEV_ISSUER = "medinexus-dev"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_ignore_empty=True, extra="ignore")

    # Unset means production, so the development sign-in can never be on by accident.
    environment: Literal["local", "test", "staging", "production"] = "production"
    database_url: str

    auth_mode: Literal["entra", "dev"] = "entra"
    entra_tenant_id: UUID
    entra_audience: str = Field(min_length=1)
    auth_issuer: str = ""
    auth_jwks_url: str = ""
    dev_key_path: str = ".dev/signing-key.pem"

    graph_client_id: str | None = None
    entra_service_principal_id: UUID | None = None

    servicebus_connection: str | None = None
    # AUTH_MODE=dev without Service Bus: base URLs by consumer, "audit=http://localhost:8006,..."
    dev_event_targets: str = ""
    otel_exporter_otlp_endpoint: str | None = None
    log_level: str = "INFO"

    @model_validator(mode="after")
    def _check(self) -> "Settings":
        if self.auth_mode == "dev":
            if self.environment == "production":
                raise ValueError("AUTH_MODE=dev is not allowed when ENVIRONMENT=production")
            self.auth_issuer = self.auth_issuer or DEV_ISSUER
        else:
            tenant = f"https://login.microsoftonline.com/{self.entra_tenant_id}"
            self.auth_issuer = self.auth_issuer or f"{tenant}/v2.0"
            self.auth_jwks_url = self.auth_jwks_url or f"{tenant}/discovery/v2.0/keys"
            if self.entra_service_principal_id is None:
                raise ValueError("ENTRA_SERVICE_PRINCIPAL_ID is required when AUTH_MODE=entra")
        if self.environment == "production" and not self.servicebus_connection:
            raise ValueError("SERVICEBUS_CONNECTION is required when ENVIRONMENT=production")
        return self

    @property
    def local_events(self) -> bool:
        return self.auth_mode == "dev" and not self.servicebus_connection

    def event_target(self, consumer: str) -> str | None:
        for entry in self.dev_event_targets.split(","):
            name, _, url = entry.strip().partition("=")
            if name == consumer and url:
                return url.rstrip("/")
        return None

    def sqlalchemy_url(self, driver: Literal["asyncpg", "psycopg"]) -> URL:
        """DATABASE_URL in the ordinary postgresql:// form, for either driver."""
        url = make_url(self.database_url).set(drivername=f"postgresql+{driver}")
        if driver == "asyncpg" and "sslmode" in url.query:
            sslmode = url.query["sslmode"]
            url = url.difference_update_query(["sslmode"]).update_query_dict({"ssl": sslmode})
        return url


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
