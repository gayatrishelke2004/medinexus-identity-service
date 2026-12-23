"""The signing key and tokens of AUTH_MODE=dev. Nothing here is used with real Entra ID."""

import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_URL, UUID, uuid4, uuid5

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.config import Settings

KID = "medinexus-dev"
USER_TOKEN_SECONDS = 3600
SERVICE_TOKEN_DAYS = 30
SERVICES = ("identity", "document", "knowledge", "orchestration", "workflow", "audit")


def dev_client_id(caller: str) -> str:
    """The `azp` of local tokens, as conventions.md section 3 fixes it."""
    return f"dev-{caller}"


def load_or_create_key(path: str) -> rsa.RSAPrivateKey:
    file = Path(path)
    if not file.exists():
        file.parent.mkdir(parents=True, exist_ok=True)
        pem = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        temporary = file.with_name(f"{file.name}.{uuid4().hex}")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)  # O_BINARY: Windows only
        with os.fdopen(os.open(temporary, flags, 0o600), "wb") as f:
            f.write(pem)
        try:
            os.link(temporary, file)  # fails if another process created the key first
        except FileExistsError:
            pass
        finally:
            temporary.unlink()
    key = serialization.load_pem_private_key(file.read_bytes(), password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError(f"{path} does not hold an RSA key")
    return key


def jwks(key: rsa.RSAPrivateKey) -> dict[str, Any]:
    public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    public.pop("key_ops", None)
    return {"keys": [public | {"kid": KID, "use": "sig", "alg": "RS256"}]}


def _sign(settings: Settings, key: rsa.RSAPrivateKey, claims: dict[str, Any], life: timedelta) -> str:
    now = datetime.now(UTC)
    base = {
        "iss": settings.auth_issuer,
        "aud": settings.entra_audience,
        "tid": str(settings.entra_tenant_id),
        "iat": now,
        "nbf": now,
        "exp": now + life,
        "ver": "2.0",
    }
    return jwt.encode(base | claims, key, algorithm="RS256", headers={"kid": KID})


def user_token(
    settings: Settings, key: rsa.RSAPrivateKey, *, user_id: UUID, email: str, display_name: str, role: str
) -> str:
    claims = {
        "oid": str(user_id),
        "sub": str(user_id),
        "scp": "access_as_user",
        "roles": [role],
        "azp": dev_client_id("frontend"),
        "name": display_name,
        "preferred_username": email,
    }
    return _sign(settings, key, claims, timedelta(seconds=USER_TOKEN_SECONDS))


def service_token(settings: Settings, key: rsa.RSAPrivateKey, service: str) -> str:
    client_id = dev_client_id(service)
    claims = {
        "oid": str(uuid5(NAMESPACE_URL, f"urn:medinexus:dev:principal:{service}")),
        "sub": client_id,
        "roles": ["Service.Internal"],
        "azp": client_id,
    }
    return _sign(settings, key, claims, timedelta(days=SERVICE_TOKEN_DAYS))
