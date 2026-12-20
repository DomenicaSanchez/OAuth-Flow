"""Configuración centralizada para el laboratorio OAuth 2.0."""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from typing import Optional


def compute_user_password_hash(email: str, codigo_unico: str) -> str:
    """Calcula el hash SHA-256 hexadecimal en minúsculas según la fórmula de clase."""
    raw = f"DEVSECGR2SW{email}{codigo_unico}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest().lower()


# Rol por defecto en /api/profile (los datos de usuario son dinámicos por estudiante)
USER_ROLE: str = os.getenv("OAUTH_USER_ROLE", "Estudiante - Seguridad en Desarrollo")

# Configuración de red / despliegue (local por defecto, configurable por env vars)
AUTH_HOST: str = os.getenv("OAUTH_AUTH_HOST", "127.0.0.1")
AUTH_PORT: int = int(os.getenv("OAUTH_AUTH_PORT", "8000"))
RESOURCE_HOST: str = os.getenv("OAUTH_RESOURCE_HOST", "127.0.0.1")
RESOURCE_PORT: int = int(os.getenv("OAUTH_RESOURCE_PORT", "8001"))

AUTH_SERVER_URL: str = os.getenv(
    "OAUTH_AUTH_SERVER_URL", f"http://{AUTH_HOST}:{AUTH_PORT}"
)
RESOURCE_SERVER_URL: str = os.getenv(
    "OAUTH_RESOURCE_SERVER_URL", f"http://{RESOURCE_HOST}:{RESOURCE_PORT}"
)

# Orígenes CORS permitidos (separados por coma, o '*' para red local / nube)
CORS_ORIGINS: list[str] = [
    origin.strip()
    for origin in os.getenv("OAUTH_CORS_ORIGINS", "*").split(",")
    if origin.strip()
]

# Configuración JWT (HS256) y tiempos de vida (en segundos)
JWT_SECRET: str = os.getenv(
    "OAUTH_JWT_SECRET", "devsec-oauth2-lab-hs256-secret-key-epn-2026"
)
JWT_ALGORITHM: str = "HS256"
JWT_ISSUER: str = os.getenv("OAUTH_JWT_ISSUER", AUTH_SERVER_URL)

AUTH_CODE_TTL: int = int(os.getenv("OAUTH_AUTH_CODE_TTL", "300"))  # 5 min (máx. 10 min)
ACCESS_TOKEN_TTL: int = int(os.getenv("OAUTH_ACCESS_TOKEN_TTL", "300"))  # 5 min
REFRESH_TOKEN_TTL: int = int(os.getenv("OAUTH_REFRESH_TOKEN_TTL", "3600"))  # 1 hora
DEVICE_CODE_TTL: int = int(os.getenv("OAUTH_DEVICE_CODE_TTL", "900"))  # 15 min
DEVICE_CODE_INTERVAL: int = int(os.getenv("OAUTH_DEVICE_CODE_INTERVAL", "5"))  # 5 s


@dataclass(frozen=True)
class OAuthClient:
    """Representa un cliente OAuth 2.0 registrado en el Authorization Server."""

    client_id: str
    client_secret: Optional[str]
    client_type: str  # "confidential" | "public"
    name: str
    redirect_uris: tuple[str, ...]
    scopes: tuple[str, ...]
    allowed_grants: tuple[str, ...]


CLIENTS: dict[str, OAuthClient] = {
    "lab-web-client": OAuthClient(
        client_id="lab-web-client",
        client_secret="lab-web-secret",
        client_type="confidential",
        name="Lab 1 — Cliente Web Confidencial",
        redirect_uris=(f"{AUTH_SERVER_URL}/callback",),
        scopes=("profile:read", "products:read"),
        allowed_grants=("authorization_code", "refresh_token"),
    ),
    "lab-pkce-client": OAuthClient(
        client_id="lab-pkce-client",
        client_secret=None,
        client_type="public",
        name="Lab 2 — Cliente Público + PKCE",
        redirect_uris=(f"{AUTH_SERVER_URL}/callback",),
        scopes=("profile:read", "products:read"),
        allowed_grants=("authorization_code", "refresh_token"),
    ),
    "lab-m2m-client": OAuthClient(
        client_id="lab-m2m-client",
        client_secret="lab-m2m-secret",
        client_type="confidential",
        name="Lab 3 — Cliente M2M (Client Credentials)",
        redirect_uris=(),
        scopes=("products:read",),
        allowed_grants=("client_credentials",),
    ),
    "lab-implicit-client": OAuthClient(
        client_id="lab-implicit-client",
        client_secret=None,
        client_type="public",
        name="Lab 4 — Implicit (Deprecated)",
        redirect_uris=(f"{AUTH_SERVER_URL}/callback",),
        scopes=("profile:read", "products:read"),
        allowed_grants=("implicit",),
    ),
    "lab-ropc-client": OAuthClient(
        client_id="lab-ropc-client",
        client_secret=None,
        client_type="public",
        name="Lab 5 — Resource Owner Password (Deprecated)",
        redirect_uris=(),
        scopes=("profile:read", "products:read"),
        allowed_grants=("password", "refresh_token"),
    ),
    "lab-device-client": OAuthClient(
        client_id="lab-device-client",
        client_secret=None,
        client_type="public",
        name="Lab 6 — Device Code (RFC 8628)",
        redirect_uris=(),
        scopes=("profile:read", "products:read"),
        allowed_grants=("urn:ietf:params:oauth:grant-type:device_code", "refresh_token"),
    ),
}
