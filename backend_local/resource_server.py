"""Resource Server OAuth 2.0 (http://127.0.0.1:8001)."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

import jwt
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware

import config

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [RESOURCE_SERVER] %(levelname)s: %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("resource_server")

app = FastAPI(
    title="OAuth 2.0 Lab — Resource Server",
    version="1.0.0",
    description="API protegida que valida JWT Bearer tokens y scopes.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=config.CORS_ORIGINS,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

SAMPLE_PRODUCTS = [
    {
        "id": "prod-01",
        "name": "YubiKey 5C NFC",
        "category": "Hardware Security",
        "price_usd": 55.00,
        "stock": 14,
    },
    {
        "id": "prod-02",
        "name": "Guía Práctica OAuth 2.1 & OIDC",
        "category": "Documentación",
        "price_usd": 29.90,
        "stock": 42,
    },
    {
        "id": "prod-03",
        "name": "Licencia Burp Suite Lab",
        "category": "AppSec Tools",
        "price_usd": 120.00,
        "stock": 8,
    },
    {
        "id": "prod-04",
        "name": "Sensor TLS/JWT Auditor",
        "category": "Monitoring",
        "price_usd": 79.50,
        "stock": 5,
    },
]


def _verify_bearer_token(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    if not authorization:
        logger.warning("Solicitud sin header Authorization")
        raise HTTPException(
            status_code=401,
            detail="Falta el header Authorization: Bearer <access_token>",
            headers={"WWW-Authenticate": "Bearer"},
        )

    parts = authorization.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        logger.warning("Header Authorization mal formado")
        raise HTTPException(
            status_code=401,
            detail="Formato inválido. Se espera: Authorization: Bearer <token>",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = parts[1].strip()
    try:
        payload = jwt.decode(
            token,
            config.JWT_SECRET,
            algorithms=[config.JWT_ALGORITHM],
            issuer=config.JWT_ISSUER,
        )
    except jwt.ExpiredSignatureError as exc:
        logger.warning("Token expirado")
        raise HTTPException(
            status_code=401,
            detail="El access_token ha expirado",
            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
        ) from exc
    except jwt.InvalidTokenError as exc:
        logger.warning("Token inválido: %s", exc)
        raise HTTPException(
            status_code=401,
            detail=f"access_token inválido: {exc}",
            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
        ) from exc

    if payload.get("token_type") != "access":
        logger.warning("Se intentó usar un token de tipo '%s' en lugar de 'access'", payload.get("token_type"))
        raise HTTPException(
            status_code=401,
            detail="Solo se aceptan access_token en este endpoint",
            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
        )

    return payload


def _require_scope(required_scope: str):
    def dependency(payload: dict[str, Any] = Depends(_verify_bearer_token)) -> dict[str, Any]:
        token_scopes = str(payload.get("scope", "")).split()
        if required_scope not in token_scopes:
            logger.warning(
                "403 Forbidden | requerido=%s scopes_token=%s",
                required_scope,
                token_scopes,
            )
            raise HTTPException(
                status_code=403,
                detail=f"Scope insuficiente. Se requiere '{required_scope}', token tiene: '{payload.get('scope', '')}'",
            )
        logger.info(
            "Acceso autorizado | sub=%s scope=%s",
            payload.get("sub"),
            required_scope,
        )
        return payload

    return dependency


@app.get("/health")
async def health() -> dict[str, Any]:
    return {"status": "ok", "service": "resource_server", "port": 8001}


@app.get("/api/profile")
async def get_profile(
    payload: dict[str, Any] = Depends(_require_scope("profile:read")),
) -> dict[str, Any]:
    return {
        "username": payload.get("username") or payload.get("sub"),
        "email": payload.get("email", ""),
        "role": config.USER_ROLE,
        "scope": payload.get("scope"),
        "client_id": payload.get("client_id"),
        "authenticated_at": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/api/products")
async def get_products(
    payload: dict[str, Any] = Depends(_require_scope("products:read")),
) -> dict[str, Any]:
    return {
        "products": SAMPLE_PRODUCTS,
        "total": len(SAMPLE_PRODUCTS),
        "scope": payload.get("scope"),
        "client_id": payload.get("client_id"),
    }
