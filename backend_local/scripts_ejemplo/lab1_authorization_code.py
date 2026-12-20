"""Ejemplo Lab 1: Authorization Code (Cliente Confidencial) con requests."""

from __future__ import annotations

import hashlib
import os
import secrets
from urllib.parse import parse_qs, urlparse

import requests

AUTH_URL = "http://127.0.0.1:8000"
RES_URL = "http://127.0.0.1:8001"

CLIENT_ID = "lab-web-client"
CLIENT_SECRET = "lab-web-secret"
REDIRECT_URI = f"{AUTH_URL}/callback"
SCOPE = "profile:read products:read"

EMAIL = os.getenv("OAUTH_USER_EMAIL", "nombre.apellido@epn.edu.ec")
CODIGO_UNICO = os.getenv("OAUTH_USER_CODIGO_UNICO", "202012345")
USERNAME = EMAIL.split("@", 1)[0]
PASSWORD_HASH = hashlib.sha256(
    f"DEVSECGR2SW{EMAIL}{CODIGO_UNICO}".encode("utf-8")
).hexdigest().lower()


def main() -> None:
    requests.post(
        f"{AUTH_URL}/api/students/register",
        json={"email": EMAIL, "password_hash": PASSWORD_HASH},
        timeout=5,
    ).raise_for_status()
    state = secrets.token_urlsafe(12)

    # 1. Simular envío de credenciales al formulario /authorize (sin seguir redirects)
    resp = requests.post(
        f"{AUTH_URL}/authorize",
        data={
            "client_id": CLIENT_ID,
            "redirect_uri": REDIRECT_URI,
            "scope": SCOPE,
            "state": state,
            "username": USERNAME,
            "password": PASSWORD_HASH,
        },
        allow_redirects=False,
        timeout=5,
    )
    assert resp.status_code == 302, f"Login fallido: {resp.status_code}"

    location = resp.headers["Location"]
    qs = parse_qs(urlparse(location).query)
    code = qs["code"][0]
    assert qs["state"][0] == state, "State no coincide (posible CSRF)"
    print(f"[1] Authorization Code obtenido: {code[:16]}...")

    # 2. Intercambiar code por access_token + refresh_token usando client_secret
    tok_resp = requests.post(
        f"{AUTH_URL}/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET,
        },
        timeout=5,
    )
    tok_resp.raise_for_status()
    tokens = tok_resp.json()
    print(f"[2] Access Token emitido (expira en {tokens['expires_in']}s)")
    print(f"    Refresh Token: {tokens['refresh_token'][:24]}...")

    # 3. Consumir Resource Server (:8001)
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}
    profile = requests.get(f"{RES_URL}/api/profile", headers=headers, timeout=5).json()
    products = requests.get(f"{RES_URL}/api/products", headers=headers, timeout=5).json()
    print("[3] GET /api/profile:", profile)
    print(f"[4] GET /api/products: {products['total']} productos recibidos")


if __name__ == "__main__":
    main()
