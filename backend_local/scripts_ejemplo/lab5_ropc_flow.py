"""Ejemplo Lab 5: Resource Owner Password Credentials (ROPC - Deprecated)."""

from __future__ import annotations

import hashlib
import os

import requests

AUTH_URL = "http://127.0.0.1:8000"
RES_URL = "http://127.0.0.1:8001"

CLIENT_ID = "lab-ropc-client"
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
    resp = requests.post(
        f"{AUTH_URL}/token",
        data={
            "grant_type": "password",
            "client_id": CLIENT_ID,
            "username": USERNAME,
            "password": PASSWORD_HASH,
            "scope": "profile:read products:read",
        },
        timeout=5,
    )
    resp.raise_for_status()
    tokens = resp.json()
    print(f"[1] Token ROPC emitido | scope={tokens['scope']}")

    profile = requests.get(
        f"{RES_URL}/api/profile",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
        timeout=5,
    )
    print(f"[2] GET /api/profile -> {profile.status_code}: {profile.json()}")


if __name__ == "__main__":
    main()
