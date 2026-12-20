"""Ejemplo Lab 4: Implicit Flow (Deprecated) con fragmento #access_token=..."""

from __future__ import annotations

import hashlib
import os
import secrets
from urllib.parse import parse_qs, urlparse

import requests

AUTH_URL = "http://127.0.0.1:8000"
RES_URL = "http://127.0.0.1:8001"

CLIENT_ID = "lab-implicit-client"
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
    resp = requests.post(
        f"{AUTH_URL}/authorize",
        data={
            "response_type": "token",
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

    # El token viene en el fragmento (#...) de la URL de redirección
    fragment = urlparse(resp.headers["Location"]).fragment
    frag_data = parse_qs(fragment)
    access_token = frag_data["access_token"][0]
    assert "refresh_token" not in frag_data, "Implicit no debe emitir refresh_token"
    print(f"[1] access_token recibido en fragmento (#): {access_token[:24]}...")

    profile = requests.get(
        f"{RES_URL}/api/profile",
        headers={"Authorization": f"Bearer {access_token}"},
        timeout=5,
    )
    print(f"[2] GET /api/profile -> {profile.status_code}: {profile.json()}")


if __name__ == "__main__":
    main()
