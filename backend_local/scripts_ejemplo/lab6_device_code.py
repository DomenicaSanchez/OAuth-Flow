"""Ejemplo Lab 6: Device Code Flow (RFC 8628)."""

from __future__ import annotations

import hashlib
import os
import time

import requests

AUTH_URL = "http://127.0.0.1:8000"
RES_URL = "http://127.0.0.1:8001"

CLIENT_ID = "lab-device-client"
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
    # 1. Solicitar device_code y user_code
    dc_resp = requests.post(
        f"{AUTH_URL}/device/code",
        data={"client_id": CLIENT_ID, "scope": "profile:read products:read"},
        timeout=5,
    )
    dc_resp.raise_for_status()
    dc = dc_resp.json()
    print(f"[1] user_code={dc['user_code']} | verification_uri={dc['verification_uri']}")

    # 2. Polling antes de aprobar -> authorization_pending
    pend = requests.post(
        f"{AUTH_URL}/token",
        data={
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "client_id": CLIENT_ID,
            "device_code": dc["device_code"],
        },
        timeout=5,
    )
    print(f"[2] Polling previo -> {pend.status_code}: {pend.json()}")

    # 3. Simular autorización del usuario en /device
    auth_dev = requests.post(
        f"{AUTH_URL}/device",
        data={
            "user_code": dc["user_code"],
            "username": USERNAME,
            "password": PASSWORD_HASH,
            "action": "approve",
        },
        timeout=5,
    )
    assert auth_dev.status_code == 200

    # Respetar el intervalo mínimo de polling para evitar slow_down
    time.sleep(dc["interval"] + 0.2)

    # 4. Polling tras aprobar -> 200 OK con tokens
    tok = requests.post(
        f"{AUTH_URL}/token",
        data={
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "client_id": CLIENT_ID,
            "device_code": dc["device_code"],
        },
        timeout=5,
    )
    tok.raise_for_status()
    tokens = tok.json()
    print(f"[3] Tokens obtenidos tras aprobación | scope={tokens['scope']}")

    headers = {"Authorization": f"Bearer {tokens['access_token']}"}
    profile = requests.get(f"{RES_URL}/api/profile", headers=headers, timeout=5).json()
    print("[4] GET /api/profile:", profile)


if __name__ == "__main__":
    main()
