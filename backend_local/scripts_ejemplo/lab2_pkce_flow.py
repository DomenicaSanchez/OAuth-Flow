"""Ejemplo Lab 2: Authorization Code + PKCE (S256) + POST /refresh."""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
from urllib.parse import parse_qs, urlparse

import requests

AUTH_URL = "http://127.0.0.1:8000"
RES_URL = "http://127.0.0.1:8001"

CLIENT_ID = "lab-pkce-client"
REDIRECT_URI = f"{AUTH_URL}/callback"
SCOPE = "profile:read products:read"

EMAIL = os.getenv("OAUTH_USER_EMAIL", "nombre.apellido@epn.edu.ec")
CODIGO_UNICO = os.getenv("OAUTH_USER_CODIGO_UNICO", "202012345")
USERNAME = EMAIL.split("@", 1)[0]
PASSWORD_HASH = hashlib.sha256(
    f"DEVSECGR2SW{EMAIL}{CODIGO_UNICO}".encode("utf-8")
).hexdigest().lower()


def generate_pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)[:64]
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return verifier, challenge


def main() -> None:
    requests.post(
        f"{AUTH_URL}/api/students/register",
        json={"email": EMAIL, "password_hash": PASSWORD_HASH},
        timeout=5,
    ).raise_for_status()
    code_verifier, code_challenge = generate_pkce_pair()
    state = secrets.token_urlsafe(12)
    print(f"[1] PKCE generado | challenge={code_challenge[:20]}...")

    # 2. Autorización con code_challenge (S256)
    resp = requests.post(
        f"{AUTH_URL}/authorize",
        data={
            "client_id": CLIENT_ID,
            "redirect_uri": REDIRECT_URI,
            "scope": SCOPE,
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "username": USERNAME,
            "password": PASSWORD_HASH,
        },
        allow_redirects=False,
        timeout=5,
    )
    assert resp.status_code == 302, f"Login fallido: {resp.status_code}"

    qs = parse_qs(urlparse(resp.headers["Location"]).query)
    code = qs["code"][0]
    assert qs["state"][0] == state
    print(f"[2] Authorization Code obtenido: {code[:16]}...")

    # 3. Canje en POST /token enviando code_verifier (sin client_secret)
    tok_resp = requests.post(
        f"{AUTH_URL}/token",
        data={
            "grant_type": "authorization_code",
            "client_id": CLIENT_ID,
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": code_verifier,
        },
        timeout=5,
    )
    tok_resp.raise_for_status()
    tokens = tok_resp.json()
    print(f"[3] Tokens iniciales emitidos | scope={tokens['scope']}")

    # 4. Probar renovación con POST /refresh
    ref_resp = requests.post(
        f"{AUTH_URL}/refresh",
        json={"refresh_token": tokens["refresh_token"]},
        timeout=5,
    )
    ref_resp.raise_for_status()
    refreshed = ref_resp.json()
    print("[4] POST /refresh exitoso (nuevo access_token y refresh_token rotado)")

    # 5. Consumir Resource Server (:8001) con el nuevo access_token
    headers = {"Authorization": f"Bearer {refreshed['access_token']}"}
    profile = requests.get(f"{RES_URL}/api/profile", headers=headers, timeout=5).json()
    products = requests.get(f"{RES_URL}/api/products", headers=headers, timeout=5).json()
    print("[5] GET /api/profile:", profile)
    print(f"[6] GET /api/products: {products['total']} productos recibidos")


if __name__ == "__main__":
    main()
