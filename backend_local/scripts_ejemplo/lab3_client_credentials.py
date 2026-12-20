"""Ejemplo Lab 3: Client Credentials (M2M) con requests."""

from __future__ import annotations

import requests

AUTH_URL = "http://127.0.0.1:8000"
RES_URL = "http://127.0.0.1:8001"

CLIENT_ID = "lab-m2m-client"
CLIENT_SECRET = "lab-m2m-secret"


def main() -> None:
    # 1. Solicitar access_token máquina a máquina (sin usuario ni refresh_token)
    tok_resp = requests.post(
        f"{AUTH_URL}/token",
        data={
            "grant_type": "client_credentials",
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET,
            "scope": "products:read",
        },
        timeout=5,
    )
    tok_resp.raise_for_status()
    tokens = tok_resp.json()
    print("[1] Token M2M emitido:", {k: v for k, v in tokens.items() if k != "access_token"})
    assert "refresh_token" not in tokens, "Client Credentials no debe emitir refresh_token"

    # 2. Consumir /api/products (permitido)
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}
    products = requests.get(f"{RES_URL}/api/products", headers=headers, timeout=5)
    print(f"[2] GET /api/products -> {products.status_code}: {products.json()['total']} productos")

    # 3. Intentar /api/profile (debe devolver 403 Forbidden por falta de scope)
    profile = requests.get(f"{RES_URL}/api/profile", headers=headers, timeout=5)
    print(f"[3] GET /api/profile (sin scope) -> {profile.status_code}: {profile.json()}")


if __name__ == "__main__":
    main()
