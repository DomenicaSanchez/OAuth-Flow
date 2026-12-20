# OAuth 2.0 Security Lab (100% Estático / GitHub Pages)

Aplicación web interactiva en español para estudiar y practicar los 6 flujos de **OAuth 2.0** directamente en el navegador, sin necesidad de instalar nada ni desplegar servidores.

## Uso directo (GitHub Pages o local)

1. Sube este repositorio a GitHub y activa **Settings → Pages → Deploy from a branch (`main` / `/(root)`)**.
2. Comparte el enlace de GitHub Pages con tus compañeros, o abre `index.html` con cualquier servidor estático local:
   ```bash
   python3 -m http.server 8080
   ```
3. En la barra **"Configura tu estudiante"**, cada persona ingresa su **correo institucional** y **código único** (se guarda solo en su `localStorage` y calcula `SHA256("DEVSECGR2SW" + email + codigo_unico)` localmente).

## Qué incluye

- **6 Labs interactivos** con diagrama de secuencia, pistas paso a paso (`Pista 1 → Pista 2 → Ver solución`), pistas de depuración/examen, retos de error reales (`401`, `403`, `invalid_grant`, `authorization_pending`, `slow_down`) y resumen **"Qué no olvidar en la prueba"**:
  1. Authorization Code (Confidencial)
  2. Authorization Code + PKCE (`S256` + `POST /refresh`)
  3. Client Credentials (M2M)
  4. Implicit Flow (Deprecated)
  5. Resource Owner Password Credentials (Deprecated)
  6. Device Code (RFC 8628)
- **Simulación real en navegador (`mock_servers.js`)**: firma y verifica JWTs reales `HS256` y `PKCE S256` usando Web Crypto API.
- **Pestaña Herramientas**: Generador PKCE, Calculadora SHA-256, Decodificador JWT, Generador cURL / Python (`requests`) y Referencia rápida.

## Backend FastAPI opcional (`backend_local/`)

Si deseas correr los servidores Python reales localmente en lugar de la simulación en navegador:

```bash
cd backend_local
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn auth_server:app --host 127.0.0.1 --port 8000
# En otra terminal:
uvicorn resource_server:app --host 127.0.0.1 --port 8001
```
