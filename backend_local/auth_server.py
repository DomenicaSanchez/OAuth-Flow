"""Authorization Server OAuth 2.0 (http://127.0.0.1:8000)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import logging
import secrets
import time
import uuid
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlencode

import jwt
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

import config

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [AUTH_SERVER] %(levelname)s: %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("auth_server")

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"

app = FastAPI(
    title="OAuth 2.0 Lab — Authorization Server",
    version="1.0.0",
    description="Servidor de autorización OAuth 2.0 para prácticas de seguridad.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=config.CORS_ORIGINS,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

# Almacenes en memoria (solo para laboratorio local)
STUDENTS: dict[str, dict[str, str]] = {}
AUTH_CODES: dict[str, dict[str, Any]] = {}
REFRESH_TOKENS: dict[str, dict[str, Any]] = {}
DEVICE_CODES: dict[str, dict[str, Any]] = {}


def _authenticate_student(identifier: str, submitted_password: str) -> Optional[dict[str, str]]:
    """Valida credenciales contra el diccionario en memoria de estudiantes registrados."""
    ident = identifier.strip().lower()
    pwd = submitted_password.strip().lower()
    if not ident or not pwd:
        return None
    student = STUDENTS.get(ident)
    if not student:
        student = next(
            (s for s in STUDENTS.values() if s["email"].lower() == ident),
            None,
        )
    if not student:
        return None
    if not hmac.compare_digest(pwd, student["password_hash"]):
        return None
    return {
        "sub": student["username"],
        "username": student["username"],
        "email": student["email"],
    }


def _base64url_nopad(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _compute_s256_challenge(code_verifier: str) -> str:
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return _base64url_nopad(digest)


def _oauth_error(
    status_code: int, error: str, description: str
) -> JSONResponse:
    logger.warning("Error OAuth (%s): %s - %s", status_code, error, description)
    return JSONResponse(
        status_code=status_code,
        content={"error": error, "error_description": description},
    )


def _issue_jwt(
    *,
    sub: str,
    client_id: str,
    scope: str,
    token_type: str,
    ttl: int,
    username: Optional[str] = None,
    email: Optional[str] = None,
    jti: Optional[str] = None,
) -> tuple[str, str, int]:
    now = int(time.time())
    token_jti = jti or str(uuid.uuid4())
    payload: dict[str, Any] = {
        "iss": config.JWT_ISSUER,
        "sub": sub,
        "client_id": client_id,
        "scope": scope,
        "token_type": token_type,
        "iat": now,
        "exp": now + ttl,
        "jti": token_jti,
    }
    if username:
        payload["username"] = username
    if email:
        payload["email"] = email

    token = jwt.encode(payload, config.JWT_SECRET, algorithm=config.JWT_ALGORITHM)
    return token, token_jti, ttl


def _extract_basic_credentials(request: Request) -> tuple[Optional[str], Optional[str]]:
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Basic "):
        return None, None
    try:
        decoded = base64.b64decode(auth_header[6:].strip()).decode("utf-8")
        if ":" not in decoded:
            return None, None
        cid, csec = decoded.split(":", 1)
        return cid, csec
    except Exception:
        return None, None


async def _parse_request_params(request: Request) -> dict[str, str]:
    """Acepta application/x-www-form-urlencoded o application/json."""
    content_type = request.headers.get("content-type", "").lower()
    if "application/json" in content_type:
        try:
            body = await request.json()
            if isinstance(body, dict):
                return {str(k): str(v) for k, v in body.items() if v is not None}
        except Exception:
            return {}
    form = await request.form()
    return {str(k): str(v) for k, v in form.items()}


def _validate_scopes(requested: str, allowed: tuple[str, ...]) -> list[str]:
    if not requested.strip():
        return list(allowed)
    req_list = [s for s in requested.split() if s]
    invalid = [s for s in req_list if s not in allowed]
    if invalid:
        raise ValueError(f"Scopes no permitidos para este cliente: {', '.join(invalid)}")
    return req_list


def _issue_user_token_pair(
    client_id: str, scope: str, user: dict[str, str]
) -> dict[str, Any]:
    """Emite access_token + refresh_token JWT y registra el refresh_jti."""
    access_token, _, expires_in = _issue_jwt(
        sub=user["sub"],
        client_id=client_id,
        scope=scope,
        token_type="access",
        ttl=config.ACCESS_TOKEN_TTL,
        username=user["username"],
        email=user["email"],
    )
    refresh_jti = str(uuid.uuid4())
    refresh_token, _, _ = _issue_jwt(
        sub=user["sub"],
        client_id=client_id,
        scope=scope,
        token_type="refresh",
        ttl=config.REFRESH_TOKEN_TTL,
        username=user["username"],
        email=user["email"],
        jti=refresh_jti,
    )
    REFRESH_TOKENS[refresh_jti] = {
        "client_id": client_id,
        "scope": scope,
        "user": user,
        "revoked": False,
    }
    return {
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": expires_in,
        "scope": scope,
        "refresh_token": refresh_token,
    }


def _generate_user_code() -> str:
    """Genera un user_code corto y legible con buena entropía (ej. ABCD-1234)."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    chars = "".join(secrets.choice(alphabet) for _ in range(8))
    return f"{chars[:4]}-{chars[4:]}"


def _render_login_page(
    *,
    client_id: str,
    client_name: str,
    redirect_uri: str,
    scope: str,
    state: str,
    response_type: str = "code",
    code_challenge: str = "",
    code_challenge_method: str = "",
    login_hint: str = "",
    error_message: str = "",
) -> str:
    if response_type == "token":
        pkce_badge = '<span class="badge" style="background:rgba(239,68,68,0.15);color:#fca5a5;border:1px solid #ef4444;">Implicit Flow (DEPRECATED)</span>'
    elif code_challenge:
        pkce_badge = f'<span class="badge badge-pkce">PKCE S256 activo: {html.escape(code_challenge[:16])}...</span>'
    else:
        pkce_badge = '<span class="badge badge-std">Flujo Authorization Code estándar</span>'
    error_html = (
        f'<div class="alert-error">{html.escape(error_message)}</div>'
        if error_message
        else ""
    )
    return f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Autorizar Acceso — OAuth 2.0 Auth Server</title>
  <style>
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0; font-family: system-ui, -apple-system, sans-serif;
      background: #0f172a; color: #e2e8f0;
      display: flex; align-items: center; justify-content: center; min-height: 100vh; padding: 1rem;
    }}
    .card {{
      width: 100%; max-width: 440px; background: #1e293b; border: 1px solid #334155;
      border-radius: 12px; padding: 1.75rem; box-shadow: 0 20px 40px rgba(0,0,0,0.45);
    }}
    h1 {{ margin: 0 0 0.35rem; font-size: 1.25rem; color: #f8fafc; }}
    .sub {{ color: #94a3b8; font-size: 0.875rem; margin-bottom: 1rem; }}
    .meta {{
      background: #0f172a; border: 1px solid #334155; border-radius: 8px;
      padding: 0.75rem; font-size: 0.82rem; margin-bottom: 1rem; line-height: 1.5;
    }}
    .badge {{
      display: inline-block; padding: 0.2rem 0.5rem; border-radius: 999px;
      font-size: 0.75rem; font-weight: 600; margin-bottom: 0.5rem;
    }}
    .badge-pkce {{ background: rgba(16, 185, 129, 0.15); color: #34d399; border: 1px solid #059669; }}
    .badge-std {{ background: rgba(59, 130, 246, 0.15); color: #60a5fa; border: 1px solid #2563eb; }}
    label {{ display: block; font-size: 0.85rem; margin-bottom: 0.35rem; color: #cbd5e1; }}
    input[type="text"], input[type="password"] {{
      width: 100%; padding: 0.6rem 0.75rem; border-radius: 8px; border: 1px solid #475569;
      background: #0f172a; color: #f8fafc; font-size: 0.9rem; margin-bottom: 0.9rem;
    }}
    .hint {{
      font-size: 0.76rem; color: #94a3b8; margin: -0.5rem 0 1rem;
      background: rgba(59,130,246,0.08); padding: 0.5rem; border-radius: 6px;
    }}
    button {{
      width: 100%; padding: 0.7rem; border: 0; border-radius: 8px; cursor: pointer;
      background: #2563eb; color: #fff; font-weight: 600; font-size: 0.95rem;
    }}
    button:hover {{ background: #1d4ed8; }}
    .alert-error {{
      background: rgba(239, 68, 68, 0.15); border: 1px solid #ef4444; color: #fca5a5;
      padding: 0.65rem; border-radius: 8px; font-size: 0.85rem; margin-bottom: 1rem;
    }}
    code {{ color: #93c5fd; font-family: monospace; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>Authorization Server (:8000)</h1>
    <p class="sub">Inicia sesión para autorizar al cliente OAuth 2.0</p>
    {pkce_badge}
    <div class="meta">
      <div><strong>Cliente:</strong> {html.escape(client_name)} (<code>{html.escape(client_id)}</code>)</div>
      <div><strong>Scopes solicitados:</strong> <code>{html.escape(scope)}</code></div>
      <div><strong>Redirect URI:</strong> <code>{html.escape(redirect_uri)}</code></div>
      <div><strong>State:</strong> <code>{html.escape(state)}</code></div>
    </div>
    {error_html}
    <form method="post" action="/authorize">
      <input type="hidden" name="response_type" value="{html.escape(response_type)}" />
      <input type="hidden" name="client_id" value="{html.escape(client_id)}" />
      <input type="hidden" name="redirect_uri" value="{html.escape(redirect_uri)}" />
      <input type="hidden" name="scope" value="{html.escape(scope)}" />
      <input type="hidden" name="state" value="{html.escape(state)}" />
      <input type="hidden" name="code_challenge" value="{html.escape(code_challenge)}" />
      <input type="hidden" name="code_challenge_method" value="{html.escape(code_challenge_method)}" />

      <label for="username">Usuario o Email</label>
      <input id="username" name="username" type="text" value="{html.escape(login_hint)}" placeholder="nombre.apellido o correo@epn.edu.ec" required />

      <label for="password">Contraseña (SHA-256 hex minúsculas)</label>
      <input id="password" name="password" type="password" placeholder="Hash SHA-256 de DEVSECGR2SW + email + codigo_unico" required />
      <div class="hint">
        Fórmula de clase: <code>SHA256("DEVSECGR2SW" + email + codigo_unico)</code>.
        Configura tu estudiante arriba o usa la pestaña <strong>Herramientas</strong>.
      </div>

      <button type="submit">Autorizar y Generar Code</button>
    </form>
  </div>
</body>
</html>"""


@app.get("/", response_class=HTMLResponse)
async def serve_index() -> HTMLResponse:
    index_path = STATIC_DIR / "index.html"
    if not index_path.exists():
        return HTMLResponse("<h1>Interfaz no encontrada</h1>", status_code=404)
    return HTMLResponse(index_path.read_text(encoding="utf-8"))


@app.get("/health")
async def health() -> dict[str, Any]:
    return {"status": "ok", "service": "auth_server", "port": 8000}


@app.post("/api/students/register")
async def register_student(request: Request) -> JSONResponse:
    """Registra dinámicamente un estudiante en memoria sin almacenar ni loguear su codigo_unico."""
    try:
        body = await request.json()
    except Exception:
        return JSONResponse(status_code=400, content={"detail": "JSON inválido"})

    email = str(body.get("email", "")).strip().lower()
    password_hash = str(body.get("password_hash", "")).strip().lower()
    codigo_unico = str(body.get("codigo_unico", "")).strip()

    if "@" not in email or not email.split("@", 1)[0]:
        return JSONResponse(status_code=400, content={"detail": "Correo institucional inválido"})

    if not password_hash and codigo_unico:
        password_hash = config.compute_user_password_hash(email, codigo_unico)

    if len(password_hash) != 64 or any(c not in "0123456789abcdef" for c in password_hash):
        return JSONResponse(
            status_code=400,
            content={"detail": "password_hash debe ser un SHA-256 hexadecimal de 64 caracteres"},
        )

    username = email.split("@", 1)[0]
    STUDENTS[username] = {
        "username": username,
        "email": email,
        "password_hash": password_hash,
    }
    logger.info("Estudiante registrado en sesión | username=%s email=%s", username, email)
    return JSONResponse(
        status_code=200,
        content={"registered": True, "username": username, "email": email},
    )


@app.get("/api/lab-config")
async def lab_config() -> dict[str, Any]:
    """Devuelve metadatos públicos del laboratorio para inicializar la UI."""
    return {
        "auth_server_url": config.AUTH_SERVER_URL,
        "resource_server_url": config.RESOURCE_SERVER_URL,
        "clients": {
            cid: {
                "client_id": c.client_id,
                "client_type": c.client_type,
                "name": c.name,
                "redirect_uris": list(c.redirect_uris),
                "scopes": list(c.scopes),
                "allowed_grants": list(c.allowed_grants),
            }
            for cid, c in config.CLIENTS.items()
        },
        "ttls": {
            "auth_code": config.AUTH_CODE_TTL,
            "access_token": config.ACCESS_TOKEN_TTL,
            "refresh_token": config.REFRESH_TOKEN_TTL,
        },
    }


@app.get("/authorize", response_class=HTMLResponse)
async def authorize_get(
    response_type: str = Query(...),
    client_id: str = Query(...),
    redirect_uri: str = Query(...),
    scope: str = Query("profile:read products:read"),
    state: str = Query(""),
    code_challenge: str = Query(""),
    code_challenge_method: str = Query(""),
    login_hint: str = Query(""),
) -> HTMLResponse:
    logger.info(
        "GET /authorize | client_id=%s response_type=%s scope=%s state=%s code_challenge=%s method=%s",
        client_id,
        response_type,
        scope,
        state,
        f"{code_challenge[:12]}..." if code_challenge else "N/A",
        code_challenge_method or "N/A",
    )

    if response_type not in ("code", "token"):
        raise HTTPException(status_code=400, detail="response_type debe ser 'code' o 'token'")

    client = config.CLIENTS.get(client_id)
    if response_type == "code":
        if not client or "authorization_code" not in client.allowed_grants:
            raise HTTPException(status_code=400, detail="client_id inválido o no autorizado para authorization_code")
    else:
        if not client or "implicit" not in client.allowed_grants:
            raise HTTPException(status_code=400, detail="client_id inválido o no autorizado para flujo Implicit")

    if redirect_uri not in client.redirect_uris:
        raise HTTPException(status_code=400, detail="redirect_uri no registrado para este cliente")

    try:
        validated_scopes = _validate_scopes(scope, client.scopes)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if response_type == "code" and client.client_type == "public" and not code_challenge:
        raise HTTPException(
            status_code=400,
            detail="El cliente público PKCE requiere code_challenge",
        )

    if code_challenge and code_challenge_method != "S256":
        raise HTTPException(
            status_code=400,
            detail="Solo se admite code_challenge_method=S256 (nunca 'plain')",
        )

    return HTMLResponse(
        _render_login_page(
            client_id=client_id,
            client_name=client.name,
            redirect_uri=redirect_uri,
            scope=" ".join(validated_scopes),
            state=state,
            response_type=response_type,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            login_hint=login_hint,
        )
    )


@app.post("/authorize")
async def authorize_post(request: Request):
    form = await request.form()
    response_type = str(form.get("response_type", "code"))
    client_id = str(form.get("client_id", ""))
    redirect_uri = str(form.get("redirect_uri", ""))
    scope = str(form.get("scope", ""))
    state = str(form.get("state", ""))
    code_challenge = str(form.get("code_challenge", ""))
    code_challenge_method = str(form.get("code_challenge_method", ""))
    username = str(form.get("username", "")).strip()
    password = str(form.get("password", "")).strip().lower()

    client = config.CLIENTS.get(client_id)
    if not client or redirect_uri not in client.redirect_uris:
        raise HTTPException(status_code=400, detail="Solicitud de autorización inválida")

    student = _authenticate_student(username, password)

    if not student:
        logger.warning("Intento de login fallido para usuario='%s'", username)
        return HTMLResponse(
            _render_login_page(
                client_id=client_id,
                client_name=client.name,
                redirect_uri=redirect_uri,
                scope=scope,
                state=state,
                response_type=response_type,
                code_challenge=code_challenge,
                code_challenge_method=code_challenge_method,
                login_hint=username,
                error_message="Credenciales inválidas. Registra tu estudiante en el panel superior y verifica el hash SHA-256.",
            ),
            status_code=401,
        )

    if response_type == "token":
        access_token, _, expires_in = _issue_jwt(
            sub=student["sub"],
            client_id=client_id,
            scope=scope,
            token_type="access",
            ttl=config.ACCESS_TOKEN_TTL,
            username=student["username"],
            email=student["email"],
        )
        logger.warning(
            "ADVERTENCIA DE SEGURIDAD (Implicit Deprecated): access_token emitido y expuesto en el fragmento de URL (#access_token=...) | client_id=%s",
            client_id,
        )
        frag_params = {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": str(expires_in),
            "scope": scope,
        }
        if state:
            frag_params["state"] = state
        return RedirectResponse(url=f"{redirect_uri}#{urlencode(frag_params)}", status_code=302)

    code = secrets.token_urlsafe(32)
    expires_at = time.time() + min(config.AUTH_CODE_TTL, 600)
    AUTH_CODES[code] = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": scope,
        "user": student,
        "code_challenge": code_challenge or None,
        "code_challenge_method": code_challenge_method or None,
        "expires_at": expires_at,
        "used": False,
    }

    logger.info(
        "Authorization Code emitido | code=%s... client_id=%s pkce=%s exp_seg=%s",
        code[:10],
        client_id,
        bool(code_challenge),
        min(config.AUTH_CODE_TTL, 600),
    )

    params = {"code": code}
    if state:
        params["state"] = state
    target_url = f"{redirect_uri}?{urlencode(params)}"
    return RedirectResponse(url=target_url, status_code=302)


@app.get("/callback", response_class=HTMLResponse)
async def oauth_callback(
    code: str = Query(""),
    state: str = Query(""),
    error: str = Query(""),
    error_description: str = Query(""),
) -> HTMLResponse:
    """Callback local para capturar code y state y enviarlos a la UI vía postMessage."""
    safe_code = html.escape(code)
    safe_state = html.escape(state)
    safe_err = html.escape(error_description or error)

    return HTMLResponse(f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8" />
  <title>Callback OAuth 2.0</title>
  <style>
    body {{
      font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0;
      display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 1rem;
    }}
    .box {{
      max-width: 560px; width: 100%; background: #1e293b; border: 1px solid #334155;
      border-radius: 12px; padding: 1.5rem;
    }}
    h2 {{ margin-top: 0; color: #34d399; }}
    .err {{ color: #f87171; }}
    pre {{
      background: #0f172a; padding: 0.75rem; border-radius: 8px; overflow-x: auto;
      border: 1px solid #334155; color: #93c5fd;
    }}
    button, a {{
      display: inline-block; margin-top: 0.75rem; padding: 0.55rem 1rem; border-radius: 8px;
      background: #2563eb; color: #fff; text-decoration: none; border: 0; cursor: pointer; font-size: 0.9rem;
    }}
  </style>
</head>
<body>
  <div class="box">
    {"<h2 class='err'>Error en autorización</h2><p>" + safe_err + "</p>" if error else "<h2>Authorization Code recibido</h2><p>El servidor redirigió al callback con los siguientes parámetros:</p>"}
    <pre id="payload">code: {safe_code or '(vacío)'}
state: {safe_state or '(vacío)'}</pre>
    <button onclick="navigator.clipboard.writeText('{safe_code}')">Copiar code</button>
    <a href="/">Volver al Laboratorio</a>
  </div>
  <script>
    const hashParams = new URLSearchParams(window.location.hash ? window.location.hash.slice(1) : "");
    const fragToken = hashParams.get("access_token") || "";
    const fragState = hashParams.get("state") || "";
    const fragScope = hashParams.get("scope") || "";
    const fragExpires = hashParams.get("expires_in") || "";

    if (fragToken) {{
      document.getElementById("payload").textContent =
        "FRAGMENTO (#) — NO enviado al servidor:\\n" +
        "access_token: " + fragToken + "\\n" +
        "token_type: " + (hashParams.get("token_type") || "Bearer") + "\\n" +
        "expires_in: " + fragExpires + "\\n" +
        "scope: " + fragScope + "\\n" +
        "state: " + fragState;
    }}

    if (window.opener) {{
      window.opener.postMessage({{
        type: "oauth_callback",
        code: {repr(code)},
        state: fragState || {repr(state)},
        access_token: fragToken,
        token_type: hashParams.get("token_type") || "",
        expires_in: fragExpires,
        scope: fragScope,
        error: {repr(error)},
        error_description: {repr(error_description)}
      }}, window.location.origin);
    }}
  </script>
</body>
</html>""")


@app.post("/token")
async def token_endpoint(request: Request):
    params = await _parse_request_params(request)
    basic_id, basic_secret = _extract_basic_credentials(request)

    grant_type = params.get("grant_type", "")
    client_id = params.get("client_id") or basic_id or ""
    client_secret = params.get("client_secret") or basic_secret

    logger.info("POST /token | grant_type=%s client_id=%s", grant_type, client_id)

    client = config.CLIENTS.get(client_id)
    if not client:
        return _oauth_error(401, "invalid_client", "Cliente OAuth no registrado")

    if grant_type == "authorization_code":
        code = params.get("code", "")
        redirect_uri = params.get("redirect_uri", "")
        code_verifier = params.get("code_verifier", "")

        record = AUTH_CODES.get(code)
        if not record:
            return _oauth_error(400, "invalid_grant", "Authorization code inexistente")

        if record["used"]:
            return _oauth_error(
                400,
                "invalid_grant",
                "Authorization code ya fue utilizado (un solo uso)",
            )

        if time.time() > record["expires_at"]:
            return _oauth_error(400, "invalid_grant", "Authorization code expirado")

        if record["client_id"] != client_id or record["redirect_uri"] != redirect_uri:
            return _oauth_error(
                400,
                "invalid_grant",
                "client_id o redirect_uri no coinciden con el authorization code",
            )

        # Validar autenticación según tipo de cliente
        if client.client_type == "confidential":
            if not client_secret or not hmac.compare_digest(
                client_secret, client.client_secret or ""
            ):
                return _oauth_error(401, "invalid_client", "client_secret inválido")

        # Validar PKCE si el código tiene code_challenge o el cliente es público
        if record["code_challenge"]:
            if not code_verifier:
                return _oauth_error(
                    400, "invalid_request", "Falta code_verifier para flujo PKCE"
                )
            computed = _compute_s256_challenge(code_verifier)
            ok_pkce = hmac.compare_digest(computed, record["code_challenge"])
            logger.info(
                "Validación PKCE S256 | esperado=%s... calculado=%s... resultado=%s",
                record["code_challenge"][:12],
                computed[:12],
                "OK" if ok_pkce else "FALLO",
            )
            if not ok_pkce:
                return _oauth_error(
                    400,
                    "invalid_grant",
                    "code_verifier inválido: no coincide con code_challenge (S256)",
                )

        # Marcar code como usado (single-use)
        record["used"] = True
        result = _issue_user_token_pair(client_id, record["scope"], record["user"])
        logger.info(
            "Tokens emitidos (auth_code) | client_id=%s scope=%s",
            client_id,
            record["scope"],
        )
        return result

    if grant_type == "password":
        if "password" not in client.allowed_grants:
            return _oauth_error(
                400,
                "unauthorized_client",
                "Este cliente no tiene permitido grant_type=password",
            )
        username = params.get("username", "").strip()
        password = params.get("password", "").strip().lower()
        if not username or not password:
            return _oauth_error(400, "invalid_request", "Faltan parámetros obligatorios: username y password")
        student = _authenticate_student(username, password)
        if not student:
            return _oauth_error(400, "invalid_grant", "Credenciales de usuario inválidas (ROPC)")

        try:
            scopes = _validate_scopes(params.get("scope", ""), client.scopes)
        except ValueError as exc:
            return _oauth_error(400, "invalid_scope", str(exc))

        scope_str = " ".join(scopes)
        logger.warning(
            "ADVERTENCIA DE SEGURIDAD (ROPC Deprecated): El cliente '%s' manejó directamente las credenciales del usuario '%s'",
            client_id,
            username,
        )
        return _issue_user_token_pair(client_id, scope_str, student)

    if grant_type == "urn:ietf:params:oauth:grant-type:device_code":
        if "urn:ietf:params:oauth:grant-type:device_code" not in client.allowed_grants:
            return _oauth_error(
                400,
                "unauthorized_client",
                "Este cliente no tiene permitido el flujo Device Code",
            )
        device_code = params.get("device_code", "").strip()
        record = DEVICE_CODES.get(device_code)
        if not record or record["client_id"] != client_id:
            return _oauth_error(400, "invalid_grant", "device_code inexistente o no pertenece al cliente")

        now = time.time()
        if now > record["expires_at"]:
            return _oauth_error(400, "expired_token", "El device_code ha expirado")

        if record["status"] == "denied":
            return _oauth_error(400, "access_denied", "El usuario rechazó la autorización del dispositivo")

        if record["status"] == "consumed":
            return _oauth_error(400, "invalid_grant", "El device_code ya fue canjeado")

        if record["status"] == "pending":
            elapsed = now - record["last_poll_at"]
            record["last_poll_at"] = now
            if elapsed < record["interval"]:
                return _oauth_error(
                    400,
                    "slow_down",
                    f"Polling demasiado rápido ({elapsed:.1f}s). Espera al menos {record['interval']}s.",
                )
            return _oauth_error(
                400,
                "authorization_pending",
                "El usuario aún no ha autorizado el user_code en /device",
            )

        record["status"] = "consumed"
        result = _issue_user_token_pair(client_id, record["scope"], record["user"])
        logger.info(
            "Tokens emitidos (Device Code RFC 8628) | client_id=%s user_code=%s",
            client_id,
            record["user_code"],
        )
        return result

    if grant_type == "client_credentials":
        if "client_credentials" not in client.allowed_grants:
            return _oauth_error(
                400,
                "unauthorized_client",
                "Este cliente no tiene permitido grant_type=client_credentials",
            )

        if not client_secret or not hmac.compare_digest(
            client_secret, client.client_secret or ""
        ):
            return _oauth_error(401, "invalid_client", "client_secret inválido")

        try:
            scopes = _validate_scopes(params.get("scope", ""), client.scopes)
        except ValueError as exc:
            return _oauth_error(400, "invalid_scope", str(exc))

        scope_str = " ".join(scopes)
        access_token, _, expires_in = _issue_jwt(
            sub=client_id,
            client_id=client_id,
            scope=scope_str,
            token_type="access",
            ttl=config.ACCESS_TOKEN_TTL,
        )

        logger.info(
            "Access Token emitido (client_credentials, sin refresh_token) | client_id=%s scope=%s",
            client_id,
            scope_str,
        )

        return {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": expires_in,
            "scope": scope_str,
        }

    return _oauth_error(
        400,
        "unsupported_grant_type",
        "grant_type soportados: authorization_code, client_credentials, password, urn:ietf:params:oauth:grant-type:device_code",
    )


def _render_device_page(
    user_code: str = "", login_hint: str = "", message: str = "", error: str = ""
) -> str:
    msg_html = (
        f'<div class="alert-ok">{html.escape(message)}</div>'
        if message
        else ""
    )
    err_html = (
        f'<div class="alert-error">{html.escape(error)}</div>'
        if error
        else ""
    )
    return f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Autorizar Dispositivo — RFC 8628</title>
  <style>
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0; font-family: system-ui, -apple-system, sans-serif;
      background: #0f172a; color: #e2e8f0;
      display: flex; align-items: center; justify-content: center; min-height: 100vh; padding: 1rem;
    }}
    .card {{
      width: 100%; max-width: 440px; background: #1e293b; border: 1px solid #334155;
      border-radius: 12px; padding: 1.75rem;
    }}
    h1 {{ margin: 0 0 0.35rem; font-size: 1.25rem; }}
    .sub {{ color: #94a3b8; font-size: 0.875rem; margin-bottom: 1rem; }}
    label {{ display: block; font-size: 0.85rem; margin-bottom: 0.3rem; color: #cbd5e1; }}
    input {{
      width: 100%; padding: 0.6rem 0.75rem; border-radius: 8px; border: 1px solid #475569;
      background: #0f172a; color: #f8fafc; font-size: 0.9rem; margin-bottom: 0.85rem;
    }}
    .code-input {{ font-family: monospace; font-size: 1.15rem; letter-spacing: 0.1em; text-transform: uppercase; text-align: center; }}
    .btn-row {{ display: flex; gap: 0.6rem; }}
    button {{
      flex: 1; padding: 0.68rem; border: 0; border-radius: 8px; cursor: pointer; font-weight: 600; color: #fff;
    }}
    .btn-ok {{ background: #059669; }}
    .btn-deny {{ background: #b91c1c; }}
    .alert-ok {{
      background: rgba(16,185,129,0.15); border: 1px solid #10b981; color: #6ee7b7;
      padding: 0.65rem; border-radius: 8px; font-size: 0.85rem; margin-bottom: 1rem;
    }}
    .alert-error {{
      background: rgba(239,68,68,0.15); border: 1px solid #ef4444; color: #fca5a5;
      padding: 0.65rem; border-radius: 8px; font-size: 0.85rem; margin-bottom: 1rem;
    }}
  </style>
</head>
<body>
  <div class="card">
    <h1>Autorización de Dispositivo (RFC 8628)</h1>
    <p class="sub">Ingresa el código mostrado en tu dispositivo e inicia sesión.</p>
    {msg_html}{err_html}
    <form method="post" action="/device">
      <label for="user_code">Código de usuario (user_code)</label>
      <input id="user_code" name="user_code" class="code-input" value="{html.escape(user_code)}" placeholder="XXXX-XXXX" required />

      <label for="username">Usuario o Email</label>
      <input id="username" name="username" type="text" value="{html.escape(login_hint)}" placeholder="nombre.apellido o correo@epn.edu.ec" required />

      <label for="password">Contraseña (SHA-256 hex minúsculas)</label>
      <input id="password" name="password" type="password" placeholder="Hash SHA-256 de la fórmula de clase" required />

      <div class="btn-row">
        <button type="submit" name="action" value="approve" class="btn-ok">Autorizar</button>
        <button type="submit" name="action" value="deny" class="btn-deny">Rechazar</button>
      </div>
    </form>
  </div>
</body>
</html>"""


@app.post("/device/code")
async def device_code_endpoint(request: Request):
    """RFC 8628: Device Authorization Endpoint."""
    params = await _parse_request_params(request)
    client_id = params.get("client_id", "").strip()
    client = config.CLIENTS.get(client_id)
    if not client or "urn:ietf:params:oauth:grant-type:device_code" not in client.allowed_grants:
        return _oauth_error(401, "invalid_client", "Cliente no autorizado para Device Code")

    try:
        scopes = _validate_scopes(params.get("scope", ""), client.scopes)
    except ValueError as exc:
        return _oauth_error(400, "invalid_scope", str(exc))

    scope_str = " ".join(scopes)
    device_code = secrets.token_urlsafe(32)
    user_code = _generate_user_code()
    verification_uri = f"{config.AUTH_SERVER_URL}/device"

    DEVICE_CODES[device_code] = {
        "device_code": device_code,
        "user_code": user_code,
        "client_id": client_id,
        "scope": scope_str,
        "status": "pending",
        "expires_at": time.time() + config.DEVICE_CODE_TTL,
        "interval": config.DEVICE_CODE_INTERVAL,
        "last_poll_at": 0.0,
        "user": None,
    }

    logger.info(
        "POST /device/code | client_id=%s user_code=%s expires_in=%s interval=%s",
        client_id,
        user_code,
        config.DEVICE_CODE_TTL,
        config.DEVICE_CODE_INTERVAL,
    )

    return {
        "device_code": device_code,
        "user_code": user_code,
        "verification_uri": verification_uri,
        "verification_uri_complete": f"{verification_uri}?user_code={user_code}",
        "expires_in": config.DEVICE_CODE_TTL,
        "interval": config.DEVICE_CODE_INTERVAL,
    }


@app.get("/device", response_class=HTMLResponse)
async def device_verify_get(
    user_code: str = Query(""), login_hint: str = Query("")
) -> HTMLResponse:
    return HTMLResponse(_render_device_page(user_code=user_code, login_hint=login_hint))


@app.post("/device")
async def device_verify_post(request: Request):
    is_json = "application/json" in request.headers.get("content-type", "").lower()
    params = await _parse_request_params(request)
    user_code = params.get("user_code", "").strip().upper()
    username = params.get("username", "").strip()
    password = params.get("password", "").strip().lower()
    action = params.get("action", "approve")

    def _err(status: int, msg: str):
        if is_json:
            return JSONResponse(status_code=status, content={"detail": msg})
        return HTMLResponse(
            _render_device_page(user_code=user_code, login_hint=username, error=msg),
            status_code=status,
        )

    student = _authenticate_student(username, password)
    if not student:
        return _err(401, "Credenciales inválidas. Verifica tu estudiante y hash SHA-256.")

    target = next(
        (rec for rec in DEVICE_CODES.values() if rec["user_code"] == user_code),
        None,
    )
    if not target:
        return _err(400, "user_code no encontrado.")

    if time.time() > target["expires_at"]:
        return _err(400, "El código ha expirado.")

    if action == "deny":
        target["status"] = "denied"
        logger.info("Dispositivo rechazado | user_code=%s", user_code)
        if is_json:
            return {"status": "denied", "message": "Autorización rechazada."}
        return HTMLResponse(
            _render_device_page(user_code=user_code, login_hint=username, error="Autorización rechazada. Puedes cerrar esta ventana.")
        )

    target["status"] = "authorized"
    target["user"] = student
    logger.info("Dispositivo autorizado | user_code=%s usuario=%s", user_code, username)
    if is_json:
        return {"status": "authorized", "message": "¡Dispositivo autorizado! Ya puedes completar el polling en POST /token."}
    return HTMLResponse(
        _render_device_page(
            user_code=user_code,
            message="¡Dispositivo autorizado! Ya puedes volver al cliente y completar el polling en POST /token.",
        )
    )


@app.post("/refresh")
async def refresh_endpoint(request: Request):
    """Endpoint dedicado para renovar access_token mediante refresh_token."""
    params = await _parse_request_params(request)
    refresh_token = params.get("refresh_token", "").strip()

    if not refresh_token:
        return _oauth_error(400, "invalid_request", "Falta el parámetro refresh_token")

    try:
        payload = jwt.decode(
            refresh_token,
            config.JWT_SECRET,
            algorithms=[config.JWT_ALGORITHM],
            issuer=config.JWT_ISSUER,
        )
    except jwt.ExpiredSignatureError:
        return _oauth_error(401, "invalid_grant", "El refresh_token ha expirado")
    except jwt.InvalidTokenError as exc:
        return _oauth_error(401, "invalid_grant", f"refresh_token inválido: {exc}")

    if payload.get("token_type") != "refresh":
        return _oauth_error(400, "invalid_grant", "El token enviado no es un refresh_token")

    jti = payload.get("jti", "")
    stored = REFRESH_TOKENS.get(jti)
    if not stored or stored["revoked"]:
        return _oauth_error(
            401,
            "invalid_grant",
            "refresh_token revocado o ya rotado",
        )

    # Rotación de refresh_token: revocar el anterior y emitir uno nuevo
    stored["revoked"] = True
    user = stored["user"]
    client_id = stored["client_id"]
    scope = stored["scope"]

    new_access, _, expires_in = _issue_jwt(
        sub=user["sub"],
        client_id=client_id,
        scope=scope,
        token_type="access",
        ttl=config.ACCESS_TOKEN_TTL,
        username=user["username"],
        email=user["email"],
    )

    new_jti = str(uuid.uuid4())
    new_refresh, _, _ = _issue_jwt(
        sub=user["sub"],
        client_id=client_id,
        scope=scope,
        token_type="refresh",
        ttl=config.REFRESH_TOKEN_TTL,
        username=user["username"],
        email=user["email"],
        jti=new_jti,
    )
    REFRESH_TOKENS[new_jti] = {
        "client_id": client_id,
        "scope": scope,
        "user": user,
        "revoked": False,
    }

    logger.info(
        "POST /refresh exitoso (rotación) | client_id=%s old_jti=%s new_jti=%s",
        client_id,
        jti[:8],
        new_jti[:8],
    )

    return {
        "access_token": new_access,
        "token_type": "Bearer",
        "expires_in": expires_in,
        "scope": scope,
        "refresh_token": new_refresh,
    }
