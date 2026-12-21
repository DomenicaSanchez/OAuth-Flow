"use strict";

/**
 * Guías de estudio completas para los 6 flujos OAuth 2.0 (100% offline, SVG nativo).
 */
(function (global) {
  function buildSequenceSvg(actors, steps, options = {}) {
    const { guideId = "", showExpand = true, expanded = false } = options;
    const colW = 155;
    const padX = 76;
    const width = Math.max(480, actors.length * colW);
    const stepH = 30;
    const topY = 40;
    const height = topY + steps.length * stepH + 18;

    const actorX = actors.map((_, i) => padX + i * ((width - padX * 2) / Math.max(1, actors.length - 1)));

    const lifelines = actors
      .map((name, i) => {
        const x = actorX[i];
        return `
          <rect x="${x - 56}" y="8" width="112" height="24" rx="5" fill="var(--surface-alt)" stroke="var(--border)" />
          <text x="${x}" y="24" text-anchor="middle" fill="var(--text)" font-size="10" font-weight="700">${name}</text>
          <line x1="${x}" y1="32" x2="${x}" y2="${height - 8}" stroke="var(--border)" stroke-dasharray="3 3" />`;
      })
      .join("");

    const arrows = steps
      .map((s, idx) => {
        const y = topY + idx * stepH + 15;
        const x1 = actorX[s.from];
        const x2 = actorX[s.to];
        const isRes = s.channel === "res";
        const isFront = s.channel === "front";
        const color = isRes ? "var(--green)" : isFront ? "var(--amber)" : "var(--accent)";
        const dash = isRes ? 'stroke-dasharray="4 3"' : "";
        const dir = x2 >= x1 ? 1 : -1;
        const labelX = (x1 + x2) / 2;
        const tag = isFront ? " [Front]" : s.channel === "back" ? " [Back]" : "";

        if (x1 === x2) {
          return `
            <text x="${x1}" y="${y - 3}" text-anchor="middle" fill="${color}" font-size="9.5" font-weight="600">${idx + 1}. ${s.label}</text>`;
        }
        return `
          <line x1="${x1}" y1="${y}" x2="${x2 - dir * 5}" y2="${y}" stroke="${color}" stroke-width="1.5" ${dash} />
          <polygon points="${x2},${y} ${x2 - dir * 7},${y - 3.5} ${x2 - dir * 7},${y + 3.5}" fill="${color}" />
          <text x="${labelX}" y="${y - 5}" text-anchor="middle" fill="var(--text)" font-size="9.5" font-weight="600">${idx + 1}. ${s.label}${tag}</text>`;
      })
      .join("");

    const expandBtn =
      showExpand && guideId
        ? `<button class="btn-copy" type="button" data-action="expand-diagram" data-guide-id="${guideId}">Ampliar diagrama</button>`
        : "";

    return `
      <div class="svg-wrap ${expanded ? "svg-wrap-expanded" : ""}">
        <svg viewBox="0 0 ${width} ${height}" width="100%" role="img" aria-label="Diagrama de secuencia OAuth 2.0">
          ${lifelines}
          ${arrows}
        </svg>
        <div class="svg-legend">
          <div class="svg-legend-items">
            <span class="legend-item"><span class="dot dot-front"></span>Front-channel</span>
            <span class="legend-item"><span class="dot dot-back"></span>Back-channel</span>
            <span class="legend-item"><span class="dot dot-res"></span>Respuesta</span>
          </div>
          ${expandBtn}
        </div>
      </div>`;
  }

  const GUIDES = {
    pkce: {
      id: "pkce",
      title: "1. Authorization Code + PKCE (RFC 7636)",
      badge: { text: "Principal · Recomendado", cls: "badge-green" },
      summary:
        "Es el estándar moderno recomendado por OAuth 2.1 para aplicaciones web, SPAs y móviles. Analogía: es como dejar un paquete en un casillero con un candado cuyo código secreto solo conoces tú: entregas el candado cerrado al inicio (code_challenge) y solo quien tiene la llave original (code_verifier) puede abrirlo en el intercambio final.",
      fundamentals: [
        "Roles: Resource Owner (usuario), Client (app pública o confidencial), Authorization Server (:8000) y Resource Server (:8001).",
        "Bearer Tokens (RFC 6750): el access_token (JWT HS256) se envía en Authorization: Bearer <token>.",
        "Refresh Tokens: se emite junto al access_token y se rota en cada llamada a POST /refresh (el anterior queda revocado).",
        "Errores estándar: 400 invalid_grant (code reutilizado o code_verifier erróneo), 401 Unauthorized (token ausente/expirado) y 403 Forbidden (scope insuficiente).",
      ],
      actors: ["User", "Client", "Auth Server", "Resource Server"],
      seqSteps: [
        { from: 1, to: 1, label: "Generar verifier & challenge (S256)", channel: "back" },
        { from: 1, to: 2, label: "GET /authorize + code_challenge", channel: "front" },
        { from: 0, to: 2, label: "Login usuario (SHA-256)", channel: "front" },
        { from: 2, to: 1, label: "302 /callback?code=...&state=...", channel: "res" },
        { from: 1, to: 2, label: "POST /token + code + code_verifier", channel: "back" },
        { from: 2, to: 1, label: "200 access_token + refresh_token", channel: "res" },
        { from: 1, to: 3, label: "GET /api/profile (Bearer)", channel: "back" },
      ],
      envTable: [
        ["Authorization Server", "http://127.0.0.1:8000 (local) / <basePath> (web)"],
        ["Resource Server", "http://127.0.0.1:8001 (local) / <basePath> (web)"],
        ["client_id", "lab-pkce-client"],
        ["client_type", "public (sin client_secret)"],
        ["redirect_uri", "<auth_url>/callback"],
        ["scopes", "profile:read products:read"],
        ["grant_type", "authorization_code (y refresh_token en /refresh)"],
        ["response_type", "code (con code_challenge_method=S256)"],
      ],
      curl: `# 1. Autorización en navegador:\n# http://127.0.0.1:8000/authorize?response_type=code&client_id=lab-pkce-client&redirect_uri=http://127.0.0.1:8000/callback&scope=profile:read%20products:read&state=xyz123&code_challenge=<CHALLENGE>&code_challenge_method=S256\n\n# 2. Canjear code por tokens:\ncurl -s -X POST "http://127.0.0.1:8000/token" \\\n  -d "grant_type=authorization_code" \\\n  -d "client_id=lab-pkce-client" \\\n  -d "code=<CODE>" \\\n  -d "redirect_uri=http://127.0.0.1:8000/callback" \\\n  -d "code_verifier=<VERIFIER>"\n\n# 3. Renovar con refresh_token:\ncurl -s -X POST "http://127.0.0.1:8000/refresh" \\\n  -H "Content-Type: application/json" \\\n  -d '{"refresh_token": "<REFRESH_TOKEN>"}'\n\n# 4. Consumir API:\ncurl -s "http://127.0.0.1:8001/api/profile" -H "Authorization: Bearer <ACCESS_TOKEN>"`,
      postman: "Importa backend_local/postman/oauth_lab.postman_collection.json y usa la carpeta 'Lab 2 — Authorization Code + PKCE' apuntando a {{auth_url}} (http://127.0.0.1:8000).",
      python: `import base64, hashlib, secrets, requests\n\nverifier = secrets.token_urlsafe(64)[:64]\nchallenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")\nprint("Abre en navegador /authorize con code_challenge:", challenge)\n\ncode = input("Pega el code de /callback: ").strip()\ntokens = requests.post("http://127.0.0.1:8000/token", data={\n    "grant_type": "authorization_code",\n    "client_id": "lab-pkce-client",\n    "code": code,\n    "redirect_uri": "http://127.0.0.1:8000/callback",\n    "code_verifier": verifier,\n}).json()\nprint("Profile:", requests.get("http://127.0.0.1:8001/api/profile", headers={"Authorization": f"Bearer {tokens['access_token']}"}).json())`,
      devtools: [
        "Activar 'Preserve log' en Network para no perder el 302 Found de /authorize hacia /callback.",
        "Confirmar que code_verifier NO aparece en la URL de GET /authorize (solo code_challenge).",
        "Confirmar que no hay client_secret en el navegador.",
        "Verificar header Cache-Control: no-store en la respuesta de POST /token.",
      ],
      pitfalls: [
        "redirect_uri en POST /token debe coincidir carácter por carácter (incluyendo '/' final si lo usaste) con el de /authorize.",
        "Scopes separados por espacio codificado como %20 en la URL.",
        "El authorization_code es de un solo uso; si repites POST /token obtendrás 400 invalid_grant.",
        "Validar state al volver de /callback para evitar CSRF.",
        "No confundir code_challenge (hash enviado en /authorize) con code_verifier (secreto enviado en /token).",
      ],
      resources: [
        ["RFC 6749 (OAuth 2.0)", "https://datatracker.ietf.org/doc/html/rfc6749"],
        ["RFC 7636 (PKCE)", "https://datatracker.ietf.org/doc/html/rfc7636"],
        ["RFC 6750 (Bearer Token)", "https://datatracker.ietf.org/doc/html/rfc6750"],
        ["RFC 9700 (Security BCP)", "https://datatracker.ietf.org/doc/html/rfc9700"],
        ["OAuth 2.1 Draft", "https://oauth.net/2.1/"],
      ],
    },

    authcode: {
      id: "authcode",
      title: "2. Authorization Code (Cliente Confidencial)",
      badge: { text: "Confidencial", cls: "badge-blue" },
      summary:
        "Flujo clásico para aplicaciones con backend propio capaz de guardar un secreto (client_secret). Analogía: un huésped recibe un ticket temporal en recepción (code) y luego el conserje del hotel (backend) lo cambia en privado usando la llave maestra del hotel (client_secret).",
      fundamentals: [
        "Roles: User, Client confidencial (backend), Authorization Server y Resource Server.",
        "Bearer Tokens (RFC 6750): el access_token se envía en Authorization: Bearer <token>.",
        "Refresh Tokens: se emite junto al access_token y permite renovar sesiones sin volver a pedir login.",
        "Errores estándar: 400 invalid_grant (code expirado/reutilizado), 401 invalid_client (client_secret erróneo), 401/403 en Resource Server.",
      ],
      actors: ["User", "Client (Backend)", "Auth Server", "Resource Server"],
      seqSteps: [
        { from: 1, to: 2, label: "GET /authorize?response_type=code", channel: "front" },
        { from: 0, to: 2, label: "Login usuario (SHA-256)", channel: "front" },
        { from: 2, to: 1, label: "302 /callback?code=...&state=...", channel: "res" },
        { from: 1, to: 2, label: "POST /token + code + client_secret", channel: "back" },
        { from: 2, to: 1, label: "200 access_token + refresh_token", channel: "res" },
        { from: 1, to: 3, label: "GET /api/profile (Bearer)", channel: "back" },
      ],
      envTable: [
        ["Authorization Server", "http://127.0.0.1:8000 (local) / <basePath> (web)"],
        ["Resource Server", "http://127.0.0.1:8001 (local) / <basePath> (web)"],
        ["client_id", "lab-web-client"],
        ["client_type", "confidential (requiere client_secret)"],
        ["redirect_uri", "<auth_url>/callback"],
        ["scopes", "profile:read products:read"],
        ["grant_type", "authorization_code"],
        ["response_type", "code"],
      ],
      curl: `curl -s -X POST "http://127.0.0.1:8000/token" \\\n  -H "Content-Type: application/x-www-form-urlencoded" \\\n  -d "grant_type=authorization_code" \\\n  -d "client_id=lab-web-client" \\\n  -d "client_secret=<CLIENT_SECRET>" \\\n  -d "code=<CODE>" \\\n  -d "redirect_uri=http://127.0.0.1:8000/callback"`,
      postman: "Usa la carpeta 'Lab 1 — Authorization Code' en Postman. Puedes enviar client_id/client_secret en el body o mediante Authorization: Basic.",
      python: `import requests\n\ncode = input("Pega el code de /callback: ").strip()\nr = requests.post("http://127.0.0.1:8000/token", data={\n    "grant_type": "authorization_code",\n    "client_id": "lab-web-client",\n    "client_secret": "lab-web-secret",\n    "code": code,\n    "redirect_uri": "http://127.0.0.1:8000/callback",\n})\nprint(r.status_code, r.json())`,
      devtools: [
        "Activar 'Preserve log' para observar el 302 Found hacia /callback?code=...&state=....",
        "Confirmar que client_secret nunca aparece en el navegador ni en la URL de /authorize.",
        "Verificar Cache-Control: no-store en /token.",
      ],
      pitfalls: [
        "Usar client_secret en JavaScript del navegador compromete la confidencialidad del cliente.",
        "Code de vida corta (máx. 10 min) y un solo uso.",
        "Coincidencia exacta de redirect_uri y validación de state contra CSRF.",
      ],
      resources: [
        ["RFC 6749 §4.1", "https://datatracker.ietf.org/doc/html/rfc6749#section-4.1"],
        ["RFC 6750 (Bearer)", "https://datatracker.ietf.org/doc/html/rfc6750"],
        ["RFC 9700 (Security BCP)", "https://datatracker.ietf.org/doc/html/rfc9700"],
        ["OAuth 2.1", "https://oauth.net/2.1/"],
      ],
    },

    m2m: {
      id: "m2m",
      title: "3. Client Credentials (M2M)",
      badge: { text: "M2M", cls: "badge-amber" },
      summary:
        "Autenticación directa entre dos servicios (máquina a máquina) sin intervención humana. Analogía: un camión de reparto que entra a la bodega mostrando la credencial corporativa de la empresa, sin representar a ningún cliente individual.",
      fundamentals: [
        "Roles: Client confidencial (servicio backend), Authorization Server y Resource Server (no hay usuario).",
        "Bearer Tokens (RFC 6750): el access_token identifica al servicio (sub = client_id).",
        "Sin Refresh Token: cuando expira el access_token, el cliente pide uno nuevo directo a POST /token.",
        "Errores estándar: 401 invalid_client, 400 invalid_scope (ej. pedir profile:read), 403 Forbidden en /api/profile.",
      ],
      actors: ["Client (Servicio)", "Auth Server", "Resource Server"],
      seqSteps: [
        { from: 0, to: 1, label: "POST /token (client_credentials + secret)", channel: "back" },
        { from: 1, to: 0, label: "200 access_token (sin refresh_token)", channel: "res" },
        { from: 0, to: 2, label: "GET /api/products (Bearer)", channel: "back" },
        { from: 2, to: 0, label: "200 OK / 403 si falta scope", channel: "res" },
      ],
      envTable: [
        ["Authorization Server", "http://127.0.0.1:8000 (local) / <basePath> (web)"],
        ["Resource Server", "http://127.0.0.1:8001 (local) / <basePath> (web)"],
        ["client_id", "lab-m2m-client"],
        ["client_type", "confidential (requiere client_secret)"],
        ["redirect_uri", "No aplica"],
        ["scopes", "products:read"],
        ["grant_type", "client_credentials"],
        ["response_type", "No aplica (no usa /authorize)"],
      ],
      curl: `curl -s -X POST "http://127.0.0.1:8000/token" \\\n  -d "grant_type=client_credentials" \\\n  -d "client_id=lab-m2m-client" \\\n  -d "client_secret=<CLIENT_SECRET>" \\\n  -d "scope=products:read"\n\ncurl -s "http://127.0.0.1:8001/api/products" -H "Authorization: Bearer <ACCESS_TOKEN>"`,
      postman: "Usa la carpeta 'Lab 3 — Client Credentials (M2M)'. Prueba llamar a /api/profile para verificar el 403 Forbidden.",
      python: `import requests\n\ntok = requests.post("http://127.0.0.1:8000/token", data={\n    "grant_type": "client_credentials",\n    "client_id": "lab-m2m-client",\n    "client_secret": "lab-m2m-secret",\n    "scope": "products:read",\n}).json()\nprint("Products:", requests.get("http://127.0.0.1:8001/api/products", headers={"Authorization": f"Bearer {tok['access_token']}"}).json())`,
      devtools: [
        "No hay redirecciones ni /authorize.",
        "Confirmar en la respuesta JSON de /token que NO existe el campo refresh_token.",
        "Verificar Cache-Control: no-store.",
      ],
      pitfalls: [
        "Nunca exponer client_secret en apps SPA o móviles.",
        "Solicitar scopes excesivos viola el principio de menor privilegio.",
        "Intentar llamar a /api/profile con scope products:read devuelve 403 Forbidden.",
      ],
      resources: [
        ["RFC 6749 §4.4", "https://datatracker.ietf.org/doc/html/rfc6749#section-4.4"],
        ["RFC 6750", "https://datatracker.ietf.org/doc/html/rfc6750"],
        ["RFC 9700", "https://datatracker.ietf.org/doc/html/rfc9700"],
      ],
    },

    device: {
      id: "device",
      title: "4. Device Code (RFC 8628)",
      badge: { text: "RFC 8628", cls: "badge-blue" },
      summary:
        "Diseñado para dispositivos sin navegador cómodo (Smart TVs, consolas, CLI, IoT). Analogía: tu televisor muestra un código corto en pantalla para que tú lo apruebes desde el navegador de tu teléfono mientras el televisor espera consultando periódicamente.",
      fundamentals: [
        "Roles: User (en navegador secundario), Client (dispositivo limitado), Authorization Server y Resource Server.",
        "Bearer + Refresh Tokens: al aprobar en /device, el polling devuelve access_token y refresh_token.",
        "Errores estándar de polling: 400 authorization_pending, 400 slow_down (si excedes interval), 400 access_denied, 400 expired_token.",
      ],
      actors: ["User (Móvil)", "Client (TV/CLI)", "Auth Server", "Resource Server"],
      seqSteps: [
        { from: 1, to: 2, label: "POST /device/code", channel: "back" },
        { from: 2, to: 1, label: "device_code + user_code + interval", channel: "res" },
        { from: 0, to: 2, label: "Abrir /device e ingresar user_code", channel: "front" },
        { from: 1, to: 2, label: "POST /token (polling device_code)", channel: "back" },
        { from: 2, to: 1, label: "400 pending → 200 access_token", channel: "res" },
        { from: 1, to: 3, label: "GET /api/profile (Bearer)", channel: "back" },
      ],
      envTable: [
        ["Authorization Server", "http://127.0.0.1:8000 (local) / <basePath> (web)"],
        ["Resource Server", "http://127.0.0.1:8001 (local) / <basePath> (web)"],
        ["client_id", "lab-device-client"],
        ["client_type", "public"],
        ["redirect_uri", "No aplica (usa verification_uri: /device)"],
        ["scopes", "profile:read products:read"],
        ["grant_type", "urn:ietf:params:oauth:grant-type:device_code"],
        ["response_type", "No aplica (usa POST /device/code)"],
      ],
      curl: `# 1. Solicitar códigos:\ncurl -s -X POST "http://127.0.0.1:8000/device/code" -d "client_id=lab-device-client" -d "scope=profile:read products:read"\n\n# 2. Aprobar en /device (navegador o POST):\ncurl -s -X POST "http://127.0.0.1:8000/device" -d "user_code=<USER_CODE>" -d "username=<USER>" -d "password=<SHA256>" -d "action=approve"\n\n# 3. Polling en /token (respetar interval 5s):\ncurl -s -X POST "http://127.0.0.1:8000/token" -d "grant_type=urn:ietf:params:oauth:grant-type:device_code" -d "client_id=lab-device-client" -d "device_code=<DEVICE_CODE>"`,
      postman: "Usa la carpeta 'Lab 6 — Device Code (RFC 8628)' siguiendo los 3 requests en orden y esperando el interval.",
      python: `import time, requests\n\ndc = requests.post("http://127.0.0.1:8000/device/code", data={"client_id": "lab-device-client", "scope": "profile:read products:read"}).json()\nprint("Ve a:", dc["verification_uri"], "Código:", dc["user_code"])\ninput("Presiona Enter tras aprobar en /device...")\ntime.sleep(dc["interval"])\ntok = requests.post("http://127.0.0.1:8000/token", data={"grant_type": "urn:ietf:params:oauth:grant-type:device_code", "client_id": "lab-device-client", "device_code": dc["device_code"]}).json()\nprint(tok)`,
      devtools: [
        "Observar respuestas 400 authorization_pending antes de aprobar en /device.",
        "Confirmar 400 slow_down si el intervalo entre POST /token es menor a 5 segundos.",
        "Verificar Cache-Control: no-store en /device/code y /token.",
      ],
      pitfalls: [
        "Confundir device_code (secreto para polling) con user_code (código corto para el humano).",
        "No respetar el interval devuelto provoca rate limiting (slow_down).",
        "Mostrar siempre la verification_uri completa para evitar phishing.",
      ],
      resources: [
        ["RFC 8628 (Device Flow)", "https://datatracker.ietf.org/doc/html/rfc8628"],
        ["RFC 6750", "https://datatracker.ietf.org/doc/html/rfc6750"],
        ["RFC 9700", "https://datatracker.ietf.org/doc/html/rfc9700"],
      ],
    },

    implicit: {
      id: "implicit",
      title: "5. Implicit Flow (Deprecated)",
      badge: { text: "DEPRECATED", cls: "badge-red" },
      summary:
        "Flujo obsoleto donde el Authorization Server devuelve el access_token directamente en el fragmento (#) de la URL tras el login. Analogía: entregar dinero en efectivo por la ventanilla de la calle sin sobre cerrado: cualquiera que mire por encima del hombro puede verlo.",
      fundamentals: [
        "Roles: User, Client (SPA), Authorization Server y Resource Server.",
        "Sin POST /token ni Refresh Token: no hay código intermedio ni renovación silenciosa segura.",
        "Eliminado en OAuth 2.1: reemplazado completamente por Authorization Code + PKCE.",
      ],
      actors: ["User", "Client (SPA)", "Auth Server", "Resource Server"],
      seqSteps: [
        { from: 1, to: 2, label: "GET /authorize?response_type=token", channel: "front" },
        { from: 0, to: 2, label: "Login usuario (SHA-256)", channel: "front" },
        { from: 2, to: 1, label: "302 /callback#access_token=...", channel: "res" },
        { from: 1, to: 3, label: "GET /api/profile (Bearer)", channel: "back" },
      ],
      envTable: [
        ["Authorization Server", "http://127.0.0.1:8000 (local) / <basePath> (web)"],
        ["Resource Server", "http://127.0.0.1:8001 (local) / <basePath> (web)"],
        ["client_id", "lab-implicit-client"],
        ["client_type", "public"],
        ["redirect_uri", "<auth_url>/callback"],
        ["scopes", "profile:read products:read"],
        ["grant_type", "No usa POST /token"],
        ["response_type", "token"],
      ],
      curl: `# Abrir en navegador:\n# http://127.0.0.1:8000/authorize?response_type=token&client_id=lab-implicit-client&redirect_uri=http://127.0.0.1:8000/callback&scope=profile:read%20products:read&state=imp123\n\n# Luego usar el access_token del fragmento #:\ncurl -s "http://127.0.0.1:8001/api/profile" -H "Authorization: Bearer <ACCESS_TOKEN>"`,
      postman: "En Postman desactiva 'Automatically follow redirects' en el GET /authorize para inspeccionar el header Location con #access_token=....",
      python: `import requests\nfrom urllib.parse import parse_qs, urlparse\n\n# Simulación de captura del fragmento # tras 302:\nr = requests.post("http://127.0.0.1:8000/authorize", data={"response_type": "token", "client_id": "lab-implicit-client", "redirect_uri": "http://127.0.0.1:8000/callback", "scope": "profile:read products:read", "state": "imp123", "username": "<USER>", "password": "<SHA256>"}, allow_redirects=False)\nfrag = parse_qs(urlparse(r.headers["Location"]).fragment)\nprint("Token en URL:", frag["access_token"][0][:24])`,
      devtools: [
        "Activar 'Preserve log' y revisar la URL de /callback#access_token=... en la barra o header Location.",
        "Comprobar que el fragmento # NO se envía en peticiones HTTP al servidor, pero SÍ queda en el historial del navegador.",
      ],
      pitfalls: [
        "Exposición del token en historial, cabeceras Referer y ataques de open redirector.",
        "Vulnerable a inyección de tokens (token substitution).",
        "No usar en proyectos nuevos; usar PKCE.",
      ],
      resources: [
        ["RFC 6749 §4.2", "https://datatracker.ietf.org/doc/html/rfc6749#section-4.2"],
        ["RFC 9700 (Deprecación)", "https://datatracker.ietf.org/doc/html/rfc9700"],
        ["OAuth 2.1", "https://oauth.net/2.1/"],
      ],
    },

    ropc: {
      id: "ropc",
      title: "6. Resource Owner Password (Deprecated)",
      badge: { text: "DEPRECATED", cls: "badge-red" },
      summary:
        "Flujo obsoleto donde el usuario entrega su usuario y contraseña directamente a la aplicación cliente para que esta los envíe a POST /token. Analogía: darle el PIN de tu tarjeta bancaria a un comercio para que él mismo retire el dinero.",
      fundamentals: [
        "Roles: User, Client, Authorization Server y Resource Server.",
        "Rompe la delegación de OAuth: el cliente ve la contraseña del usuario y no soporta MFA ni SSO.",
        "Eliminado en OAuth 2.1: solo aceptable temporalmente en migraciones legacy.",
      ],
      actors: ["User", "Client", "Auth Server", "Resource Server"],
      seqSteps: [
        { from: 0, to: 1, label: "Entrega username + password", channel: "front" },
        { from: 1, to: 2, label: "POST /token (grant_type=password)", channel: "back" },
        { from: 2, to: 1, label: "200 access_token + refresh_token", channel: "res" },
        { from: 1, to: 3, label: "GET /api/profile (Bearer)", channel: "back" },
      ],
      envTable: [
        ["Authorization Server", "http://127.0.0.1:8000 (local) / <basePath> (web)"],
        ["Resource Server", "http://127.0.0.1:8001 (local) / <basePath> (web)"],
        ["client_id", "lab-ropc-client"],
        ["client_type", "public"],
        ["redirect_uri", "No aplica"],
        ["scopes", "profile:read products:read"],
        ["grant_type", "password"],
        ["response_type", "No aplica (no usa /authorize)"],
      ],
      curl: `curl -s -X POST "http://127.0.0.1:8000/token" \\\n  -d "grant_type=password" \\\n  -d "client_id=lab-ropc-client" \\\n  -d "username=<USER>" \\\n  -d "password=<SHA256>" \\\n  -d "scope=profile:read products:read"`,
      postman: "Usa la carpeta 'Lab 5 — Resource Owner Password (Deprecated)' enviando {{username}} y {{password_hash}}.",
      python: `import requests\n\ntok = requests.post("http://127.0.0.1:8000/token", data={\n    "grant_type": "password",\n    "client_id": "lab-ropc-client",\n    "username": "<USER>",\n    "password": "<SHA256>",\n    "scope": "profile:read products:read",\n}).json()\nprint(tok)`,
      devtools: [
        "No hay redirección /authorize; las credenciales viajan directo en el body de POST /token.",
        "Verificar que credenciales erróneas devuelven 400 invalid_grant.",
        "Verificar Cache-Control: no-store.",
      ],
      pitfalls: [
        "Si el cliente es comprometido, el atacante obtiene contraseñas reales.",
        "Incompatible con MFA interactivo o login federado (Google/Microsoft).",
        "Eliminado en OAuth 2.1.",
      ],
      resources: [
        ["RFC 6749 §4.3", "https://datatracker.ietf.org/doc/html/rfc6749#section-4.3"],
        ["RFC 9700 (Deprecación)", "https://datatracker.ietf.org/doc/html/rfc9700"],
        ["OAuth 2.1", "https://oauth.net/2.1/"],
      ],
    },
  };

  global.OAuthGuides = {
    GUIDES,
    ORDER: ["pkce", "authcode", "m2m", "device", "implicit", "ropc"],
    buildSequenceSvg,
  };
})(window);
