"use strict";

/**
 * Guías de estudio completas para los 6 flujos OAuth 2.0 (Analogía + Técnica + Postman).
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
          return `<text x="${x1}" y="${y - 3}" text-anchor="middle" fill="${color}" font-size="9.5" font-weight="600">${idx + 1}. ${s.label}</text>`;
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
        "Analogía del mensajero y la bóveda: tú (User) eres el dueño de la cuenta; la app (Client) es tu mensajero; el Auth Server es el guardia de seguridad; y el Resource Server es la bóveda (/api/profile y /api/products). Primero fabricas una llave secreta (code_verifier) y un candado cerrado (code_challenge). El guardia te da un boleto temporal de un solo uso (code) con una contraseña de recibo (state). Luego el mensajero entrega el boleto + la llave original para recibir un pase VIP temporal (access_token) y un cupón de renovación (refresh_token).",
      doubleSteps: [
        {
          title: "1. Fabricar llave y candado (Par PKCE)",
          analogy: "Creas tu llave secreta y cierras el candado con SHA-256 para que nadie pueda copiar la llave viendo el candado.",
          exactAction: "Ve a Herramientas → Generador PKCE, genera el par y pega code_verifier (43–128 chars) y code_challenge (S256) en el Paso 1 del Lab. Pulsa Validar PKCE.",
        },
        {
          title: "2. Pedir permiso (GET /authorize)",
          analogy: "El mensajero lleva el candado cerrado al guardia para pedir permiso de entrar a la bóveda.",
          exactAction: "Completa: response_type='code', client_id='lab-pkce-client', redirect_uri exacta con '/' final (<basePath>/callback/), scope='profile:read products:read', state aleatorio, code_challenge y code_challenge_method='S256'. Advertencia: NO pegues el code_verifier aquí.",
        },
        {
          title: "3. Identificarte y recibir el boleto (Login → /callback)",
          analogy: "Tú te identificas ante el guardia y él te entrega un boleto temporal junto con tu contraseña de recibo.",
          exactAction: "Ingresa tu username (parte antes de @) y tu hash SHA256('DEVSECGR2SW' + email + codigo_unico). En /callback, verifica que state coincida y copia el code manualmente.",
        },
        {
          title: "4. Canjear boleto + llave (POST /token)",
          analogy: "El mensajero vuelve con el boleto y la llave secreta original; el guardia comprueba que la llave abre el candado y entrega el pase VIP.",
          exactAction: "En /token elige grant_type='authorization_code', pega code, client_id='lab-pkce-client', redirect_uri exacta y code_verifier (sin client_secret).",
        },
        {
          title: "5. Renovar el pase VIP (POST /refresh)",
          analogy: "Cuando el pase VIP vence, usas el cupón de renovación para obtener un pase nuevo sin volver a hacer fila.",
          exactAction: "En /refresh pega únicamente el refresh_token (no el access_token). Cada uso rota el refresh_token e invalida el anterior.",
        },
        {
          title: "6. Abrir la bóveda (GET /api/profile y /api/products)",
          analogy: "Muestras el pase VIP en la puerta de la bóveda para leer tu perfil y el catálogo de productos.",
          exactAction: "En /api/profile y /api/products escribe 'Bearer <access_token>' en el header Authorization.",
        },
      ],
      postmanSteps: [
        {
          name: "POST /token (Canjear code + PKCE)",
          methodLocal: "POST http://127.0.0.1:8000/token",
          methodWeb: "POST https://domenicasanchez.github.io/OAuth-Flow/token/",
          params: "Ninguno",
          auth: "No Auth (cliente público)",
          headers: "Content-Type: application/x-www-form-urlencoded",
          body: "x-www-form-urlencoded → grant_type=authorization_code, client_id=lab-pkce-client, code=..., redirect_uri=..., code_verifier=...",
        },
        {
          name: "POST /refresh (Renovar access_token)",
          methodLocal: "POST http://127.0.0.1:8000/refresh",
          methodWeb: "POST https://domenicasanchez.github.io/OAuth-Flow/refresh/",
          params: "Ninguno",
          auth: "No Auth",
          headers: "Content-Type: application/json",
          body: 'raw → JSON → {"refresh_token": "eyJ..."}',
        },
        {
          name: "GET /api/profile y /api/products",
          methodLocal: "GET http://127.0.0.1:8001/api/profile",
          methodWeb: "GET https://domenicasanchez.github.io/OAuth-Flow/api/profile/",
          params: "Ninguno",
          auth: "Bearer Token → pega solo eyJ... (SIN escribir la palabra Bearer)",
          headers: "Accept: application/json",
          body: "Ninguno",
        },
      ],
      postmanChecklist: [
        "400 invalid_grant: el code ya fue usado (un solo uso), expiró (300s) o code_verifier no corresponde al code_challenge.",
        "400 invalid_grant por redirect_uri: verifica que no sobre ni falte una barra '/' al final respecto al usado en /authorize.",
        "401 Unauthorized en /api/*: el token expiró o escribiste 'Bearer Bearer eyJ...' (en la pestaña Bearer Token de Postman se pega solo eyJ...).",
      ],
      fundamentals: [
        "Roles: User, Client (público o confidencial), Authorization Server y Resource Server.",
        "Bearer Tokens (RFC 6750) y Refresh Tokens con rotación en POST /refresh.",
        "Errores estándar: 400 invalid_grant, 401 Unauthorized, 403 Forbidden.",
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
        ["redirect_uri", "<auth_url>/callback/"],
        ["scopes", "profile:read products:read"],
        ["grant_type", "authorization_code (y refresh_token en /refresh)"],
        ["response_type", "code (con code_challenge_method=S256)"],
      ],
      curl: `curl -s -X POST "http://127.0.0.1:8000/token" \\\n  -d "grant_type=authorization_code" \\\n  -d "client_id=lab-pkce-client" \\\n  -d "code=<CODE>" \\\n  -d "redirect_uri=http://127.0.0.1:8000/callback" \\\n  -d "code_verifier=<VERIFIER>"`,
      postman: "Usa la carpeta 'Lab 2 — Authorization Code + PKCE' en backend_local/postman/.",
      python: `import requests\ntokens = requests.post("http://127.0.0.1:8000/token", data={"grant_type": "authorization_code", "client_id": "lab-pkce-client", "code": "<CODE>", "redirect_uri": "http://127.0.0.1:8000/callback", "code_verifier": "<VERIFIER>"}).json()\nprint(tokens)`,
      devtools: [
        "Activar 'Preserve log' en Network para ver el 302 Found.",
        "Confirmar que code_verifier NO viaja en GET /authorize.",
        "Verificar Cache-Control: no-store en POST /token.",
      ],
      pitfalls: [
        "redirect_uri debe coincidir exactamente entre /authorize y /token.",
        "El code es de un solo uso; repetir POST /token devuelve 400 invalid_grant.",
        "No confundir code_challenge (hash) con code_verifier (secreto original).",
      ],
      resources: [
        ["RFC 6749", "https://datatracker.ietf.org/doc/html/rfc6749"],
        ["RFC 7636 (PKCE)", "https://datatracker.ietf.org/doc/html/rfc7636"],
        ["RFC 6750 (Bearer)", "https://datatracker.ietf.org/doc/html/rfc6750"],
        ["RFC 9700", "https://datatracker.ietf.org/doc/html/rfc9700"],
        ["OAuth 2.1", "https://oauth.net/2.1/"],
      ],
    },

    authcode: {
      id: "authcode",
      title: "2. Authorization Code (Cliente Confidencial)",
      badge: { text: "Confidencial", cls: "badge-blue" },
      summary:
        "Analogía del huésped y el conserje: tú recibes un ticket temporal en recepción (code) tras identificarte, y luego el servidor del hotel (Client backend) va por la puerta trasera y cambia ese ticket usando la llave maestra del hotel (client_secret) que ningún cliente ve.",
      doubleSteps: [
        {
          title: "1. Pedir autorización (GET /authorize)",
          analogy: "El conserje te envía a recepción con una solicitud firmada con tu número de recibo (state).",
          exactAction: "Completa response_type='code', client_id='lab-web-client', redirect_uri exacta (<basePath>/callback/), scope='profile:read products:read' y state aleatorio.",
        },
        {
          title: "2. Login y recepción del ticket (/authorize → /callback)",
          analogy: "Te identificas en recepción y obtienes el ticket temporal (code).",
          exactAction: "Ingresa tu username y hash SHA-256. Copia el code desde /callback y valida que state coincida.",
        },
        {
          title: "3. Canjear ticket con llave maestra (POST /token)",
          analogy: "El backend entrega el ticket + client_secret por el canal privado.",
          exactAction: "En /token usa grant_type='authorization_code', client_id='lab-web-client', client_secret='lab-web-secret', code y redirect_uri exacta.",
        },
        {
          title: "4. Consumir API y renovar (/api/* y /refresh)",
          analogy: "Usas tu pase VIP en la bóveda o el cupón de renovación.",
          exactAction: "Usa 'Bearer <access_token>' en /api/profile y /api/products.",
        },
      ],
      postmanSteps: [
        {
          name: "POST /token (Confidencial)",
          methodLocal: "POST http://127.0.0.1:8000/token",
          methodWeb: "POST https://domenicasanchez.github.io/OAuth-Flow/token/",
          params: "Ninguno",
          auth: "No Auth (si envías secreto en body) o Basic Auth (client_id / client_secret)",
          headers: "Content-Type: application/x-www-form-urlencoded",
          body: "x-www-form-urlencoded → grant_type=authorization_code, client_id=lab-web-client, client_secret=lab-web-secret, code=..., redirect_uri=...",
        },
      ],
      postmanChecklist: [
        "401 invalid_client: client_secret incorrecto o faltante.",
        "400 invalid_grant: code ya utilizado o redirect_uri distinto.",
      ],
      fundamentals: [
        "El client_secret solo vive en el backend (nunca en navegador).",
        "Emite access_token + refresh_token; code de un solo uso (máx. 10 min).",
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
        ["client_type", "confidential"],
        ["redirect_uri", "<auth_url>/callback/"],
        ["scopes", "profile:read products:read"],
        ["grant_type", "authorization_code"],
        ["response_type", "code"],
      ],
      curl: `curl -s -X POST "http://127.0.0.1:8000/token" \\\n  -d "grant_type=authorization_code" -d "client_id=lab-web-client" -d "client_secret=<SECRET>" -d "code=<CODE>" -d "redirect_uri=http://127.0.0.1:8000/callback"`,
      postman: "Carpeta 'Lab 1 — Authorization Code' en backend_local/postman/.",
      python: `import requests\nr = requests.post("http://127.0.0.1:8000/token", data={"grant_type": "authorization_code", "client_id": "lab-web-client", "client_secret": "lab-web-secret", "code": "<CODE>", "redirect_uri": "http://127.0.0.1:8000/callback"})\nprint(r.json())`,
      devtools: ["Activar 'Preserve log' para ver el 302.", "Confirmar que client_secret nunca aparece en el frontend."],
      pitfalls: ["No exponer client_secret en SPA/móvil.", "Validar state contra CSRF."],
      resources: [
        ["RFC 6749 §4.1", "https://datatracker.ietf.org/doc/html/rfc6749#section-4.1"],
        ["RFC 9700", "https://datatracker.ietf.org/doc/html/rfc9700"],
      ],
    },

    m2m: {
      id: "m2m",
      title: "3. Client Credentials (M2M)",
      badge: { text: "M2M", cls: "badge-amber" },
      summary:
        "Analogía del camión de reparto corporativo: la empresa (Client) muestra su credencial corporativa directamente en la puerta de seguridad para retirar mercancía autorizada, sin representar a ningún usuario humano.",
      doubleSteps: [
        {
          title: "1. Autenticación directa del servicio (POST /token)",
          analogy: "El camión muestra su ID y secreto corporativo directamente al guardia.",
          exactAction: "En /token usa grant_type='client_credentials', client_id='lab-m2m-client', client_secret='lab-m2m-secret' y scope='products:read'.",
        },
        {
          title: "2. Recibir pase sin cupón de renovación",
          analogy: "El guardia entrega solo el pase temporal; cuando venza, el camión vuelve a mostrar su credencial corporativa.",
          exactAction: "Verifica que la respuesta NO contiene refresh_token y copia el access_token.",
        },
        {
          title: "3. Consultar productos y probar 403",
          analogy: "El pase solo abre el pasillo de productos, no la oficina de perfiles de usuario.",
          exactAction: "Llama a /api/products (200 OK) y prueba /api/profile para ver 403 Forbidden.",
        },
      ],
      postmanSteps: [
        {
          name: "POST /token (M2M)",
          methodLocal: "POST http://127.0.0.1:8000/token",
          methodWeb: "POST https://domenicasanchez.github.io/OAuth-Flow/token/",
          params: "Ninguno",
          auth: "No Auth (o Basic Auth con client_id / client_secret)",
          headers: "Content-Type: application/x-www-form-urlencoded",
          body: "x-www-form-urlencoded → grant_type=client_credentials, client_id=lab-m2m-client, client_secret=lab-m2m-secret, scope=products:read",
        },
      ],
      postmanChecklist: [
        "400 invalid_scope: si pides 'profile:read', lab-m2m-client no lo tiene permitido.",
        "403 Forbidden: llamar a /api/profile con token M2M.",
      ],
      fundamentals: ["Sin usuario ni /authorize.", "No emite refresh_token.", "Menor privilegio en scopes."],
      actors: ["Client (Servicio)", "Auth Server", "Resource Server"],
      seqSteps: [
        { from: 0, to: 1, label: "POST /token (client_credentials + secret)", channel: "back" },
        { from: 1, to: 0, label: "200 access_token (sin refresh_token)", channel: "res" },
        { from: 0, to: 2, label: "GET /api/products (Bearer)", channel: "back" },
      ],
      envTable: [
        ["Authorization Server", "http://127.0.0.1:8000 (local) / <basePath> (web)"],
        ["Resource Server", "http://127.0.0.1:8001 (local) / <basePath> (web)"],
        ["client_id", "lab-m2m-client"],
        ["client_type", "confidential"],
        ["redirect_uri", "No aplica"],
        ["scopes", "products:read"],
        ["grant_type", "client_credentials"],
        ["response_type", "No aplica"],
      ],
      curl: `curl -s -X POST "http://127.0.0.1:8000/token" -d "grant_type=client_credentials" -d "client_id=lab-m2m-client" -d "client_secret=<SECRET>" -d "scope=products:read"`,
      postman: "Carpeta 'Lab 3 — Client Credentials (M2M)' en backend_local/postman/.",
      python: `import requests\nprint(requests.post("http://127.0.0.1:8000/token", data={"grant_type": "client_credentials", "client_id": "lab-m2m-client", "client_secret": "lab-m2m-secret", "scope": "products:read"}).json())`,
      devtools: ["Confirmar ausencia de refresh_token en la respuesta."],
      pitfalls: ["Nunca usar en navegador o apps móviles."],
      resources: [["RFC 6749 §4.4", "https://datatracker.ietf.org/doc/html/rfc6749#section-4.4"]],
    },

    device: {
      id: "device",
      title: "4. Device Code (RFC 8628)",
      badge: { text: "RFC 8628", cls: "badge-blue" },
      summary:
        "Analogía del televisor y el teléfono: la Smart TV no tiene teclado cómodo, así que pide al guardia un código corto (user_code) para mostrar en pantalla y un código largo secreto (device_code) para ir preguntando cada 5 segundos si ya aprobaste desde tu teléfono.",
      doubleSteps: [
        {
          title: "1. Pedir códigos (POST /device/code)",
          analogy: "El televisor pide un código corto para ti y un ticket secreto para él.",
          exactAction: "En /device/code envía client_id='lab-device-client' y scope='profile:read products:read'.",
        },
        {
          title: "2. Copiar user_code y device_code",
          analogy: "El televisor muestra el código corto en pantalla.",
          exactAction: "Copia manualmente user_code (para /device) y device_code (para /token).",
        },
        {
          title: "3. Vincular en otro navegador (/device)",
          analogy: "Desde tu teléfono entras a /device, escribes el código corto y autorizas.",
          exactAction: "Abre /device en otra pestaña, escribe user_code, autentícate y pulsa Autorizar.",
        },
        {
          title: "4. Hacer polling en POST /token",
          analogy: "El televisor pregunta al guardia si ya aprobaste, respetando el tiempo de espera (interval).",
          exactAction: "En /token usa grant_type='urn:ietf:params:oauth:grant-type:device_code', client_id='lab-device-client' y device_code. Antes de aprobar verás 400 authorization_pending.",
        },
      ],
      postmanSteps: [
        {
          name: "1. POST /device/code",
          methodLocal: "POST http://127.0.0.1:8000/device/code",
          methodWeb: "POST https://domenicasanchez.github.io/OAuth-Flow/device/code/",
          params: "Ninguno",
          auth: "No Auth",
          headers: "Content-Type: application/x-www-form-urlencoded",
          body: "x-www-form-urlencoded → client_id=lab-device-client, scope=profile:read products:read",
        },
        {
          name: "2. POST /token (Polling)",
          methodLocal: "POST http://127.0.0.1:8000/token",
          methodWeb: "POST https://domenicasanchez.github.io/OAuth-Flow/token/",
          params: "Ninguno",
          auth: "No Auth",
          headers: "Content-Type: application/x-www-form-urlencoded",
          body: "x-www-form-urlencoded → grant_type=urn:ietf:params:oauth:grant-type:device_code, client_id=lab-device-client, device_code=...",
        },
      ],
      postmanChecklist: [
        "400 authorization_pending: normal antes de aprobar en /device.",
        "400 slow_down: esperaste menos de 5 segundos entre intentos.",
      ],
      fundamentals: ["Separa user_code (humano) de device_code (dispositivo).", "Respetar interval (5s)."],
      actors: ["User (Móvil)", "Client (TV/CLI)", "Auth Server", "Resource Server"],
      seqSteps: [
        { from: 1, to: 2, label: "POST /device/code", channel: "back" },
        { from: 2, to: 1, label: "device_code + user_code + interval", channel: "res" },
        { from: 0, to: 2, label: "Abrir /device e ingresar user_code", channel: "front" },
        { from: 1, to: 2, label: "POST /token (polling device_code)", channel: "back" },
        { from: 2, to: 1, label: "200 access_token + refresh_token", channel: "res" },
      ],
      envTable: [
        ["Authorization Server", "http://127.0.0.1:8000 (local) / <basePath> (web)"],
        ["Resource Server", "http://127.0.0.1:8001 (local) / <basePath> (web)"],
        ["client_id", "lab-device-client"],
        ["client_type", "public"],
        ["redirect_uri", "No aplica"],
        ["scopes", "profile:read products:read"],
        ["grant_type", "urn:ietf:params:oauth:grant-type:device_code"],
        ["response_type", "No aplica"],
      ],
      curl: `curl -s -X POST "http://127.0.0.1:8000/device/code" -d "client_id=lab-device-client" -d "scope=profile:read products:read"`,
      postman: "Carpeta 'Lab 6 — Device Code (RFC 8628)' en backend_local/postman/.",
      python: `import requests\ndc = requests.post("http://127.0.0.1:8000/device/code", data={"client_id": "lab-device-client", "scope": "profile:read products:read"}).json()\nprint(dc["user_code"], dc["verification_uri"])`,
      devtools: ["Observar 400 authorization_pending y 400 slow_down."],
      pitfalls: ["No confundir user_code con device_code."],
      resources: [["RFC 8628", "https://datatracker.ietf.org/doc/html/rfc8628"]],
    },

    implicit: {
      id: "implicit",
      title: "5. Implicit Flow (Deprecated)",
      badge: { text: "DEPRECATED", cls: "badge-red" },
      summary:
        "Analogía de la ventanilla abierta: en lugar de darte un boleto cerrado para canjear adentro, el guardia saca el pase VIP directo por la ventana (#access_token=...) a la vista de cualquiera (historial del navegador, Referer, extensiones).",
      doubleSteps: [
        {
          title: "1. Pedir token en URL (GET /authorize)",
          analogy: "Pides el pase directamente por la ventanilla.",
          exactAction: "Completa response_type='token', client_id='lab-implicit-client', redirect_uri (<basePath>/callback/), scope='profile:read products:read' y state.",
        },
        {
          title: "2. Leer #access_token en /callback",
          analogy: "Recibes el pase pegado en el fragmento # de la URL, sin boleto intermedio ni cupón de renovación.",
          exactAction: "Autentícate en /authorize, copia el access_token desde #access_token=... y úsalo en /api/profile.",
        },
      ],
      postmanSteps: [
        {
          name: "GET /authorize (response_type=token)",
          methodLocal: "GET http://127.0.0.1:8000/authorize?response_type=token&...",
          methodWeb: "GET https://domenicasanchez.github.io/OAuth-Flow/authorize/?response_type=token&...",
          params: "response_type=token, client_id=lab-implicit-client, redirect_uri, scope, state",
          auth: "No Auth",
          headers: "Ninguno",
          body: "Ninguno",
        },
      ],
      postmanChecklist: ["No existe POST /token ni refresh_token en flujo Implicit."],
      fundamentals: ["Eliminado en OAuth 2.1.", "Sin refresh_token.", "Token expuesto en fragmento #."],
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
        ["redirect_uri", "<auth_url>/callback/"],
        ["scopes", "profile:read products:read"],
        ["grant_type", "No usa POST /token"],
        ["response_type", "token"],
      ],
      curl: `curl -i "http://127.0.0.1:8001/api/profile" -H "Authorization: Bearer <ACCESS_TOKEN_DEL_FRAGMENTO>"`,
      postman: "Desactiva redirects automáticos en Postman para ver el header Location con #access_token=...",
      python: `# El flujo Implicit está deprecado; usa Authorization Code + PKCE en su lugar.`,
      devtools: ["Verificar que el token aparece tras '#' en la URL y queda en el historial."],
      pitfalls: ["Vulnerable a filtración por Referer, historial y open redirectors."],
      resources: [["RFC 9700", "https://datatracker.ietf.org/doc/html/rfc9700"]],
    },

    ropc: {
      id: "ropc",
      title: "6. Resource Owner Password (Deprecated)",
      badge: { text: "DEPRECATED", cls: "badge-red" },
      summary:
        "Analogía de entregar tu PIN bancario: en lugar de identificarte tú con el guardia, le entregas tu usuario y contraseña directamente a la aplicación cliente para que ella hable con el guardia.",
      doubleSteps: [
        {
          title: "1. Entregar credenciales al cliente",
          analogy: "Le das tu llave personal directamente al mensajero.",
          exactAction: "Ingresa tu username y hash SHA-256 en el Paso 1.",
        },
        {
          title: "2. Enviar grant_type=password en POST /token",
          analogy: "El mensajero presenta tu usuario y contraseña al guardia.",
          exactAction: "En /token usa grant_type='password', client_id='lab-ropc-client', username, password (SHA-256) y scope='profile:read products:read'.",
        },
      ],
      postmanSteps: [
        {
          name: "POST /token (grant_type=password)",
          methodLocal: "POST http://127.0.0.1:8000/token",
          methodWeb: "POST https://domenicasanchez.github.io/OAuth-Flow/token/",
          params: "Ninguno",
          auth: "No Auth",
          headers: "Content-Type: application/x-www-form-urlencoded",
          body: "x-www-form-urlencoded → grant_type=password, client_id=lab-ropc-client, username=..., password=..., scope=profile:read products:read",
        },
      ],
      postmanChecklist: ["400 invalid_grant: username o password SHA-256 incorrectos."],
      fundamentals: ["Eliminado en OAuth 2.1.", "Sin MFA ni SSO.", "Alto riesgo si el cliente es comprometido."],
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
        ["response_type", "No aplica"],
      ],
      curl: `curl -s -X POST "http://127.0.0.1:8000/token" -d "grant_type=password" -d "client_id=lab-ropc-client" -d "username=<USER>" -d "password=<SHA256>" -d "scope=profile:read products:read"`,
      postman: "Carpeta 'Lab 5 — Resource Owner Password (Deprecated)' en backend_local/postman/.",
      python: `import requests\nprint(requests.post("http://127.0.0.1:8000/token", data={"grant_type": "password", "client_id": "lab-ropc-client", "username": "<USER>", "password": "<SHA256>", "scope": "profile:read products:read"}).json())`,
      devtools: ["Confirmar que las credenciales viajan directo en POST /token sin /authorize."],
      pitfalls: ["Rompe la delegación de OAuth 2.0."],
      resources: [["RFC 9700", "https://datatracker.ietf.org/doc/html/rfc9700"]],
    },
  };

  global.OAuthGuides = {
    GUIDES,
    ORDER: ["pkce", "authcode", "m2m", "device", "implicit", "ropc"],
    buildSequenceSvg,
  };
})(window);
