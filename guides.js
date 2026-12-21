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
        "Flujo estándar moderno para apps públicas y confidenciales: protege el intercambio del código con una llave secreta efímera que nunca sale al navegador.",
      actorCards: [
        { icon: "user", role: "User", alias: "Tú = Dueño" },
        { icon: "client", role: "Client", alias: "App = Mensajero" },
        { icon: "auth", role: "Auth Server", alias: "Guardia" },
        { icon: "vault", role: "Resource Server", alias: "Bóveda" },
      ],
      artifactChips: [
        ["llave secreta", "code_verifier"],
        ["candado", "code_challenge"],
        ["boleto", "code"],
        ["recibo", "state"],
        ["pase VIP", "access_token"],
        ["cupón", "refresh_token"],
      ],
      doubleSteps: [
        {
          title: "Par PKCE",
          methodBadge: "LOCAL",
          channel: "back",
          analogy: "Creas tu llave secreta y cierras el candado con SHA-256 para que nadie pueda copiar la llave viendo el candado.",
          exactAction: "En Herramientas → PKCE y State genera <code>code_verifier</code> (43–128 chars) y <code>code_challenge</code> (S256). Pégalos en el Paso 1 y pulsa Validar PKCE.",
        },
        {
          title: "Pedir permiso",
          methodBadge: "GET /authorize",
          channel: "front",
          analogy: "El mensajero lleva el candado cerrado al guardia para pedir permiso de entrar a la bóveda.",
          exactAction: "Completa <code>response_type=code</code>, <code>client_id=lab-pkce-client</code>, <code>redirect_uri</code> exacta, <code>scope=profile:read products:read</code>, <code>state</code>, <code>code_challenge</code> y <code>code_challenge_method=S256</code>. No envíes <code>code_verifier</code> aquí.",
        },
        {
          title: "Login y /callback",
          methodBadge: "302 /callback",
          channel: "front",
          analogy: "Tú te identificas ante el guardia y él te entrega un boleto temporal junto con tu contraseña de recibo.",
          exactAction: "Inicia sesión con tu <code>username</code> y hash SHA-256. En <code>/callback</code> valida <code>state</code> y copia el <code>code</code> manualmente.",
        },
        {
          title: "Canjear boleto + llave",
          methodBadge: "POST /token",
          channel: "back",
          analogy: "El mensajero vuelve por la puerta trasera con el boleto y la llave original; el guardia verifica que abre el candado y entrega el pase VIP.",
          exactAction: "En <code>/token</code> envía <code>grant_type=authorization_code</code>, <code>code</code>, <code>client_id=lab-pkce-client</code>, <code>redirect_uri</code> y <code>code_verifier</code> (sin <code>client_secret</code>).",
        },
        {
          title: "Renovar pase VIP",
          methodBadge: "POST /refresh",
          channel: "back",
          analogy: "Cuando el pase VIP vence, usas el cupón de renovación para obtener uno nuevo sin volver a hacer fila.",
          exactAction: "En <code>/refresh</code> pega el <code>refresh_token</code> (no el <code>access_token</code>). Cada uso rota el cupón.",
        },
        {
          title: "Abrir la bóveda",
          methodBadge: "GET /api/*",
          channel: "res",
          analogy: "Muestras el pase VIP en la puerta de la bóveda para leer tu perfil y el catálogo.",
          exactAction: "En <code>/api/profile</code> y <code>/api/products</code> ingresa <code>Bearer &lt;access_token&gt;</code> en <code>Authorization</code>.",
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
        "Flujo clásico para aplicaciones con backend propio capaz de guardar una llave maestra (client_secret) lejos del navegador.",
      actorCards: [
        { icon: "user", role: "User", alias: "Tú = Huésped" },
        { icon: "client", role: "Client (Backend)", alias: "Conserje" },
        { icon: "auth", role: "Auth Server", alias: "Recepción" },
        { icon: "vault", role: "Resource Server", alias: "Bóveda" },
      ],
      artifactChips: [
        ["llave maestra", "client_secret"],
        ["boleto", "code"],
        ["recibo", "state"],
        ["pase VIP", "access_token"],
        ["cupón", "refresh_token"],
      ],
      doubleSteps: [
        {
          title: "Pedir autorización",
          methodBadge: "GET /authorize",
          channel: "front",
          analogy: "El conserje te envía a recepción con una solicitud y tu número de recibo.",
          exactAction: "Completa <code>response_type=code</code>, <code>client_id=lab-web-client</code>, <code>redirect_uri</code> exacta, <code>scope=profile:read products:read</code> y <code>state</code>.",
        },
        {
          title: "Login y /callback",
          methodBadge: "302 /callback",
          channel: "front",
          analogy: "Te identificas en recepción y obtienes un boleto temporal de un solo uso.",
          exactAction: "Inicia sesión con tu <code>username</code> y hash SHA-256. Copia el <code>code</code> en <code>/callback</code> y verifica <code>state</code>.",
        },
        {
          title: "Canjear con secreto",
          methodBadge: "POST /token",
          channel: "back",
          analogy: "El backend entrega el boleto junto con la llave maestra del hotel por la puerta trasera.",
          exactAction: "En <code>/token</code> usa <code>grant_type=authorization_code</code>, <code>client_id=lab-web-client</code>, <code>client_secret=lab-web-secret</code>, <code>code</code> y <code>redirect_uri</code>.",
        },
        {
          title: "Renovar sesión",
          methodBadge: "POST /refresh",
          channel: "back",
          analogy: "Usas el cupón de renovación para conseguir un nuevo pase VIP sin pedir login otra vez.",
          exactAction: "En <code>/refresh</code> pega el <code>refresh_token</code> devuelto por <code>POST /token</code>.",
        },
        {
          title: "Consumir API",
          methodBadge: "GET /api/*",
          channel: "res",
          analogy: "Presentas el pase VIP en la bóveda para leer tus datos.",
          exactAction: "Usa <code>Bearer &lt;access_token&gt;</code> en <code>/api/profile</code> y <code>/api/products</code>.",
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
        "Autenticación directa máquina a máquina entre dos servicios backend, sin intervención de usuario humano.",
      actorCards: [
        { icon: "client", role: "Client (Servicio)", alias: "Camión corporativo" },
        { icon: "auth", role: "Auth Server", alias: "Guardia" },
        { icon: "vault", role: "Resource Server", alias: "Bodega" },
      ],
      artifactChips: [
        ["credencial", "client_id + client_secret"],
        ["pase temporal", "access_token"],
        ["sin cupón", "sin refresh_token"],
      ],
      doubleSteps: [
        {
          title: "Autenticación directa",
          methodBadge: "POST /token",
          channel: "back",
          analogy: "El camión muestra su ID y secreto corporativo directamente al guardia (sin usuario).",
          exactAction: "En <code>/token</code> envía <code>grant_type=client_credentials</code>, <code>client_id=lab-m2m-client</code>, <code>client_secret=lab-m2m-secret</code> y <code>scope=products:read</code>.",
        },
        {
          title: "Access Token (sin refresh)",
          methodBadge: "200 OK",
          channel: "res",
          analogy: "El guardia entrega solo un pase temporal; cuando venza, el camión vuelve a mostrar su credencial corporativa.",
          exactAction: "Verifica que la respuesta <strong>NO</strong> incluye <code>refresh_token</code> y copia el <code>access_token</code>.",
        },
        {
          title: "Consultar productos",
          methodBadge: "GET /api/products",
          channel: "res",
          analogy: "El pase solo abre el pasillo de productos, no la oficina de perfiles de usuario.",
          exactAction: "Envía <code>Bearer &lt;access_token&gt;</code> a <code>/api/products</code> (200) y prueba <code>/api/profile</code> (403 Forbidden).",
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
        "Flujo para dispositivos sin navegador cómodo (Smart TV, CLI, IoT) donde el usuario aprueba desde otro dispositivo.",
      actorCards: [
        { icon: "user", role: "User (Móvil)", alias: "Tú con tu teléfono" },
        { icon: "device", role: "Client (TV/CLI)", alias: "Televisor" },
        { icon: "auth", role: "Auth Server", alias: "Guardia" },
        { icon: "vault", role: "Resource Server", alias: "Bóveda" },
      ],
      artifactChips: [
        ["código corto", "user_code"],
        ["ticket polling", "device_code"],
        ["espera", "interval (5s)"],
        ["pase VIP", "access_token"],
      ],
      doubleSteps: [
        {
          title: "Solicitar códigos",
          methodBadge: "POST /device/code",
          channel: "back",
          analogy: "El televisor pide un código corto para mostrarte y un ticket secreto para consultar.",
          exactAction: "En <code>/device/code</code> envía <code>client_id=lab-device-client</code> y <code>scope=profile:read products:read</code>.",
        },
        {
          title: "Mostrar user_code",
          methodBadge: "UI",
          channel: "res",
          analogy: "El televisor muestra el código corto en pantalla para que lo lleves a tu teléfono.",
          exactAction: "Copia manualmente <code>user_code</code> (para <code>/device</code>) y <code>device_code</code> (para <code>/token</code>).",
        },
        {
          title: "Aprobar en /device",
          methodBadge: "POST /device",
          channel: "front",
          analogy: "Desde tu teléfono entras a la puerta de verificación, escribes el código corto y autorizas.",
          exactAction: "Abre <code>/device</code>, escribe <code>user_code</code>, autentícate con tu <code>username</code> + SHA-256 y pulsa Autorizar.",
        },
        {
          title: "Polling al servidor",
          methodBadge: "POST /token",
          channel: "back",
          analogy: "El televisor pregunta al guardia cada 5 segundos si ya aprobaste.",
          exactAction: "En <code>/token</code> usa <code>grant_type=urn:ietf:params:oauth:grant-type:device_code</code>, <code>client_id</code> y <code>device_code</code> (verás <code>authorization_pending</code> o <code>slow_down</code> antes de aprobar).",
        },
        {
          title: "Recibir tokens",
          methodBadge: "200 OK",
          channel: "res",
          analogy: "Una vez aprobado, el guardia entrega el pase VIP y el cupón de renovación.",
          exactAction: "Copia el <code>access_token</code> (y <code>refresh_token</code>) de la respuesta.",
        },
        {
          title: "Consumir API",
          methodBadge: "GET /api/*",
          channel: "res",
          analogy: "El televisor entra a la bóveda usando su pase VIP.",
          exactAction: "Envía <code>Bearer &lt;access_token&gt;</code> a <code>/api/profile</code> y <code>/api/products</code>.",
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
        "Flujo obsoleto eliminado en OAuth 2.1: expone el access_token directamente en el fragmento # de la URL sin usar code ni refresh_token.",
      actorCards: [
        { icon: "user", role: "User", alias: "Tú" },
        { icon: "client", role: "Client (SPA)", alias: "Navegador" },
        { icon: "auth", role: "Auth Server", alias: "Ventanilla abierta" },
        { icon: "vault", role: "Resource Server", alias: "Bóveda" },
      ],
      artifactChips: [
        ["token directo", "response_type=token"],
        ["expuesto en URL", "#access_token=..."],
        ["riesgo", "sin refresh_token"],
      ],
      doubleSteps: [
        {
          title: "Pedir token directo",
          methodBadge: "GET /authorize",
          channel: "front",
          analogy: "Pides el pase VIP directamente por la ventanilla de la calle sin boleto cerrado.",
          exactAction: "Completa <code>response_type=token</code>, <code>client_id=lab-implicit-client</code>, <code>redirect_uri</code>, <code>scope</code> y <code>state</code>.",
        },
        {
          title: "Login de usuario",
          methodBadge: "POST /authorize",
          channel: "front",
          analogy: "Te identificas frente a la ventanilla abierta.",
          exactAction: "Ingresa tu <code>username</code> y hash SHA-256 en <code>/authorize</code>.",
        },
        {
          title: "Token en fragmento #",
          methodBadge: "#access_token (Riesgo)",
          channel: "warn",
          analogy: "El guardia saca el pase VIP directo por la ventana a la vista de cualquiera (historial, Referer, extensiones).",
          exactAction: "Copia el <code>access_token</code> desde <code>#access_token=...</code> en <code>/callback</code>. No hay <code>POST /token</code> ni <code>refresh_token</code>.",
        },
        {
          title: "Consumir API",
          methodBadge: "GET /api/*",
          channel: "res",
          analogy: "Usas el pase expuesto para entrar a la bóveda.",
          exactAction: "Envía <code>Bearer &lt;access_token&gt;</code> a <code>/api/profile</code>.",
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
        "Flujo obsoleto eliminado en OAuth 2.1: el usuario entrega su contraseña directamente a la aplicación cliente.",
      actorCards: [
        { icon: "user", role: "User", alias: "Tú (das tu PIN)" },
        { icon: "client", role: "Client", alias: "App con tu clave" },
        { icon: "auth", role: "Auth Server", alias: "Guardia" },
        { icon: "vault", role: "Resource Server", alias: "Bóveda" },
      ],
      artifactChips: [
        ["riesgo directo", "username + password"],
        ["grant", "grant_type=password"],
        ["pase VIP", "access_token"],
      ],
      doubleSteps: [
        {
          title: "Entregar credenciales",
          methodBadge: "INPUT",
          channel: "warn",
          analogy: "Le das el PIN de tu tarjeta bancaria a un comercio en lugar de ingresarlo tú.",
          exactAction: "En el Paso 1 del Lab ingresa tu <code>username</code> y hash SHA-256 directamente en la app.",
        },
        {
          title: "Enviar grant_type=password",
          methodBadge: "POST /token",
          channel: "back",
          analogy: "La app presenta tu usuario y contraseña al guardia (sin /authorize).",
          exactAction: "En <code>/token</code> usa <code>grant_type=password</code>, <code>client_id=lab-ropc-client</code>, <code>username</code>, <code>password</code> y <code>scope=profile:read products:read</code>.",
        },
        {
          title: "Recibir access_token",
          methodBadge: "200 OK",
          channel: "res",
          analogy: "El guardia entrega el pase VIP y cupón de renovación.",
          exactAction: "Copia el <code>access_token</code> devuelto por <code>POST /token</code>.",
        },
        {
          title: "Consumir API",
          methodBadge: "GET /api/*",
          channel: "res",
          analogy: "La app entra a la bóveda con el pase VIP.",
          exactAction: "Envía <code>Bearer &lt;access_token&gt;</code> a <code>/api/profile</code> y <code>/api/products</code>.",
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
