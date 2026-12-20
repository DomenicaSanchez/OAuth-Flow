"use strict";

const AUTH_URL = "http://127.0.0.1:8000";
const RES_URL = "http://127.0.0.1:8001";
const STUDENT_STORAGE_KEY = "oauth_lab_student";
const STATE_STORAGE_KEY = "oauth_lab_state";
const THEME_STORAGE_KEY = "oauth_lab_theme";

const DEFAULT_LABS = () => ({
  lab1: {
    clientId: "lab-web-client",
    clientSecret: "lab-web-secret",
    redirectUri: `${AUTH_URL}/callback`,
    scope: "profile:read products:read",
    state: randomHex(10),
    code: "",
    lastUsedCode: "",
    accessToken: "",
    refreshToken: "",
    tokenType: "",
    expiresIn: "",
    grantedScope: "",
    selectedStep: 1,
  },
  lab2: {
    clientId: "lab-pkce-client",
    clientSecret: "",
    redirectUri: `${AUTH_URL}/callback`,
    scope: "profile:read products:read",
    state: randomHex(10),
    codeVerifier: "",
    codeChallenge: "",
    code: "",
    lastUsedCode: "",
    accessToken: "",
    refreshToken: "",
    tokenType: "",
    expiresIn: "",
    grantedScope: "",
    selectedStep: 1,
  },
  lab3: {
    clientId: "lab-m2m-client",
    clientSecret: "lab-m2m-secret",
    scope: "products:read",
    accessToken: "",
    refreshToken: "",
    tokenType: "",
    expiresIn: "",
    grantedScope: "",
    selectedStep: 1,
  },
  lab4: {
    clientId: "lab-implicit-client",
    redirectUri: `${AUTH_URL}/callback`,
    scope: "profile:read products:read",
    state: randomHex(10),
    accessToken: "",
    refreshToken: "",
    tokenType: "",
    expiresIn: "",
    grantedScope: "",
    selectedStep: 1,
  },
  lab5: {
    clientId: "lab-ropc-client",
    username: "",
    password: "",
    scope: "profile:read products:read",
    accessToken: "",
    refreshToken: "",
    tokenType: "",
    expiresIn: "",
    grantedScope: "",
    selectedStep: 1,
  },
  lab6: {
    clientId: "lab-device-client",
    scope: "profile:read products:read",
    deviceCode: "",
    userCode: "",
    verificationUri: "",
    interval: 5,
    expiresInDevice: "",
    accessToken: "",
    refreshToken: "",
    tokenType: "",
    expiresIn: "",
    grantedScope: "",
    selectedStep: 1,
  },
});

const appState = {
  activeLab: "lab2",
  labViewMode: "grid", // "grid" | "detail"
  detailTab: "action", // "action" | "hints" | "security"
  activeTool: "pkce",
  snippetEp: "authorize",
  stepHints: {},
  endpointHints: {},
  student: { email: "", username: "", passwordHash: "", registered: false },
  labs: DEFAULT_LABS(),
  lastHttpResponse: null,
};

const LAB_DEFS = {
  lab2: {
    title: "Authorization Code + PKCE",
    badge: { text: "Recomendado · Mi escenario", cls: "badge-green" },
    actors: ["Client (Público)", "Auth Server", "User", "Resource Server"],
    securityNotes: [
      "Usar siempre code_challenge_method=S256 (nunca 'plain').",
      "Generar code_verifier aleatorio de 43–128 chars y enviarlo solo en POST /token.",
      "OAuth 2.1 recomienda PKCE incluso para clientes confidenciales.",
      "Rotar refresh_token en cada llamada a POST /refresh.",
    ],
    debugTips: [
      "400 invalid_grant: code_verifier no coincide con code_challenge (S256) o el code ya se usó.",
      "400 en /authorize: se rechaza code_challenge_method=plain; siempre usa S256.",
      "POST /token canjea code + code_verifier; POST /refresh renueva usando refresh_token.",
    ],
    examKeyPoints: [
      "code_challenge = Base64URL(SHA-256(code_verifier)) sin padding y con método S256.",
      "El code_verifier nunca viaja en GET /authorize; solo en POST /token.",
      "POST /refresh rota el refresh_token y devuelve un nuevo access_token.",
    ],
  },
  lab1: {
    title: "Authorization Code",
    badge: { text: "Confidencial", cls: "badge-blue" },
    actors: ["Client (Backend)", "Auth Server", "User", "Resource Server"],
    securityNotes: [
      "Usar HTTPS en producción para proteger codes, credenciales y tokens.",
      "Validar el parámetro state en /callback para mitigar CSRF.",
      "Proteger client_secret únicamente en el backend (nunca en el navegador).",
      "Los authorization codes son de vida corta (máx. 10 min) y de un solo uso.",
    ],
    debugTips: [
      "401 Unauthorized en :8001: falta Authorization: Bearer, expiró o firma inválida.",
      "400 invalid_grant en /token: code ya usado (single-use) o redirect_uri no coincide.",
      "POST /token canjea code + client_secret; POST /refresh renueva con refresh_token.",
    ],
    examKeyPoints: [
      "Usa client_secret solo en el backend (cliente confidencial) al llamar a POST /token.",
      "El authorization_code es de un solo uso; state protege contra CSRF.",
      "Emite access_token + refresh_token para renovar sesiones.",
    ],
  },
  lab3: {
    title: "Client Credentials (M2M)",
    badge: { text: "M2M", cls: "badge-amber" },
    actors: ["Client (M2M)", "Auth Server", "Resource Server"],
    securityNotes: [
      "Uso exclusivo para clientes confidenciales (backend a backend).",
      "Rotar periódicamente client_secret.",
      "NO involucra usuario final y NO emite refresh_token.",
      "Aplicar principio de menor privilegio en los scopes.",
    ],
    debugTips: [
      "403 Forbidden en /api/profile: lab-m2m-client solo tiene scope products:read.",
      "No hay refresh_token: el cliente pide un nuevo access_token a POST /token cuando expira.",
      "401 invalid_client: client_id o client_secret incorrectos.",
    ],
    examKeyPoints: [
      "Flujo máquina a máquina (M2M) sin usuario final ni /authorize.",
      "Nunca emite refresh_token y solo debe usarse en clientes confidenciales.",
      "Menor privilegio: asignar únicamente los scopes necesarios.",
    ],
  },
  lab6: {
    title: "Device Code (RFC 8628)",
    badge: { text: "RFC 8628", cls: "badge-blue" },
    actors: ["Client (TV / CLI)", "Auth Server", "User (Otro dispositivo)"],
    securityNotes: [
      "Generar user_code corto con alta entropía y sin caracteres ambiguos.",
      "Aplicar rate limiting al polling respetando interval (slow_down).",
      "Establecer expiración razonable (ej. 900s / 15 min).",
      "Mostrar claramente verification_uri completa contra phishing.",
    ],
    debugTips: [
      "400 authorization_pending: normal mientras el usuario no apruebe el user_code en /device.",
      "400 slow_down: hiciste polling antes de cumplir interval (5s).",
      "400 access_denied / expired_token: el usuario rechazó o expiró el código.",
    ],
    examKeyPoints: [
      "Para dispositivos sin navegador o entrada limitada (Smart TV, CLI, IoT).",
      "Separa el dispositivo (device_code) del navegador donde se aprueba (user_code en /device).",
      "Respeta interval y usa grant_type=urn:ietf:params:oauth:grant-type:device_code.",
    ],
  },
  lab4: {
    title: "Implicit Flow",
    badge: { text: "DEPRECATED", cls: "badge-red" },
    actors: ["Client (SPA)", "Auth Server", "User"],
    securityNotes: [
      "Deprecado en favor de Authorization Code + PKCE y eliminado en OAuth 2.1.",
      "El access_token queda expuesto en el fragmento # de la URL (historial, Referer).",
      "No emite refresh_token para limitar el impacto de exposición.",
      "Vulnerable a inyección de tokens (token substitution).",
    ],
    debugTips: [
      "No hay refresh_token: emitirlo en el fragmento # agravaría el riesgo.",
      "401 Unauthorized: verifica que copiaste completo el access_token del fragmento #.",
      "Eliminado en OAuth 2.1; su reemplazo es Authorization Code + PKCE.",
    ],
    examKeyPoints: [
      "Usa response_type=token y devuelve el access_token en el fragmento # de la URL.",
      "No usa authorization_code ni emite refresh_token.",
      "Deprecado y eliminado en OAuth 2.1.",
    ],
  },
  lab5: {
    title: "Resource Owner Password",
    badge: { text: "DEPRECATED", cls: "badge-red" },
    actors: ["User", "Client", "Auth Server"],
    securityNotes: [
      "Deprecado en favor de Authorization Code + PKCE y eliminado en OAuth 2.1.",
      "El cliente accede directamente a la contraseña del usuario.",
      "No soporta MFA interactivo ni SSO/OIDC.",
      "Solo válido en migraciones legacy específicas.",
    ],
    debugTips: [
      "401 invalid_grant: estudiante no registrado o hash SHA-256 incorrecto.",
      "401/403 en :8001: verifica el Bearer token y el scope profile:read.",
      "Si el cliente es comprometido, el atacante roba contraseñas.",
    ],
    examKeyPoints: [
      "Usa grant_type=password enviando username y password directo a POST /token.",
      "El cliente accede directamente a la contraseña del usuario (alto riesgo).",
      "Deprecado y eliminado en OAuth 2.1.",
    ],
  },
};

/* ---------- Utilidades & Persistencia ---------- */
function randomHex(bytes = 10) {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  return Array.from(arr, (b) => b.toString(16).padStart(2, "0")).join("");
}

function generateCodeVerifier(length = 64) {
  const len = Math.max(43, Math.min(128, Number(length) || 64));
  const charset = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";
  const arr = new Uint8Array(len);
  crypto.getRandomValues(arr);
  return Array.from(arr, (b) => charset[b % charset.length]).join("");
}

function base64UrlEncode(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function computeS256Challenge(verifier) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return base64UrlEncode(digest);
}

async function computeSha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

function decodeJwtPart(part) {
  const padded = part.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((part.length + 3) % 4);
  const json = decodeURIComponent(
    atob(padded).split("").map((c) => "%" + ("00" + c.charCodeAt(0).toString(16)).slice(-2)).join("")
  );
  return JSON.parse(json);
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function copyText(text, btn) {
  navigator.clipboard.writeText(text).then(() => {
    if (!btn) return;
    const orig = btn.textContent;
    btn.textContent = "¡Copiado!";
    setTimeout(() => (btn.textContent = orig), 1200);
  });
}

function saveLabState() {
  try {
    localStorage.setItem(STATE_STORAGE_KEY, JSON.stringify({
      activeLab: appState.activeLab,
      labs: appState.labs,
    }));
  } catch {
    // Ignorar errores de almacenamiento
  }
}

function loadLabState() {
  try {
    const raw = localStorage.getItem(STATE_STORAGE_KEY);
    if (!raw) return;
    const parsed = JSON.parse(raw);
    if (parsed.activeLab && appState.labs[parsed.activeLab]) appState.activeLab = parsed.activeLab;
    if (parsed.labs) {
      for (const k of Object.keys(appState.labs)) {
        if (parsed.labs[k]) Object.assign(appState.labs[k], parsed.labs[k]);
      }
    }
  } catch {
    // Ignorar estado corrupto
  }
}

function getLatestToken(field = "accessToken") {
  const active = appState.labs[appState.activeLab];
  if (active && active[field]) return active[field];
  for (const k of ["lab2", "lab1", "lab6", "lab3", "lab5", "lab4"]) {
    if (appState.labs[k][field]) return appState.labs[k][field];
  }
  return "";
}

/* ---------- Tema Claro / Oscuro ---------- */
function applyTheme(theme) {
  const t = theme === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", t);
  localStorage.setItem(THEME_STORAGE_KEY, t);
  const icon = document.getElementById("theme-icon");
  if (icon) icon.textContent = t === "light" ? "🌙" : "☀️";
}

function initTheme() {
  applyTheme(localStorage.getItem(THEME_STORAGE_KEY) || "dark");
}

/* ---------- Estudiante dinámico ---------- */
function applyStudentToUi() {
  const lbl = document.getElementById("student-btn-label");
  const { email, username, passwordHash } = appState.student;
  if (email && username) {
    if (lbl) lbl.textContent = `Estudiante: ${username}`;
    appState.labs.lab5.username = username;
    appState.labs.lab5.password = passwordHash;
    const shaEmail = document.getElementById("tool-sha-email");
    const shaOut = document.getElementById("tool-sha-output");
    if (shaEmail) shaEmail.value = email;
    if (shaOut && passwordHash) shaOut.value = passwordHash;
  } else {
    if (lbl) lbl.textContent = "Configurar estudiante";
  }
  saveLabState();
  syncSnippetsFromActiveLab();
}

function loadStudentFromStorage() {
  try {
    const raw = localStorage.getItem(STUDENT_STORAGE_KEY);
    if (!raw) return;
    const parsed = JSON.parse(raw);
    if (parsed && parsed.email && parsed.username && parsed.passwordHash) {
      appState.student = { email: parsed.email, username: parsed.username, passwordHash: parsed.passwordHash, registered: true };
      window.OAuthMockServer.registerStudent({ email: parsed.email, password_hash: parsed.passwordHash });
      applyStudentToUi();
    }
  } catch {
    // Ignorar
  }
}

window.openStudentModal = function () {
  const { email, username } = appState.student;
  openOAuthModal(
    "Configurar estudiante",
    `
      <div class="modal-meta">
        Calcula localmente <code>SHA256("DEVSECGR2SW" + email + codigo_unico)</code> y lo guarda solo en tu <code>localStorage</code>.
      </div>
      <div id="student-modal-fb">${
        username ? `<div class="modal-alert modal-alert-ok">Activo: <strong>${escapeHtml(username)}</strong> (${escapeHtml(email)})</div>` : ""
      }</div>
      <label for="stu-email">Correo institucional</label>
      <input id="stu-email" type="email" value="${escapeHtml(email)}" placeholder="nombre.apellido@epn.edu.ec" style="margin-bottom:0.7rem" />
      <label for="stu-codigo">Código único</label>
      <input id="stu-codigo" type="password" placeholder="202012345" style="margin-bottom:0.9rem" />
      <div class="inline-row" style="margin-bottom:0">
        <button type="button" class="btn btn-primary" onclick="saveStudentFromModal()">Guardar estudiante</button>
        <button type="button" class="btn btn-secondary" onclick="clearStudentFromModal()">Cambiar / Limpiar</button>
      </div>
    `
  );
};

window.saveStudentFromModal = async function () {
  const email = (document.getElementById("stu-email")?.value || "").trim().toLowerCase();
  const codigo = (document.getElementById("stu-codigo")?.value || "").trim();
  const fb = document.getElementById("student-modal-fb");
  if (!email.includes("@") || !email.split("@")[0]) {
    fb.innerHTML = `<div class="modal-alert modal-alert-err">Ingresa un correo institucional válido.</div>`;
    return;
  }
  if (!codigo) {
    fb.innerHTML = `<div class="modal-alert modal-alert-err">Ingresa tu código único.</div>`;
    return;
  }
  const username = email.split("@")[0];
  const passwordHash = await computeSha256Hex(`DEVSECGR2SW${email}${codigo}`);
  appState.student = { email, username, passwordHash, registered: true };
  localStorage.setItem(STUDENT_STORAGE_KEY, JSON.stringify({ email, username, passwordHash }));
  window.OAuthMockServer.registerStudent({ email, password_hash: passwordHash });
  applyStudentToUi();
  closeOAuthModal();
  routeApp();
};

window.clearStudentFromModal = function () {
  localStorage.removeItem(STUDENT_STORAGE_KEY);
  appState.student = { email: "", username: "", passwordHash: "", registered: false };
  const shaEmail = document.getElementById("tool-sha-email");
  const shaCod = document.getElementById("tool-sha-codigo");
  const shaOut = document.getElementById("tool-sha-output");
  if (shaEmail) shaEmail.value = "";
  if (shaCod) shaCod.value = "";
  if (shaOut) shaOut.value = "";
  applyStudentToUi();
  closeOAuthModal();
  routeApp();
};

function closeOAuthModal() {
  document.getElementById("oauth-modal")?.classList.add("hidden");
}

function openOAuthModal(title, htmlContent) {
  document.getElementById("modal-title").textContent = title;
  document.getElementById("modal-body").innerHTML = htmlContent;
  document.getElementById("oauth-modal").classList.remove("hidden");
}

/* ---------- Detección automática de basePath + Enrutador real ---------- */
const KNOWN_ROUTES = [
  "/device/code",
  "/api/profile",
  "/api/products",
  "/authorize",
  "/callback",
  "/token",
  "/refresh",
  "/device",
  "/herramientas",
  "/tools",
  "/labs",
];

function detectBasePathAndRoute() {
  let pathname = window.location.pathname || "/";
  if (pathname.endsWith("/index.html")) pathname = pathname.slice(0, -"index.html".length);
  const trimmed = pathname.endsWith("/") && pathname.length > 1 ? pathname.slice(0, -1) : pathname;

  for (const r of KNOWN_ROUTES) {
    if (trimmed.endsWith(r)) {
      const base = trimmed.slice(0, trimmed.length - r.length) || "/";
      const basePath = base.endsWith("/") ? base : `${base}/`;
      return { basePath, routePath: r };
    }
  }
  const basePath = pathname.endsWith("/") ? pathname : `${pathname}/`;
  return { basePath, routePath: "/labs" };
}

const { basePath: BASE_PATH, routePath: INITIAL_ROUTE } = detectBasePathAndRoute();
window.__OAUTH_BASE_PATH__ = BASE_PATH;

function appUrl(target = "") {
  const clean = String(target || "").replace(/^\/+/, "");
  if (!clean || clean === "labs") return BASE_PATH;
  const qIdx = clean.indexOf("?");
  const hIdx = clean.indexOf("#");
  const cutCandidates = [qIdx, hIdx].filter((i) => i !== -1);
  const cut = cutCandidates.length ? Math.min(...cutCandidates) : clean.length;
  const routePart = clean.slice(0, cut).replace(/\/+$/, "");
  const rest = clean.slice(cut);
  return `${BASE_PATH}${routePart}/${rest}`;
}

function parseCurrentRoute() {
  const { routePath } = detectBasePathAndRoute();
  const fragRaw = (window.location.hash || "").replace(/^#/, "");
  return {
    path: routePath,
    query: new URLSearchParams(window.location.search),
    fragment: new URLSearchParams(fragRaw),
    fullRelativeUrl: `${window.location.pathname}${window.location.search}${window.location.hash}`,
  };
}

function routeApp() {
  const { path, query, fragment } = parseCurrentRoute();
  const labsSec = document.getElementById("tab-labs");
  const toolsSec = document.getElementById("tab-tools");
  const epSec = document.getElementById("tab-endpoint");

  document.querySelectorAll(".nav-tab[data-nav-route]").forEach((a) => {
    a.setAttribute("href", appUrl(a.dataset.navRoute));
    a.classList.remove("active");
  });
  [labsSec, toolsSec, epSec].forEach((s) => s.classList.remove("active"));

  if (path === "/herramientas" || path === "/tools") {
    document.querySelector('.nav-tab[data-tab="tools"]')?.classList.add("active");
    toolsSec.classList.add("active");
    return;
  }

  if (path === "/labs" || path === "/") {
    document.querySelector('.nav-tab[data-tab="labs"]')?.classList.add("active");
    labsSec.classList.add("active");
    if (appState.labViewMode === "detail") {
      document.getElementById("labs-grid-view").classList.add("hidden");
      document.getElementById("lab-detail-view").classList.remove("hidden");
      renderLabDetail();
    } else {
      document.getElementById("lab-detail-view").classList.add("hidden");
      document.getElementById("labs-grid-view").classList.remove("hidden");
    }
    return;
  }

  // Vistas de endpoints separados (rutas reales)
  document.querySelector('.nav-tab[data-tab="labs"]')?.classList.add("active");
  epSec.classList.add("active");

  if (path === "/authorize") return renderAuthorizePage(query);
  if (path === "/callback") return renderCallbackPage(query, fragment);
  if (path === "/token") return renderTokenPage(query);
  if (path === "/refresh") return renderRefreshPage(query);
  if (path === "/device/code") return renderDeviceCodePage(query);
  if (path === "/device") return renderDeviceVerifyPage(query);
  if (path === "/api/profile") return renderResourceApiPage("/api/profile");
  if (path === "/api/products") return renderResourceApiPage("/api/products");

  window.location.replace(appUrl(""));
}

/* ---------- Helper de barra URL + Panel de Pistas/cURL por Endpoint ---------- */
function renderEndpointShell({ method, simulatedUrl, newTabUrl, leftHtml, epKey, hints, curlCmd }) {
  const hLvl = appState.endpointHints[epKey] || 0;
  const hLabel = hLvl === 0 ? "Pista 1" : hLvl === 1 ? "Pista 2" : hLvl === 2 ? "Ver solución" : "Ocultar pista";
  const mCls = method === "GET" ? "method-get" : "method-post";

  return `
    <div class="lab-detail-header">
      <div class="lab-detail-title">
        <a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl(""))}">← Volver al Lab</a>
        <span class="muted text-xs">Ruta real: <code>${escapeHtml(window.location.pathname)}</code></span>
      </div>
      <a class="btn btn-secondary btn-sm" href="${escapeHtml(newTabUrl)}" target="_blank" rel="noopener">Abrir en nueva pestaña ↗</a>
    </div>

    <div class="url-bar">
      <span class="method-badge ${mCls}">${escapeHtml(method)}</span>
      <span class="url-text">${escapeHtml(simulatedUrl)}</span>
      <button class="btn-copy" type="button" onclick='copyText(${JSON.stringify(simulatedUrl)}, this)'>Copiar URL</button>
    </div>

    <div class="endpoint-layout">
      <section class="card">${leftHtml}</section>

      <aside class="card">
        <div class="card-head" style="margin-bottom:0.75rem">
          <div><h3>Pistas y cURL</h3></div>
        </div>
        <div class="inline-row">
          <button class="btn btn-secondary btn-sm" type="button" onclick="advanceEndpointHint('${escapeHtml(epKey)}')">${hLabel}</button>
        </div>
        ${hLvl > 0 ? `<div class="hint-panel" style="margin-bottom:1rem">${escapeHtml(hints[hLvl - 1])}</div>` : `<p class="muted text-xs" style="margin-bottom:1rem">Usa las pistas progresivas si te atascas en este endpoint.</p>`}

        <div class="field-head">
          <span class="sub-label" style="margin:0">cURL equivalente</span>
          <button class="btn-copy" type="button" onclick='copyText(${JSON.stringify(curlCmd)}, this)'>Copiar</button>
        </div>
        <pre>${escapeHtml(curlCmd)}</pre>
      </aside>
    </div>
  `;
}

window.advanceEndpointHint = function (epKey) {
  appState.endpointHints[epKey] = ((appState.endpointHints[epKey] || 0) + 1) % 4;
  routeApp();
};

/* ---------- 1. Vista GET/POST /authorize ---------- */
function renderAuthorizePage(query) {
  const responseType = query.get("response_type") || "code";
  const clientId = query.get("client_id") || "lab-pkce-client";
  const redirectUri = query.get("redirect_uri") || `${AUTH_URL}/callback`;
  const scope = query.get("scope") || "profile:read products:read";
  const state = query.get("state") || randomHex(8);
  const codeChallenge = query.get("code_challenge") || "";
  const codeChallengeMethod = query.get("code_challenge_method") || "";

  const qs = new URLSearchParams({ response_type: responseType, client_id: clientId, redirect_uri: redirectUri, scope, state });
  if (codeChallenge) {
    qs.set("code_challenge", codeChallenge);
    qs.set("code_challenge_method", codeChallengeMethod || "S256");
  }
  const simUrl = `${AUTH_URL}/authorize?${qs.toString()}`;
  const curlCmd = `curl -i -G "${AUTH_URL}/authorize" \\\n  --data-urlencode "response_type=${responseType}" \\\n  --data-urlencode "client_id=${clientId}" \\\n  --data-urlencode "redirect_uri=${redirectUri}" \\\n  --data-urlencode "scope=${scope}" \\\n  --data-urlencode "state=${state}"${codeChallenge ? ` \\\n  --data-urlencode "code_challenge=${codeChallenge}" \\\n  --data-urlencode "code_challenge_method=S256"` : ""}`;

  const leftHtml = `
    <div class="card-head">
      <div>
        <h2>Authorization Server — /authorize</h2>
        <p class="muted">Inicia sesión para autorizar al cliente <code>${escapeHtml(clientId)}</code>.</p>
      </div>
      <span class="badge ${responseType === "token" ? "badge-red" : codeChallenge ? "badge-green" : "badge-blue"}">
        ${responseType === "token" ? "Implicit (token)" : codeChallenge ? "PKCE S256" : "Auth Code"}
      </span>
    </div>
    <div class="modal-meta">
      <div><strong>Scopes:</strong> <code>${escapeHtml(scope)}</code> · <strong>State:</strong> <code>${escapeHtml(state)}</code></div>
      ${codeChallenge ? `<div><strong>code_challenge:</strong> <code>${escapeHtml(codeChallenge)}</code></div>` : ""}
    </div>
    ${!appState.student.email ? `<div class="modal-alert modal-alert-err">Primero configura tu estudiante en el botón superior <strong>Configurar estudiante</strong>.</div>` : ""}
    <div id="ep-auth-fb"></div>
    <label for="ep-auth-user">Usuario o Correo institucional</label>
    <input id="ep-auth-user" type="text" value="${escapeHtml(appState.student.username)}" placeholder="nombre.apellido" style="margin-bottom:0.75rem" />
    <label for="ep-auth-pass">Contraseña (hash SHA-256 hex minúsculas)</label>
    <input id="ep-auth-pass" type="password" placeholder="Pega tu SHA256('DEVSECGR2SW' + email + codigo_unico)" style="margin-bottom:0.5rem" />
    <div class="inline-row" style="margin-bottom:0.9rem">
      <button class="btn btn-secondary btn-sm" type="button" onclick="fillAuthPassFromStudent()">Rellenar hash de mi estudiante</button>
    </div>
    <button class="btn btn-primary" type="button" onclick="submitEndpointAuthorize('${escapeHtml(qs.toString())}')">
      ${responseType === "token" ? "Autorizar y redirigir con #access_token" : "Autorizar y redirigir con ?code=..."}
    </button>
  `;

  document.getElementById("tab-endpoint").innerHTML = renderEndpointShell({
    method: "GET",
    simulatedUrl: simUrl,
    newTabUrl: appUrl(`authorize?${qs.toString()}`),
    leftHtml,
    epKey: "authorize",
    hints: [
      "Pista 1: /authorize recibe response_type, client_id, redirect_uri, scope y state (y code_challenge en PKCE).",
      "Pista 2: La contraseña es el SHA-256 hex en minúsculas de 'DEVSECGR2SW' + correo + código único.",
      "Solución: Ingresa tu usuario y hash SHA-256 y pulsa Autorizar; el servidor te redirigirá a callback/.",
    ],
    curlCmd,
  });
}

window.fillAuthPassFromStudent = function () {
  if (!appState.student.passwordHash) return openStudentModal();
  const el = document.getElementById("ep-auth-pass");
  if (el) el.value = appState.student.passwordHash;
};

window.submitEndpointAuthorize = async function (qsStr) {
  const params = new URLSearchParams(qsStr);
  const res = await window.OAuthMockServer.authorizePost({
    response_type: params.get("response_type"),
    client_id: params.get("client_id"),
    redirect_uri: params.get("redirect_uri"),
    scope: params.get("scope"),
    state: params.get("state"),
    code_challenge: params.get("code_challenge") || "",
    code_challenge_method: params.get("code_challenge_method") || "",
    username: document.getElementById("ep-auth-user")?.value || "",
    password: document.getElementById("ep-auth-pass")?.value || "",
  });

  if (!res.ok) {
    document.getElementById("ep-auth-fb").innerHTML = `<div class="modal-alert modal-alert-err">${escapeHtml(res.body.error_description || res.body.error)}</div>`;
    return;
  }

  if (params.get("response_type") === "token" && res.body.fragment) {
    const f = res.body.fragment;
    const fragQs = new URLSearchParams(f).toString();
    appState.labs.lab4.accessToken = f.access_token;
    appState.labs.lab4.tokenType = f.token_type;
    appState.labs.lab4.expiresIn = f.expires_in;
    appState.labs.lab4.grantedScope = f.scope;
    saveLabState();
    window.location.href = appUrl(`callback#${fragQs}`);
    return;
  }

  const cbQs = new URLSearchParams({ code: res.body.code, state: res.body.state }).toString();
  const labKey = params.get("client_id") === "lab-pkce-client" ? "lab2" : "lab1";
  appState.labs[labKey].code = res.body.code;
  saveLabState();
  window.location.href = appUrl(`callback?${cbQs}`);
};

/* ---------- 2. Vista /callback ---------- */
function renderCallbackPage(query, fragment) {
  const fragToken = fragment.get("access_token") || "";
  const code = query.get("code") || "";
  const state = fragment.get("state") || query.get("state") || "";
  const isImplicit = Boolean(fragToken);

  const simUrl = isImplicit
    ? `${AUTH_URL}/callback#${fragment.toString()}`
    : `${AUTH_URL}/callback?${query.toString()}`;

  const leftHtml = isImplicit
    ? `
      <div class="card-head">
        <div>
          <h2>Callback OAuth 2.0 (Fragmento #)</h2>
          <p class="muted">El <code>access_token</code> llegó en el fragmento de la URL (flujo Implicit).</p>
        </div>
        <span class="badge badge-red">DEPRECATED</span>
      </div>
      <div class="field-group">
        <div class="field-head"><label>access_token (leído desde #)</label><button class="btn-copy" type="button" onclick='copyText(${JSON.stringify(fragToken)}, this)'>Copiar</button></div>
        <textarea rows="3" readonly>${escapeHtml(fragToken)}</textarea>
      </div>
      <div class="modal-meta" style="margin-top:0.75rem">
        <div><strong>token_type:</strong> <code>${escapeHtml(fragment.get("token_type") || "Bearer")}</code> · <strong>expires_in:</strong> <code>${escapeHtml(fragment.get("expires_in") || "300")}s</code></div>
        <div><strong>refresh_token:</strong> <code>NO EMITIDO en Implicit</code> · <strong>state:</strong> <code>${escapeHtml(state)}</code></div>
      </div>
      <div class="inline-row" style="margin-top:1rem;margin-bottom:0">
        <a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/profile"))}">Ir a GET /api/profile</a>
        <a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl("api/profile"))}" target="_blank" rel="noopener">Abrir /api/profile en nueva pestaña ↗</a>
      </div>`
    : `
      <div class="card-head">
        <div>
          <h2>Callback OAuth 2.0 (Authorization Code)</h2>
          <p class="muted">Copia el <code>code</code> de la URL y ve a <code>POST /token</code> para canjearlo.</p>
        </div>
        <span class="badge badge-green">302 Found</span>
      </div>
      <div class="field-group">
        <div class="field-head"><label>Authorization Code (?code=...)</label><button class="btn-copy" type="button" onclick='copyText(${JSON.stringify(code)}, this)'>Copiar code</button></div>
        <input type="text" value="${escapeHtml(code)}" readonly />
      </div>
      <div class="field-group">
        <div class="field-head"><label>State (?state=...)</label></div>
        <input type="text" value="${escapeHtml(state)}" readonly />
      </div>
      <div class="inline-row" style="margin-top:1rem;margin-bottom:0">
        <a class="btn btn-primary btn-sm" href="${escapeHtml(appUrl("token"))}">Ir a POST /token</a>
        <a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl("token"))}" target="_blank" rel="noopener">Abrir POST /token en nueva pestaña ↗</a>
      </div>`;

  document.getElementById("tab-endpoint").innerHTML = renderEndpointShell({
    method: "GET",
    simulatedUrl: simUrl,
    newTabUrl: `${window.location.pathname}${window.location.search}${window.location.hash}`,
    leftHtml,
    epKey: "callback",
    hints: [
      "Pista 1: Observa la barra de URL superior: ahí aparecen los parámetros devueltos por /authorize.",
      "Pista 2: En Auth Code/PKCE debes validar state y canjear el code (de un solo uso) en POST /token.",
      "Solución: Copia el code (o access_token en Implicit) y avanza al siguiente endpoint.",
    ],
    curlCmd: isImplicit
      ? `# El fragmento (#access_token=...) no se envía al servidor.\n# Usa el token en el Resource Server:\ncurl -s "${RES_URL}/api/profile" -H "Authorization: Bearer ${fragToken}"`
      : `# Siguiente paso: canjear el code en POST /token\ncurl -s -X POST "${AUTH_URL}/token" \\\n  -d "grant_type=authorization_code" \\\n  -d "code=${code}" \\\n  -d "redirect_uri=${AUTH_URL}/callback" \\\n  -d "client_id=${appState.labs[appState.activeLab]?.clientId || "lab-pkce-client"}"`,
  });
}

/* ---------- 3. Vista POST /token (estilo cliente HTTP) ---------- */
function renderTokenPage(query) {
  const activeSt = appState.labs[appState.activeLab] || appState.labs.lab2;
  const grantType = query.get("grant_type") || (appState.activeLab === "lab3" ? "client_credentials" : appState.activeLab === "lab5" ? "password" : appState.activeLab === "lab6" ? "urn:ietf:params:oauth:grant-type:device_code" : "authorization_code");
  const clientId = query.get("client_id") || activeSt.clientId || "lab-pkce-client";
  const code = query.get("code") || activeSt.code || "";
  const verifier = activeSt.codeVerifier || "";
  const secret = activeSt.clientSecret || "";
  const devCode = query.get("device_code") || appState.labs.lab6.deviceCode || "";
  const resp = appState.lastHttpResponse && appState.lastHttpResponse.ep === "/token" ? appState.lastHttpResponse : null;

  const leftHtml = `
    <div class="card-head">
      <div>
        <h2>Cliente HTTP — POST /token</h2>
        <p class="muted">Confirma o pega los parámetros del body (<code>application/x-www-form-urlencoded</code>).</p>
      </div>
    </div>
    <div class="form-grid-3" style="margin-bottom:0.75rem">
      <div>
        <label for="tok-grant">grant_type</label>
        <select id="tok-grant" onchange="toggleTokenFields()">
          <option value="authorization_code" ${grantType === "authorization_code" ? "selected" : ""}>authorization_code</option>
          <option value="client_credentials" ${grantType === "client_credentials" ? "selected" : ""}>client_credentials</option>
          <option value="password" ${grantType === "password" ? "selected" : ""}>password (ROPC)</option>
          <option value="urn:ietf:params:oauth:grant-type:device_code" ${grantType === "urn:ietf:params:oauth:grant-type:device_code" ? "selected" : ""}>urn:ietf:params:oauth:grant-type:device_code</option>
        </select>
      </div>
      <div>
        <label for="tok-cid">client_id</label>
        <input id="tok-cid" type="text" value="${escapeHtml(clientId)}" />
      </div>
      <div>
        <label for="tok-scope">scope</label>
        <input id="tok-scope" type="text" value="${escapeHtml(activeSt.scope || "profile:read products:read")}" />
      </div>
    </div>

    <div id="tok-fields-authcode" class="form-grid-3" style="margin-bottom:0.75rem">
      <div><label for="tok-code">code</label><input id="tok-code" type="text" value="${escapeHtml(code)}" placeholder="Pega el authorization code" /></div>
      <div><label for="tok-verifier">code_verifier (PKCE)</label><input id="tok-verifier" type="text" value="${escapeHtml(verifier)}" placeholder="(solo PKCE)" /></div>
      <div><label for="tok-secret">client_secret (Confidencial)</label><input id="tok-secret" type="text" value="${escapeHtml(secret)}" placeholder="(solo cliente confidencial)" /></div>
    </div>

    <div id="tok-fields-ropc" class="form-grid-3 hidden" style="margin-bottom:0.75rem">
      <div><label for="tok-user">username</label><input id="tok-user" type="text" value="${escapeHtml(appState.student.username)}" /></div>
      <div><label for="tok-pass">password (SHA-256)</label><input id="tok-pass" type="password" value="${escapeHtml(appState.student.passwordHash)}" /></div>
    </div>

    <div id="tok-fields-device" class="hidden" style="margin-bottom:0.75rem">
      <label for="tok-devcode">device_code</label>
      <input id="tok-devcode" type="text" value="${escapeHtml(devCode)}" placeholder="Pega el device_code de POST /device/code" />
    </div>

    <div class="inline-row">
      <button class="btn btn-primary" type="button" onclick="submitEndpointToken()">Enviar POST /token</button>
      <a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl("refresh"))}">Ir a POST /refresh</a>
      <a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/profile"))}">GET /api/profile</a>
      <a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/products"))}">GET /api/products</a>
    </div>

    ${resp ? renderRawHttpResponse(resp) : ""}
  `;

  document.getElementById("tab-endpoint").innerHTML = renderEndpointShell({
    method: "POST",
    simulatedUrl: `${AUTH_URL}/token`,
    newTabUrl: appUrl("token"),
    leftHtml,
    epKey: "token",
    hints: [
      "Pista 1: En Auth Code envías code + client_secret; en PKCE envías code + code_verifier (sin client_secret).",
      "Pista 2: En Device Code, si aún no apruebas en /device verás 400 authorization_pending (o slow_down si consultas en <5s).",
      "Solución: Selecciona el grant_type correcto, verifica los campos y pulsa 'Enviar POST /token'.",
    ],
    curlCmd: `curl -s -X POST "${AUTH_URL}/token" \\\n  -H "Content-Type: application/x-www-form-urlencoded" \\\n  -d "grant_type=${grantType}" \\\n  -d "client_id=${clientId}"`,
  });
  toggleTokenFields();
}

window.toggleTokenFields = function () {
  const gt = document.getElementById("tok-grant")?.value;
  document.getElementById("tok-fields-authcode")?.classList.toggle("hidden", gt !== "authorization_code" && gt !== "client_credentials");
  document.getElementById("tok-fields-ropc")?.classList.toggle("hidden", gt !== "password");
  document.getElementById("tok-fields-device")?.classList.toggle("hidden", gt !== "urn:ietf:params:oauth:grant-type:device_code");
};

window.submitEndpointToken = async function () {
  const gt = document.getElementById("tok-grant").value;
  const cid = document.getElementById("tok-cid").value.trim();
  const payload = {
    grant_type: gt,
    client_id: cid,
    scope: document.getElementById("tok-scope").value.trim(),
    redirect_uri: `${AUTH_URL}/callback`,
    code: document.getElementById("tok-code")?.value.trim() || "",
    code_verifier: document.getElementById("tok-verifier")?.value.trim() || "",
    client_secret: document.getElementById("tok-secret")?.value.trim() || "",
    username: document.getElementById("tok-user")?.value.trim() || "",
    password: document.getElementById("tok-pass")?.value.trim() || "",
    device_code: document.getElementById("tok-devcode")?.value.trim() || "",
  };

  const res = await window.OAuthMockServer.tokenPost(payload);
  appState.lastHttpResponse = { ep: "/token", ...res };
  if (res.ok) {
    const st = appState.labs[appState.activeLab];
    if (st) {
      st.accessToken = res.body.access_token || "";
      st.refreshToken = res.body.refresh_token || "";
      st.tokenType = res.body.token_type || "Bearer";
      st.expiresIn = res.body.expires_in ?? "";
      st.grantedScope = res.body.scope || "";
      if (payload.code) st.lastUsedCode = payload.code;
      saveLabState();
    }
  }
  routeApp();
};

/* ---------- 4. Vista POST /refresh ---------- */
function renderRefreshPage() {
  const refTok = getLatestToken("refreshToken");
  const resp = appState.lastHttpResponse && appState.lastHttpResponse.ep === "/refresh" ? appState.lastHttpResponse : null;

  const leftHtml = `
    <div class="card-head">
      <div>
        <h2>Cliente HTTP — POST /refresh</h2>
        <p class="muted">Renueva el <code>access_token</code> enviando un <code>refresh_token</code> válido (con rotación).</p>
      </div>
    </div>
    <div class="field-group">
      <div class="field-head">
        <label for="ref-tok-input">refresh_token</label>
        <button class="btn btn-secondary btn-sm" type="button" onclick="pasteLatestToken('ref-tok-input', 'refreshToken')">Pegar último refresh_token</button>
      </div>
      <textarea id="ref-tok-input" rows="3" placeholder="Pega el refresh_token obtenido en POST /token">${escapeHtml(refTok)}</textarea>
    </div>
    <div class="inline-row" style="margin-top:0.85rem">
      <button class="btn btn-primary" type="button" onclick="submitEndpointRefresh()">Enviar POST /refresh</button>
      <a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/profile"))}">GET /api/profile</a>
      <a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/products"))}">GET /api/products</a>
    </div>
    ${resp ? renderRawHttpResponse(resp) : ""}
  `;

  document.getElementById("tab-endpoint").innerHTML = renderEndpointShell({
    method: "POST",
    simulatedUrl: `${AUTH_URL}/refresh`,
    newTabUrl: appUrl("refresh"),
    leftHtml,
    epKey: "refresh",
    hints: [
      "Pista 1: POST /refresh solo funciona con refresh_token emitidos en Auth Code, PKCE, ROPC o Device Code.",
      "Pista 2: Al usarse, el refresh_token anterior se revoca (rotación) y se emite uno nuevo.",
      "Solución: Pega tu refresh_token y pulsa 'Enviar POST /refresh'; si reutilizas el viejo, devolverá 401.",
    ],
    curlCmd: `curl -s -X POST "${AUTH_URL}/refresh" \\\n  -H "Content-Type: application/json" \\\n  -d '{"refresh_token": "${refTok || "REFRESH_TOKEN"}"}'`,
  });
}

window.submitEndpointRefresh = async function () {
  const tok = document.getElementById("ref-tok-input").value.trim();
  const res = await window.OAuthMockServer.refreshPost({ refresh_token: tok });
  appState.lastHttpResponse = { ep: "/refresh", ...res };
  if (res.ok && appState.labs[appState.activeLab]) {
    appState.labs[appState.activeLab].accessToken = res.body.access_token;
    appState.labs[appState.activeLab].refreshToken = res.body.refresh_token;
    appState.labs[appState.activeLab].expiresIn = res.body.expires_in;
    saveLabState();
  }
  routeApp();
};

/* ---------- 5. Vistas Device Code (/device/code y /device) ---------- */
function renderDeviceCodePage() {
  const st = appState.labs.lab6;
  const resp = appState.lastHttpResponse && appState.lastHttpResponse.ep === "/device/code" ? appState.lastHttpResponse : null;
  const leftHtml = `
    <div class="card-head">
      <div>
        <h2>Device Authorization — POST /device/code</h2>
        <p class="muted">Paso 1 de RFC 8628: el dispositivo solicita <code>device_code</code> y <code>user_code</code>.</p>
      </div>
    </div>
    <div class="form-grid-3" style="margin-bottom:0.85rem">
      <div><label for="dc-cid">client_id</label><input id="dc-cid" type="text" value="lab-device-client" /></div>
      <div><label for="dc-scope">scope</label><input id="dc-scope" type="text" value="${escapeHtml(st.scope)}" /></div>
    </div>
    <div class="inline-row">
      <button class="btn btn-primary" type="button" onclick="submitEndpointDeviceCode()">Enviar POST /device/code</button>
      ${st.userCode ? `<a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl(`device?user_code=${st.userCode}`))}" target="_blank" rel="noopener">Abrir /device en nueva pestaña ↗</a>` : ""}
      ${st.deviceCode ? `<a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl(`token?grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code=${st.deviceCode}`))}">Ir a Polling (POST /token)</a>` : ""}
    </div>
    ${resp ? renderRawHttpResponse(resp) : ""}
  `;

  document.getElementById("tab-endpoint").innerHTML = renderEndpointShell({
    method: "POST",
    simulatedUrl: `${AUTH_URL}/device/code`,
    newTabUrl: appUrl("device/code"),
    leftHtml,
    epKey: "device_code",
    hints: [
      "Pista 1: El dispositivo sin navegador pide un par device_code / user_code.",
      "Pista 2: Primero prueba hacer polling en POST /token antes de aprobar en /device para ver authorization_pending.",
      "Solución: Ejecuta POST /device/code, abre /device en otra pestaña para aprobar el user_code y luego haz polling.",
    ],
    curlCmd: `curl -s -X POST "${AUTH_URL}/device/code" \\\n  -d "client_id=lab-device-client" -d "scope=${st.scope}"`,
  });
}

window.submitEndpointDeviceCode = function () {
  const res = window.OAuthMockServer.deviceCodePost({
    client_id: document.getElementById("dc-cid").value.trim(),
    scope: document.getElementById("dc-scope").value.trim(),
  });
  appState.lastHttpResponse = { ep: "/device/code", ...res };
  if (res.ok) {
    appState.labs.lab6.deviceCode = res.body.device_code;
    appState.labs.lab6.userCode = res.body.user_code;
    appState.labs.lab6.verificationUri = res.body.verification_uri;
    appState.labs.lab6.interval = res.body.interval;
    saveLabState();
  }
  routeApp();
};

function renderDeviceVerifyPage(query) {
  const userCode = query.get("user_code") || appState.labs.lab6.userCode || "";
  const leftHtml = `
    <div class="card-head">
      <div>
        <h2>Verificación de Dispositivo — /device</h2>
        <p class="muted">Ingresa el <code>user_code</code> mostrado en el dispositivo y autentícate.</p>
      </div>
    </div>
    <div id="ep-dev-fb"></div>
    <label for="ep-dev-code">user_code</label>
    <input id="ep-dev-code" type="text" value="${escapeHtml(userCode)}" placeholder="XXXX-XXXX" style="margin-bottom:0.7rem;text-transform:uppercase" />
    <label for="ep-dev-user">Usuario o Correo</label>
    <input id="ep-dev-user" type="text" value="${escapeHtml(appState.student.username)}" style="margin-bottom:0.7rem" />
    <label for="ep-dev-pass">Contraseña (SHA-256 hex minúsculas)</label>
    <input id="ep-dev-pass" type="password" value="${escapeHtml(appState.student.passwordHash)}" style="margin-bottom:0.9rem" />
    <div class="inline-row" style="margin-bottom:0">
      <button class="btn btn-green" type="button" onclick="submitEndpointDeviceVerify('approve')">Autorizar dispositivo</button>
      <button class="btn btn-danger" type="button" onclick="submitEndpointDeviceVerify('deny')">Rechazar</button>
      <a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl("token?grant_type=urn:ietf:params:oauth:grant-type:device_code"))}">Ir a Polling (/token)</a>
    </div>
  `;

  document.getElementById("tab-endpoint").innerHTML = renderEndpointShell({
    method: "POST",
    simulatedUrl: `${AUTH_URL}/device${userCode ? `?user_code=${userCode}` : ""}`,
    newTabUrl: appUrl(`device${userCode ? `?user_code=${userCode}` : ""}`),
    leftHtml,
    epKey: "device",
    hints: [
      "Pista 1: Esta vista simula el navegador del usuario (por ejemplo su celular) autorizando una Smart TV o CLI.",
      "Pista 2: Si pulsas Rechazar, el polling devolverá error access_denied.",
      "Solución: Verifica el user_code, autentícate y pulsa 'Autorizar dispositivo'.",
    ],
    curlCmd: `curl -s -X POST "${AUTH_URL}/device" \\\n  -d "user_code=${userCode || "ABCD-1234"}" \\\n  -d "username=${appState.student.username || "usuario"}" \\\n  -d "password=${appState.student.passwordHash || "HASH_SHA256"}" \\\n  -d "action=approve"`,
  });
}

window.submitEndpointDeviceVerify = function (action) {
  const res = window.OAuthMockServer.deviceVerifyPost({
    user_code: document.getElementById("ep-dev-code").value,
    username: document.getElementById("ep-dev-user").value,
    password: document.getElementById("ep-dev-pass").value,
    action,
  });
  const fb = document.getElementById("ep-dev-fb");
  fb.innerHTML = res.ok
    ? `<div class="modal-alert ${action === "approve" ? "modal-alert-ok" : "modal-alert-err"}">${escapeHtml(res.body.message)}</div>`
    : `<div class="modal-alert modal-alert-err">${escapeHtml(res.body.detail)}</div>`;
};

/* ---------- 6. Vistas Resource Server (/api/profile y /api/products) ---------- */
function renderResourceApiPage(path) {
  const reqScope = path.includes("profile") ? "profile:read" : "products:read";
  const latest = getLatestToken("accessToken");
  const resp = appState.lastHttpResponse && appState.lastHttpResponse.ep === path ? appState.lastHttpResponse : null;

  const leftHtml = `
    <div class="card-head">
      <div>
        <h2>Resource Server — GET ${escapeHtml(path)}</h2>
        <p class="muted">Requiere header <code>Authorization: Bearer &lt;access_token&gt;</code> y scope <code>${reqScope}</code>.</p>
      </div>
    </div>
    <div class="field-group">
      <div class="field-head">
        <label for="api-bearer-input">Header Authorization (Bearer)</label>
        <button class="btn btn-secondary btn-sm" type="button" onclick="pasteLatestToken('api-bearer-input', 'accessToken')">Pegar último access_token</button>
      </div>
      <textarea id="api-bearer-input" rows="3" placeholder="Pega aquí tu access_token (o déjalo vacío para probar 401)">${escapeHtml(latest)}</textarea>
    </div>
    <div class="inline-row" style="margin-top:0.85rem">
      <button class="btn btn-green" type="button" onclick="submitResourceApi('${path}')">Enviar GET ${escapeHtml(path)}</button>
      <a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl(path === "/api/profile" ? "api/products" : "api/profile"))}">Ir a ${path === "/api/profile" ? "/api/products" : "/api/profile"}</a>
    </div>
    ${resp ? renderRawHttpResponse(resp) : ""}
  `;

  document.getElementById("tab-endpoint").innerHTML = renderEndpointShell({
    method: "GET",
    simulatedUrl: `${RES_URL}${path}`,
    newTabUrl: appUrl(path.replace(/^\//, "")),
    leftHtml,
    epKey: path,
    hints: [
      `Pista 1: ${path} exige scope '${reqScope}'. Si usas un token de Client Credentials (solo products:read) en /api/profile, recibirás 403 Forbidden.`,
      "Pista 2: Si dejas el token vacío o lo alteras, recibirás 401 Unauthorized.",
      "Solución: Pega un access_token vigente con el scope adecuado y pulsa Enviar GET.",
    ],
    curlCmd: `curl -i "${RES_URL}${path}" \\\n  -H "Authorization: Bearer ${latest || "ACCESS_TOKEN"}"`,
  });
}

window.pasteLatestToken = function (inputId, field) {
  const val = getLatestToken(field);
  if (!val) return alert("Aún no hay un token guardado en esta sesión.");
  const el = document.getElementById(inputId);
  if (el) el.value = val;
};

window.submitResourceApi = async function (path) {
  const tok = document.getElementById("api-bearer-input").value.trim();
  const headers = tok ? { Authorization: `Bearer ${tok}` } : {};
  const res = await window.OAuthMockServer.resourceApiGet(path, headers);
  appState.lastHttpResponse = { ep: path, ...res };
  routeApp();
};

function renderRawHttpResponse(resp) {
  const badgeCls = resp.status >= 200 && resp.status < 300 ? "badge-green" : "badge-red";
  const bodyStr = JSON.stringify(resp.body, null, 2);
  return `
    <div style="margin-top:1rem;padding-top:1rem;border-top:1px solid var(--border)">
      <div class="field-head">
        <span class="badge ${badgeCls}">HTTP ${escapeHtml(resp.status)}</span>
        <button class="btn-copy" type="button" onclick='copyText(${JSON.stringify(bodyStr)}, this)'>Copiar JSON</button>
      </div>
      <div class="muted text-xs" style="margin:0.4rem 0">Headers: <code>${escapeHtml(JSON.stringify(resp.headers || {}))}</code></div>
      <pre>${escapeHtml(bodyStr)}</pre>
      ${resp.body?.access_token ? `<div class="inline-row" style="margin-top:0.65rem;margin-bottom:0"><button class="btn-copy" type="button" onclick='copyText(${JSON.stringify(resp.body.access_token)}, this)'>Copiar access_token</button>${resp.body.refresh_token ? `<button class="btn-copy" type="button" onclick='copyText(${JSON.stringify(resp.body.refresh_token)}, this)'>Copiar refresh_token</button>` : ""}</div>` : ""}
    </div>`;
}

/* ---------- Vista detalle de cada Lab (con enlaces a endpoints separados) ---------- */
function getLabSteps(labId) {
  const st = appState.labs[labId];
  if (labId === "lab2") {
    const authQs = new URLSearchParams({
      response_type: "code", client_id: st.clientId, redirect_uri: st.redirectUri,
      scope: st.scope, state: st.state, code_challenge: st.codeChallenge || "", code_challenge_method: "S256",
    }).toString();
    return [
      {
        num: 1, title: "Generar Par PKCE (S256)", dir: "req", arrow: "Client (Local)", method: "LOCAL",
        endpoint: "Web Crypto SHA-256 + Base64URL",
        payload: { code_verifier: st.codeVerifier || "(no generado)", code_challenge: st.codeChallenge || "(no generado)" },
        done: Boolean(st.codeChallenge),
        actionHtml: `<button class="btn btn-primary btn-sm" type="button" onclick="generateLab2Pkce()">Generar Par PKCE</button>`,
      },
      {
        num: 2, title: "Authorization Request (GET /authorize)", dir: "req", arrow: "Client → Auth Server", method: "GET",
        endpoint: `${AUTH_URL}/authorize`,
        payload: Object.fromEntries(new URLSearchParams(authQs)),
        done: Boolean(st.code),
        actionHtml: st.codeChallenge
          ? `<a class="btn btn-primary btn-sm" href="${escapeHtml(appUrl(`authorize?${authQs}`))}">Ir a GET /authorize</a>
             <a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl(`authorize?${authQs}`))}" target="_blank" rel="noopener">Abrir en nueva pestaña ↗</a>`
          : `<span class="muted text-xs">Genera el par PKCE en el Paso 1 primero.</span>`,
      },
      {
        num: 3, title: "Callback (?code=...&state=...)", dir: "res", arrow: "Auth Server → Callback", method: "302",
        endpoint: `${st.redirectUri}?code=${st.code || "..."}&state=${st.state}`,
        payload: { code: st.code || "(pendiente)", state: st.state },
        done: Boolean(st.code),
      },
      {
        num: 4, title: "Token Exchange (POST /token)", dir: "req", arrow: "Client → Auth Server", method: "POST",
        endpoint: `${AUTH_URL}/token`,
        payload: { grant_type: "authorization_code", client_id: st.clientId, code: st.code || "<CODE>", code_verifier: st.codeVerifier || "<VERIFIER>" },
        done: Boolean(st.accessToken),
        actionHtml: `<a class="btn btn-primary btn-sm" href="${escapeHtml(appUrl("token"))}">Ir a POST /token</a> <a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl("token"))}" target="_blank" rel="noopener">Nueva pestaña ↗</a>`,
      },
      {
        num: 5, title: "Renovar Token (POST /refresh)", dir: "req", arrow: "Client → Auth Server", method: "POST",
        endpoint: `${AUTH_URL}/refresh`,
        payload: { refresh_token: st.refreshToken || "(pendiente)" },
        done: Boolean(st.refreshToken),
        actionHtml: `<a class="btn btn-primary btn-sm" href="${escapeHtml(appUrl("refresh"))}">Ir a POST /refresh</a> <a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl("refresh"))}" target="_blank" rel="noopener">Nueva pestaña ↗</a>`,
      },
      {
        num: 6, title: "Consumir Resource Server (:8001)", dir: "req", arrow: "Client → Resource Server", method: "GET",
        endpoint: `${RES_URL}/api/profile | /api/products`,
        payload: { access_token: st.accessToken ? `${st.accessToken.slice(0, 28)}...` : "(pendiente)" },
        done: Boolean(st.accessToken),
        actionHtml: `<a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/profile"))}">GET /api/profile</a> <a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/products"))}">GET /api/products</a>`,
      },
    ];
  }

  if (labId === "lab1") {
    const authQs = new URLSearchParams({
      response_type: "code", client_id: st.clientId, redirect_uri: st.redirectUri, scope: st.scope, state: st.state,
    }).toString();
    return [
      {
        num: 1, title: "Authorization Request (GET /authorize)", dir: "req", arrow: "Client → Auth Server", method: "GET",
        endpoint: `${AUTH_URL}/authorize`,
        payload: Object.fromEntries(new URLSearchParams(authQs)),
        done: Boolean(st.code),
        actionHtml: `<a class="btn btn-primary btn-sm" href="${escapeHtml(appUrl(`authorize?${authQs}`))}">Ir a GET /authorize</a> <a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl(`authorize?${authQs}`))}" target="_blank" rel="noopener">Nueva pestaña ↗</a>`,
      },
      {
        num: 2, title: "Callback (?code=...&state=...)", dir: "res", arrow: "Auth Server → Callback", method: "302",
        endpoint: `${st.redirectUri}?code=${st.code || "..."}`,
        payload: { code: st.code || "(pendiente)", state: st.state },
        done: Boolean(st.code),
      },
      {
        num: 3, title: "Token Exchange (POST /token)", dir: "req", arrow: "Client → Auth Server", method: "POST",
        endpoint: `${AUTH_URL}/token`,
        payload: { grant_type: "authorization_code", client_id: st.clientId, client_secret: st.clientSecret, code: st.code || "<CODE>" },
        done: Boolean(st.accessToken),
        actionHtml: `<a class="btn btn-primary btn-sm" href="${escapeHtml(appUrl("token"))}">Ir a POST /token</a> <a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl("refresh"))}">Ir a POST /refresh</a>`,
      },
      {
        num: 4, title: "Consumir Resource Server (:8001)", dir: "req", arrow: "Client → Resource Server", method: "GET",
        endpoint: `${RES_URL}/api/profile | /api/products`,
        payload: { access_token: st.accessToken ? `${st.accessToken.slice(0, 28)}...` : "(pendiente)" },
        done: Boolean(st.accessToken),
        actionHtml: `<a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/profile"))}">GET /api/profile</a> <a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/products"))}">GET /api/products</a>`,
      },
    ];
  }

  if (labId === "lab3") {
    return [
      {
        num: 1, title: "Token Request (POST /token)", dir: "req", arrow: "Client → Auth Server", method: "POST",
        endpoint: `${AUTH_URL}/token`,
        payload: { grant_type: "client_credentials", client_id: st.clientId, client_secret: st.clientSecret, scope: st.scope },
        done: Boolean(st.accessToken),
        actionHtml: `<a class="btn btn-primary btn-sm" href="${escapeHtml(appUrl("token?grant_type=client_credentials"))}">Ir a POST /token</a>`,
      },
      {
        num: 2, title: "Consumir /api/products (:8001)", dir: "req", arrow: "Client → Resource Server", method: "GET",
        endpoint: `${RES_URL}/api/products`,
        payload: { scope: "products:read (sin refresh_token)" },
        done: Boolean(st.accessToken),
        actionHtml: `<a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/products"))}">GET /api/products</a> <a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl("api/profile"))}">Probar 403 en /api/profile</a>`,
      },
    ];
  }

  if (labId === "lab4") {
    const authQs = new URLSearchParams({
      response_type: "token", client_id: st.clientId, redirect_uri: st.redirectUri, scope: st.scope, state: st.state,
    }).toString();
    return [
      {
        num: 1, title: "Authorization Request (response_type=token)", dir: "req", arrow: "Client → Auth Server", method: "GET",
        endpoint: `${AUTH_URL}/authorize`,
        payload: Object.fromEntries(new URLSearchParams(authQs)),
        done: Boolean(st.accessToken),
        actionHtml: `<a class="btn btn-danger btn-sm" href="${escapeHtml(appUrl(`authorize?${authQs}`))}">Ir a GET /authorize (Implicit)</a>`,
      },
      {
        num: 2, title: "Fragmento #access_token en Callback", dir: "res", arrow: "Auth Server → Browser", method: "302",
        endpoint: `${st.redirectUri}#access_token=...`,
        payload: { access_token: st.accessToken || "(pendiente)", refresh_token: "NO EMITIDO" },
        done: Boolean(st.accessToken),
        actionHtml: `<a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/profile"))}">Probar GET /api/profile</a>`,
      },
    ];
  }

  if (labId === "lab5") {
    return [
      {
        num: 1, title: "Enviar credenciales en POST /token", dir: "req", arrow: "User → Client → Auth", method: "POST",
        endpoint: `${AUTH_URL}/token`,
        payload: { grant_type: "password", client_id: st.clientId, username: appState.student.username || "<usuario>", scope: st.scope },
        done: Boolean(st.accessToken),
        actionHtml: `<a class="btn btn-danger btn-sm" href="${escapeHtml(appUrl("token?grant_type=password"))}">Ir a POST /token (ROPC)</a>`,
      },
      {
        num: 2, title: "Consumir Resource Server (:8001)", dir: "req", arrow: "Client → Resource Server", method: "GET",
        endpoint: `${RES_URL}/api/profile`,
        payload: { access_token: st.accessToken ? `${st.accessToken.slice(0, 28)}...` : "(pendiente)" },
        done: Boolean(st.accessToken),
        actionHtml: `<a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/profile"))}">GET /api/profile</a>`,
      },
    ];
  }

  return [
    {
      num: 1, title: "Solicitar códigos (POST /device/code)", dir: "req", arrow: "Client → Auth Server", method: "POST",
      endpoint: `${AUTH_URL}/device/code`,
      payload: { client_id: st.clientId, scope: st.scope },
      done: Boolean(st.deviceCode),
      actionHtml: `<a class="btn btn-primary btn-sm" href="${escapeHtml(appUrl("device/code"))}">Ir a POST /device/code</a>`,
    },
    {
      num: 2, title: "Autorizar dispositivo (/device)", dir: "req", arrow: "User → Auth Server", method: "POST",
      endpoint: `${AUTH_URL}/device`,
      payload: { user_code: st.userCode || "<USER_CODE>" },
      done: Boolean(st.accessToken),
      actionHtml: `<a class="btn btn-primary btn-sm" href="${escapeHtml(appUrl(`device?user_code=${st.userCode}`))}">Ir a /device</a> <a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl(`device?user_code=${st.userCode}`))}" target="_blank" rel="noopener">Nueva pestaña ↗</a>`,
    },
    {
      num: 3, title: "Polling en POST /token", dir: "req", arrow: "Client → Auth Server", method: "POST",
      endpoint: `${AUTH_URL}/token`,
      payload: { grant_type: "urn:ietf:params:oauth:grant-type:device_code", device_code: st.deviceCode || "<DEVICE_CODE>" },
      done: Boolean(st.accessToken),
      actionHtml: `<a class="btn btn-primary btn-sm" href="${escapeHtml(appUrl("token?grant_type=urn:ietf:params:oauth:grant-type:device_code"))}">Ir a Polling (/token)</a>`,
    },
    {
      num: 4, title: "Consumir Resource Server (:8001)", dir: "req", arrow: "Client → Resource Server", method: "GET",
      endpoint: `${RES_URL}/api/profile | /api/products`,
      payload: { access_token: st.accessToken ? `${st.accessToken.slice(0, 28)}...` : "(pendiente)" },
      done: Boolean(st.accessToken),
      actionHtml: `<a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/profile"))}">GET /api/profile</a> <a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/products"))}">GET /api/products</a>`,
    },
  ];
}

window.openLab = function (labId) {
  appState.activeLab = labId;
  appState.labViewMode = "detail";
  appState.detailTab = "action";
  saveLabState();
  routeApp();
};

window.backToLabsGrid = function () {
  appState.labViewMode = "grid";
  routeApp();
};

window.selectLabStep = function (stepNum) {
  appState.labs[appState.activeLab].selectedStep = stepNum;
  renderLabDetail();
};

window.setDetailTab = function (tab) {
  appState.detailTab = tab;
  renderLabDetail();
};

window.generateLab2Pkce = async function () {
  const st = appState.labs.lab2;
  st.codeVerifier = generateCodeVerifier(64);
  st.codeChallenge = await computeS256Challenge(st.codeVerifier);
  st.selectedStep = 2;
  saveLabState();
  renderLabDetail();
};

window.resetLab = function (labId) {
  const fresh = DEFAULT_LABS()[labId];
  appState.labs[labId] = fresh;
  saveLabState();
  renderLabDetail();
};

function renderLabDetail() {
  const labId = appState.activeLab;
  const def = LAB_DEFS[labId];
  const st = appState.labs[labId];
  const steps = getLabSteps(labId);
  const currentStep = steps.find((s) => s.num === st.selectedStep) || steps[0];
  const container = document.getElementById("lab-detail-view");

  const stepsListHtml = steps.map((s) => `
    <button class="step-item ${s.num === currentStep.num ? "active" : ""} ${s.done ? "done" : ""}" type="button" onclick="selectLabStep(${s.num})">
      <div class="step-item-left">
        <span class="step-num">${s.done ? "✓" : s.num}</span>
        <div>
          <span class="step-label">${escapeHtml(s.title)}</span>
          <span class="step-arrow">${escapeHtml(s.arrow)}</span>
        </div>
      </div>
      <span class="dir-pill ${s.dir === "req" ? "dir-req" : "dir-res"}">${escapeHtml(s.method)}</span>
    </button>`).join("");

  const jsonPreview = JSON.stringify({ method: currentStep.method, endpoint: currentStep.endpoint, payload: currentStep.payload }, null, 2);

  let rightPanel = "";
  if (appState.detailTab === "action") {
    rightPanel = `
      ${currentStep.actionHtml ? `<div class="action-box">${currentStep.actionHtml}</div>` : ""}
      <div class="field-head">
        <span class="muted text-xs">${escapeHtml(currentStep.method)} · ${escapeHtml(currentStep.endpoint)}</span>
        <button class="btn-copy" type="button" onclick='copyText(${JSON.stringify(jsonPreview)}, this)'>Copiar</button>
      </div>
      <pre>${escapeHtml(jsonPreview)}</pre>`;
  } else if (appState.detailTab === "hints") {
    rightPanel = `
      <h4 class="sub-label">Pistas de depuración / examen</h4>
      <ul class="clean-list">${def.debugTips.map((t) => `<li>${escapeHtml(t)}</li>`).join("")}</ul>`;
  } else {
    rightPanel = `
      <h4 class="sub-label">Notas de seguridad</h4>
      <ul class="clean-list">${def.securityNotes.map((n) => `<li>${escapeHtml(n)}</li>`).join("")}</ul>`;
  }

  container.innerHTML = `
    <div class="lab-detail-header">
      <div class="lab-detail-title">
        <button class="btn btn-secondary btn-sm" type="button" onclick="backToLabsGrid()">← Volver a Labs</button>
        <h2>${escapeHtml(def.title)}</h2>
        <span class="badge ${def.badge.cls}">${escapeHtml(def.badge.text)}</span>
      </div>
      <button class="btn btn-secondary btn-sm" type="button" onclick="resetLab('${labId}')">Reiniciar</button>
    </div>

    <div class="lab-columns">
      <section class="card">
        <div class="actors-strip">${def.actors.map((a) => `<span class="badge">${escapeHtml(a)}</span>`).join("")}</div>
        <div class="step-list">${stepsListHtml}</div>
      </section>

      <section class="card">
        <div class="detail-tabs">
          <button class="detail-tab ${appState.detailTab === "action" ? "active" : ""}" type="button" onclick="setDetailTab('action')">Acción / Endpoint</button>
          <button class="detail-tab ${appState.detailTab === "hints" ? "active" : ""}" type="button" onclick="setDetailTab('hints')">Pistas</button>
          <button class="detail-tab ${appState.detailTab === "security" ? "active" : ""}" type="button" onclick="setDetailTab('security')">Seguridad</button>
        </div>
        ${rightPanel}
      </section>
    </div>

    <details class="lab-accordion">
      <summary>Qué no olvidar en la prueba y resumen de tokens</summary>
      <div class="accordion-body two-col-equal">
        <div>
          <h4 class="sub-label">Qué no olvidar en la prueba</h4>
          <ol class="clean-list">${def.examKeyPoints.map((k) => `<li>${escapeHtml(k)}</li>`).join("")}</ol>
        </div>
        <div>
          <h4 class="sub-label">Resumen de tokens de este Lab</h4>
          <table class="data-table">
            <tbody>
              <tr><td><code>access_token</code></td><td class="val-cell">${escapeHtml(st.accessToken || "—")}</td></tr>
              <tr><td><code>refresh_token</code></td><td class="val-cell">${labId === "lab3" || labId === "lab4" ? "No aplica" : escapeHtml(st.refreshToken || "—")}</td></tr>
              <tr><td><code>scope</code></td><td class="val-cell">${escapeHtml(st.grantedScope || "—")}</td></tr>
            </tbody>
          </table>
        </div>
      </div>
    </details>
  `;
}

/* ---------- Herramientas ---------- */
async function updateShaTool() {
  const prefix = document.getElementById("tool-sha-prefix").value;
  const email = document.getElementById("tool-sha-email").value;
  const codigo = document.getElementById("tool-sha-codigo").value;
  document.getElementById("tool-sha-output").value = await computeSha256Hex(`${prefix}${email}${codigo}`);
}

function updateJwtTool() {
  const token = document.getElementById("tool-jwt-input").value.trim();
  const statusEl = document.getElementById("jwt-status-badge");
  const scopeEl = document.getElementById("jwt-scope-badge");
  const timesEl = document.getElementById("jwt-times");
  const hdrOut = document.getElementById("jwt-header-out");
  const payOut = document.getElementById("jwt-payload-out");

  if (!token) {
    statusEl.className = "badge";
    statusEl.textContent = "Esperando token";
    scopeEl.textContent = "scope: —";
    timesEl.textContent = "";
    hdrOut.textContent = "{}";
    payOut.textContent = "{}";
    return;
  }
  try {
    const parts = token.split(".");
    if (parts.length !== 3) throw new Error("El JWT debe tener 3 segmentos");
    const header = decodeJwtPart(parts[0]);
    const payload = decodeJwtPart(parts[1]);
    hdrOut.textContent = JSON.stringify(header, null, 2);
    payOut.textContent = JSON.stringify(payload, null, 2);
    scopeEl.textContent = `scope: ${payload.scope || "(sin scope)"}`;
    const now = Math.floor(Date.now() / 1000);
    if (typeof payload.exp === "number") {
      const expired = now >= payload.exp;
      statusEl.className = expired ? "badge badge-red" : "badge badge-green";
      statusEl.textContent = expired ? "Expirado" : `Vigente (${payload.exp - now}s)`;
      timesEl.textContent = `iat: ${payload.iat ? new Date(payload.iat * 1000).toLocaleString("es-EC") : "—"} | exp: ${new Date(payload.exp * 1000).toLocaleString("es-EC")}`;
    } else {
      statusEl.className = "badge";
      statusEl.textContent = "Sin exp";
      timesEl.textContent = "";
    }
  } catch (err) {
    statusEl.className = "badge badge-red";
    statusEl.textContent = "JWT inválido";
    timesEl.textContent = err.message;
  }
}

function renderSnippet() {
  const lang = document.getElementById("snippet-lang").value;
  const ep = appState.snippetEp;
  const cid = document.getElementById("snip-client-id").value.trim();
  const csec = document.getElementById("snip-client-secret").value.trim();
  const code = document.getElementById("snip-code").value.trim();
  const verifier = document.getElementById("snip-verifier").value.trim();
  const devCode = document.getElementById("snip-device-code").value.trim();
  const passSha = document.getElementById("snip-password").value.trim();
  const refresh = document.getElementById("snip-refresh").value.trim();
  const access = document.getElementById("snip-access").value.trim();
  const u = appState.student.username || "usuario";

  let out = "";
  if (lang === "curl") {
    if (ep === "authorize") out = `curl -i -G "${AUTH_URL}/authorize" \\\n  --data-urlencode "response_type=code" \\\n  --data-urlencode "client_id=${cid}" \\\n  --data-urlencode "redirect_uri=${AUTH_URL}/callback" \\\n  --data-urlencode "scope=profile:read products:read" \\\n  --data-urlencode "state=demo123"`;
    else if (ep === "implicit") out = `curl -i -G "${AUTH_URL}/authorize" \\\n  --data-urlencode "response_type=token" \\\n  --data-urlencode "client_id=lab-implicit-client" \\\n  --data-urlencode "redirect_uri=${AUTH_URL}/callback" \\\n  --data-urlencode "scope=profile:read products:read"`;
    else if (ep === "ropc") out = `curl -s -X POST "${AUTH_URL}/token" \\\n  -d "grant_type=password" -d "client_id=lab-ropc-client" \\\n  -d "username=${u}" -d "password=${passSha}" -d "scope=profile:read products:read"`;
    else if (ep === "device_code") out = `curl -s -X POST "${AUTH_URL}/device/code" \\\n  -d "client_id=lab-device-client" -d "scope=profile:read products:read"`;
    else if (ep === "device_verify") out = `curl -s -X POST "${AUTH_URL}/device" \\\n  -d "user_code=ABCD-1234" -d "username=${u}" -d "password=${passSha}" -d "action=approve"`;
    else if (ep === "device_poll") out = `curl -s -X POST "${AUTH_URL}/token" \\\n  -d "grant_type=urn:ietf:params:oauth:grant-type:device_code" \\\n  -d "client_id=lab-device-client" -d "device_code=${devCode}"`;
    else if (ep === "token") out = `curl -s -X POST "${AUTH_URL}/token" \\\n  -d "grant_type=authorization_code" -d "client_id=${cid}" \\\n  -d "code=${code}" -d "redirect_uri=${AUTH_URL}/callback"${csec ? ` \\\n  -d "client_secret=${csec}"` : ` \\\n  -d "code_verifier=${verifier}"`}`;
    else if (ep === "refresh") out = `curl -s -X POST "${AUTH_URL}/refresh" \\\n  -H "Content-Type: application/json" \\\n  -d '{"refresh_token": "${refresh}"}'`;
    else out = `curl -s "${RES_URL}${ep === "profile" ? "/api/profile" : "/api/products"}" \\\n  -H "Authorization: Bearer ${access}"`;
  } else {
    if (ep === "authorize" || ep === "implicit") out = `import requests\n\nr = requests.get("${AUTH_URL}/authorize", params={\n    "response_type": "${ep === "implicit" ? "token" : "code"}",\n    "client_id": "${cid}",\n    "redirect_uri": "${AUTH_URL}/callback",\n    "scope": "profile:read products:read",\n    "state": "demo123",\n})\nprint(r.status_code)`;
    else if (ep === "ropc") out = `import requests\n\nr = requests.post("${AUTH_URL}/token", data={\n    "grant_type": "password",\n    "client_id": "lab-ropc-client",\n    "username": "${u}",\n    "password": "${passSha}",\n    "scope": "profile:read products:read",\n})\nprint(r.status_code, r.json())`;
    else if (ep === "device_code") out = `import requests\n\nr = requests.post("${AUTH_URL}/device/code", data={"client_id": "lab-device-client", "scope": "profile:read products:read"})\nprint(r.status_code, r.json())`;
    else if (ep === "device_verify") out = `import requests\n\nr = requests.post("${AUTH_URL}/device", data={"user_code": "ABCD-1234", "username": "${u}", "password": "${passSha}", "action": "approve"})\nprint(r.status_code)`;
    else if (ep === "device_poll") out = `import requests\n\nr = requests.post("${AUTH_URL}/token", data={"grant_type": "urn:ietf:params:oauth:grant-type:device_code", "client_id": "lab-device-client", "device_code": "${devCode}"})\nprint(r.status_code, r.json())`;
    else if (ep === "token") out = `import requests\n\nr = requests.post("${AUTH_URL}/token", data={\n    "grant_type": "authorization_code",\n    "client_id": "${cid}",\n    "code": "${code}",\n    "redirect_uri": "${AUTH_URL}/callback",\n${csec ? `    "client_secret": "${csec}",\n` : `    "code_verifier": "${verifier}",\n`}})\nprint(r.status_code, r.json())`;
    else if (ep === "refresh") out = `import requests\n\nr = requests.post("${AUTH_URL}/refresh", json={"refresh_token": "${refresh}"})\nprint(r.status_code, r.json())`;
    else out = `import requests\n\nr = requests.get("${RES_URL}${ep === "profile" ? "/api/profile" : "/api/products"}", headers={"Authorization": "Bearer ${access}"})\nprint(r.status_code, r.json())`;
  }
  document.getElementById("snippet-title").textContent = `${lang.toUpperCase()} · ${ep}`;
  document.getElementById("snippet-output").textContent = out;
}

function syncSnippetsFromActiveLab() {
  const st = appState.labs[appState.activeLab];
  document.getElementById("snip-client-id").value = st.clientId || "";
  document.getElementById("snip-client-secret").value = st.clientSecret || "";
  document.getElementById("snip-code").value = st.code || "AUTH_CODE_AQUI";
  document.getElementById("snip-verifier").value = st.codeVerifier || "CODE_VERIFIER_AQUI";
  document.getElementById("snip-device-code").value = st.deviceCode || "DEVICE_CODE_AQUI";
  document.getElementById("snip-password").value =
    appState.student.passwordHash || document.getElementById("tool-sha-output")?.value || "HASH_SHA256_AQUI";
  document.getElementById("snip-refresh").value = st.refreshToken || "REFRESH_TOKEN_AQUI";
  document.getElementById("snip-access").value = st.accessToken || "ACCESS_TOKEN_AQUI";
  renderSnippet();
}

/* ---------- Inicialización ---------- */
document.addEventListener("DOMContentLoaded", () => {
  initTheme();
  loadLabState();

  document.getElementById("btn-theme-toggle").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme");
    applyTheme(cur === "light" ? "dark" : "light");
  });

  document.querySelectorAll(".tool-pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      document.querySelectorAll(".tool-pill").forEach((p) => p.classList.remove("active"));
      document.querySelectorAll(".tool-panel").forEach((p) => p.classList.remove("active"));
      pill.classList.add("active");
      appState.activeTool = pill.dataset.tool;
      document.getElementById(`tool-panel-${pill.dataset.tool}`).classList.add("active");
    });
  });

  document.querySelectorAll(".open-lab-btn").forEach((btn) => {
    btn.addEventListener("click", () => openLab(btn.dataset.lab));
  });

  document.getElementById("btn-open-student").addEventListener("click", openStudentModal);
  document.getElementById("modal-close").addEventListener("click", closeOAuthModal);
  document.getElementById("oauth-modal").addEventListener("click", (e) => {
    if (e.target.id === "oauth-modal") closeOAuthModal();
  });

  document.querySelectorAll(".btn-copy[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = document.getElementById(btn.dataset.copyTarget);
      if (!target) return;
      copyText(target.value !== undefined ? target.value : target.textContent, btn);
    });
  });

  document.getElementById("btn-gen-pkce").addEventListener("click", async () => {
    const v = generateCodeVerifier(document.getElementById("tool-pkce-len").value);
    const c = await computeS256Challenge(v);
    document.getElementById("tool-pkce-verifier").value = v;
    document.getElementById("tool-pkce-challenge").value = c;
  });

  document.getElementById("tool-sha-email").addEventListener("input", updateShaTool);
  document.getElementById("tool-sha-codigo").addEventListener("input", updateShaTool);

  document.getElementById("tool-jwt-input").addEventListener("input", updateJwtTool);
  document.getElementById("btn-load-access-jwt").addEventListener("click", () => {
    const tok = getLatestToken("accessToken");
    if (!tok) return alert("Aún no hay ningún access_token emitido.");
    document.getElementById("tool-jwt-input").value = tok;
    updateJwtTool();
  });
  document.getElementById("btn-load-refresh-jwt").addEventListener("click", () => {
    const tok = getLatestToken("refreshToken");
    if (!tok) return alert("Aún no hay ningún refresh_token emitido.");
    document.getElementById("tool-jwt-input").value = tok;
    updateJwtTool();
  });

  document.querySelectorAll(".snip-ep-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".snip-ep-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      appState.snippetEp = btn.dataset.ep;
      renderSnippet();
    });
  });
  document.getElementById("snippet-lang").addEventListener("change", renderSnippet);
  document.getElementById("btn-sync-snippets").addEventListener("click", syncSnippetsFromActiveLab);
  ["snip-client-id", "snip-client-secret", "snip-code", "snip-verifier", "snip-device-code", "snip-password", "snip-refresh", "snip-access"].forEach(
    (id) => document.getElementById(id).addEventListener("input", renderSnippet)
  );

  document.getElementById("btn-gen-pkce").click();
  updateShaTool();
  renderSnippet();
  loadStudentFromStorage();
  window.addEventListener("hashchange", routeApp);
  routeApp();
});
