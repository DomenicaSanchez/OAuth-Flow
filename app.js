"use strict";

const STUDENT_STORAGE_KEY = "oauth_lab_student";
const STATE_STORAGE_KEY = "oauth_lab_state";
const THEME_STORAGE_KEY = "oauth_lab_theme";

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

const { basePath: BASE_PATH } = detectBasePathAndRoute();
window.__OAUTH_BASE_PATH__ = BASE_PATH;

const BASE_SUFFIX = BASE_PATH === "/" ? "" : BASE_PATH.replace(/\/$/, "");
const AUTH_URL = `${window.location.origin}${BASE_SUFFIX}`;
const RES_URL = AUTH_URL; // Sin :8001 sobre GitHub Pages ni rutas estáticas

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

const DEFAULT_LABS = () => ({
  lab1: {
    clientId: "lab-web-client",
    redirectUri: `${AUTH_URL}/callback/`,
    scope: "profile:read products:read",
    authReqDone: false,
    callbackDone: false,
    tokenDone: false,
    apiDone: false,
    selectedStep: 1,
  },
  lab2: {
    clientId: "lab-pkce-client",
    redirectUri: `${AUTH_URL}/callback/`,
    scope: "profile:read products:read",
    codeVerifier: "",
    codeChallenge: "",
    pkceDone: false,
    authReqDone: false,
    callbackDone: false,
    tokenDone: false,
    refreshDone: false,
    selectedStep: 1,
  },
  lab3: {
    clientId: "lab-m2m-client",
    scope: "products:read",
    tokenDone: false,
    apiDone: false,
    selectedStep: 1,
  },
  lab4: {
    clientId: "lab-implicit-client",
    redirectUri: `${AUTH_URL}/callback/`,
    scope: "profile:read products:read",
    authReqDone: false,
    callbackDone: false,
    apiDone: false,
    selectedStep: 1,
  },
  lab5: {
    clientId: "lab-ropc-client",
    scope: "profile:read products:read",
    tokenDone: false,
    apiDone: false,
    selectedStep: 1,
  },
  lab6: {
    clientId: "lab-device-client",
    scope: "profile:read products:read",
    deviceCodeDone: false,
    deviceVerifyDone: false,
    tokenDone: false,
    apiDone: false,
    selectedStep: 1,
  },
});

const appState = {
  activeLab: "lab2",
  labViewMode: "grid",
  detailTab: "action",
  activeTool: "pkce",
  snippetEp: "authorize",
  stepHints: {},
  endpointHints: {},
  showPostmanBox: false,
  student: { email: "", username: "", passwordHash: "", registered: false },
  labs: DEFAULT_LABS(),
  lastHttpResponse: null,
};

const LAB_DEFS = {
  lab2: {
    title: "Authorization Code + PKCE",
    badge: { text: "Recomendado · Reto", cls: "badge-green" },
    actors: ["Client (Público)", "Auth Server", "User", "Resource Server"],
    securityNotes: [
      "Usar siempre code_challenge_method=S256 (nunca 'plain').",
      "El code_verifier (43–128 chars) se envía únicamente en POST /token.",
      "OAuth 2.1 recomienda PKCE incluso para clientes confidenciales.",
      "Rotar refresh_token en cada llamada a POST /refresh.",
    ],
    debugTips: [
      "invalid_pkce: Base64URL(SHA256(code_verifier)) no coincide con code_challenge.",
      "400 invalid_grant: el code ya se usó (single-use) o code_verifier es incorrecto.",
      "POST /token canjea code + code_verifier; POST /refresh usa el refresh_token.",
    ],
    examKeyPoints: [
      "code_challenge = Base64URL(SHA-256(code_verifier)) sin padding y método S256.",
      "El code_verifier nunca viaja en GET /authorize; solo en POST /token.",
      "POST /refresh rota el refresh_token y emite un nuevo access_token.",
    ],
  },
  lab1: {
    title: "Authorization Code",
    badge: { text: "Confidencial", cls: "badge-blue" },
    actors: ["Client (Backend)", "Auth Server", "User", "Resource Server"],
    securityNotes: [
      "Usar HTTPS en producción para proteger codes y tokens.",
      "Validar state en /callback para mitigar CSRF.",
      "Proteger client_secret solo en el backend.",
      "Authorization codes de vida corta y un solo uso.",
    ],
    debugTips: [
      "401 Unauthorized: falta 'Authorization: Bearer <token>', expiró o firma inválida.",
      "400 invalid_grant: code ya usado o redirect_uri no coincide.",
      "401 invalid_client: client_secret incorrecto para lab-web-client.",
    ],
    examKeyPoints: [
      "Usa client_secret solo en backend al llamar a POST /token.",
      "El authorization_code es de un solo uso; state protege contra CSRF.",
      "Emite access_token + refresh_token.",
    ],
  },
  lab3: {
    title: "Client Credentials (M2M)",
    badge: { text: "M2M", cls: "badge-amber" },
    actors: ["Client (M2M)", "Auth Server", "Resource Server"],
    securityNotes: [
      "Solo para clientes confidenciales (backend a backend).",
      "Rotar periódicamente client_secret.",
      "NO involucra usuario final y NO emite refresh_token.",
      "Aplicar menor privilegio en los scopes.",
    ],
    debugTips: [
      "403 Forbidden en /api/profile: lab-m2m-client solo tiene scope products:read.",
      "No hay refresh_token en M2M.",
      "401 invalid_client: client_id o client_secret incorrectos.",
    ],
    examKeyPoints: [
      "Flujo máquina a máquina sin usuario ni /authorize.",
      "Nunca emite refresh_token.",
      "Menor privilegio asignando únicamente los scopes necesarios.",
    ],
  },
  lab6: {
    title: "Device Code (RFC 8628)",
    badge: { text: "RFC 8628", cls: "badge-blue" },
    actors: ["Client (TV / CLI)", "Auth Server", "User (Otro dispositivo)"],
    securityNotes: [
      "user_code corto con alta entropía y sin caracteres ambiguos.",
      "Rate limiting al polling respetando interval (slow_down).",
      "Expiración razonable (ej. 900s).",
      "Mostrar verification_uri completa contra phishing.",
    ],
    debugTips: [
      "400 authorization_pending: el usuario aún no aprueba en /device.",
      "400 slow_down: polling antes de cumplir interval (5s).",
      "400 access_denied / expired_token: rechazado o expirado.",
    ],
    examKeyPoints: [
      "Para dispositivos sin navegador o entrada limitada.",
      "Separa device_code (polling) de user_code (aprobación en /device).",
      "Usa grant_type=urn:ietf:params:oauth:grant-type:device_code.",
    ],
  },
  lab4: {
    title: "Implicit Flow",
    badge: { text: "DEPRECATED", cls: "badge-red" },
    actors: ["Client (SPA)", "Auth Server", "User"],
    securityNotes: [
      "Deprecado y eliminado en OAuth 2.1.",
      "El access_token queda expuesto en el fragmento # de la URL.",
      "No emite refresh_token.",
      "Vulnerable a inyección de tokens.",
    ],
    debugTips: [
      "No hay refresh_token en flujo Implicit.",
      "401 Unauthorized: verifica que copiaste completo el token del fragmento #.",
      "Su reemplazo es Authorization Code + PKCE.",
    ],
    examKeyPoints: [
      "Usa response_type=token y devuelve access_token en el fragmento #.",
      "No usa code ni emite refresh_token.",
      "Eliminado en OAuth 2.1.",
    ],
  },
  lab5: {
    title: "Resource Owner Password",
    badge: { text: "DEPRECATED", cls: "badge-red" },
    actors: ["User", "Client", "Auth Server"],
    securityNotes: [
      "Deprecado y eliminado en OAuth 2.1.",
      "El cliente accede directamente a la contraseña del usuario.",
      "No soporta MFA ni SSO/OIDC.",
      "Solo válido en migraciones legacy.",
    ],
    debugTips: [
      "401 invalid_grant: estudiante no registrado o hash SHA-256 incorrecto.",
      "401/403 en /api/profile: revisa 'Bearer <token>' y scope.",
      "Si comprometen al cliente, roban contraseñas.",
    ],
    examKeyPoints: [
      "Usa grant_type=password enviando username y password directo a POST /token.",
      "Rompe la delegación de credenciales.",
      "Eliminado en OAuth 2.1.",
    ],
  },
};

/* ---------- Utilidades & Persistencia ---------- */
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
    localStorage.setItem(STATE_STORAGE_KEY, JSON.stringify({ activeLab: appState.activeLab, labs: appState.labs }));
  } catch {
    // Ignorar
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
    // Ignorar
  }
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

/* ---------- Enrutador real ---------- */
function parseCurrentRoute() {
  const { routePath } = detectBasePathAndRoute();
  const fragRaw = (window.location.hash || "").replace(/^#/, "");
  return {
    path: routePath,
    query: new URLSearchParams(window.location.search),
    fragment: new URLSearchParams(fragRaw),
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

  document.querySelector('.nav-tab[data-tab="labs"]')?.classList.add("active");
  epSec.classList.add("active");

  if (path === "/authorize") return renderAuthorizePage(query);
  if (path === "/callback") return renderCallbackPage(query, fragment);
  if (path === "/token") return renderTokenPage(query);
  if (path === "/refresh") return renderRefreshPage();
  if (path === "/device/code") return renderDeviceCodePage();
  if (path === "/device") return renderDeviceVerifyPage(query);
  if (path === "/api/profile") return renderResourceApiPage("/api/profile");
  if (path === "/api/products") return renderResourceApiPage("/api/products");

  window.location.replace(appUrl(""));
}

/* ---------- Helper de barra URL + Panel de Pistas opcionales + Postman ---------- */
function renderEndpointShell({ method, simulatedUrl, newTabUrl, leftHtml, epKey, hints, curlCmd, postmanSpec }) {
  const hLvl = appState.endpointHints[epKey] || 0;
  const hLabel = hLvl === 0 ? "Pista 1" : hLvl === 1 ? "Pista 2" : hLvl === 2 ? "Ver solución" : "Ocultar";
  const mCls = method === "GET" ? "method-get" : "method-post";
  const pmText = JSON.stringify(postmanSpec, null, 2);

  return `
    <div class="lab-detail-header">
      <div class="lab-detail-title">
        <a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl(""))}">← Volver al Lab</a>
        <span class="muted text-xs">Modo reto (sin auto-completado)</span>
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
        <details>
          <summary style="cursor:pointer;font-weight:600;font-size:0.9rem">Pistas progresivas (opcional)</summary>
          <div style="margin-top:0.75rem">
            <button class="btn btn-secondary btn-sm" type="button" onclick="advanceEndpointHint('${escapeHtml(epKey)}')">${hLabel}</button>
            ${hLvl > 0 ? `<div class="hint-panel">${escapeHtml(hints[hLvl - 1])}</div>` : ""}
          </div>
        </details>

        <details style="margin-top:0.85rem">
          <summary style="cursor:pointer;font-weight:600;font-size:0.9rem">Ver equivalente en Postman</summary>
          <div style="margin-top:0.75rem">
            <div class="field-head">
              <span class="muted text-xs">Apunta a <code>backend_local/</code> (:8000 / :8001)</span>
              <button class="btn-copy" type="button" onclick='copyText(${JSON.stringify(pmText)}, this)'>Copiar</button>
            </div>
            <pre>${escapeHtml(pmText)}</pre>
          </div>
        </details>

        <details style="margin-top:0.85rem">
          <summary style="cursor:pointer;font-weight:600;font-size:0.9rem">Ver cURL equivalente</summary>
          <div style="margin-top:0.75rem">
            <div class="field-head">
              <span class="muted text-xs">Para terminal</span>
              <button class="btn-copy" type="button" onclick='copyText(${JSON.stringify(curlCmd)}, this)'>Copiar</button>
            </div>
            <pre>${escapeHtml(curlCmd)}</pre>
          </div>
        </details>
      </aside>
    </div>
  `;
}

window.advanceEndpointHint = function (epKey) {
  appState.endpointHints[epKey] = ((appState.endpointHints[epKey] || 0) + 1) % 4;
  routeApp();
};

/* ---------- 1. Vista GET/POST /authorize (Login vacío, sin auto-relleno) ---------- */
function renderAuthorizePage(query) {
  const responseType = query.get("response_type") || "";
  const clientId = query.get("client_id") || "";
  const redirectUri = query.get("redirect_uri") || "";
  const scope = query.get("scope") || "";
  const state = query.get("state") || "";
  const codeChallenge = query.get("code_challenge") || "";
  const codeChallengeMethod = query.get("code_challenge_method") || "";

  const qs = window.location.search.replace(/^\?/, "");
  const simUrl = `${AUTH_URL}/authorize/${qs ? `?${qs}` : ""}`;

  let validationErr = "";
  if (!responseType || !clientId || !redirectUri) {
    validationErr = "Faltan parámetros obligatorios en la URL (response_type, client_id, redirect_uri).";
  } else if (clientId === "lab-pkce-client" && (!codeChallenge || codeChallengeMethod !== "S256")) {
    validationErr = "PKCE inválido: se requiere code_challenge y code_challenge_method=S256 (no 'plain').";
  }

  const leftHtml = `
    <div class="card-head">
      <div>
        <h2>Authorization Server — /authorize</h2>
        <p class="muted">Autentícate manualmente con tu usuario y hash SHA-256.</p>
      </div>
      <span class="badge ${responseType === "token" ? "badge-red" : codeChallenge ? "badge-green" : "badge-blue"}">
        ${escapeHtml(responseType || "sin response_type")}
      </span>
    </div>
    <div class="modal-meta">
      <div><strong>client_id:</strong> <code>${escapeHtml(clientId || "—")}</code> · <strong>scope:</strong> <code>${escapeHtml(scope || "—")}</code></div>
      <div><strong>state:</strong> <code>${escapeHtml(state || "—")}</code> ${codeChallenge ? `· <strong>method:</strong> <code>${escapeHtml(codeChallengeMethod)}</code>` : ""}</div>
    </div>
    ${validationErr ? `<div class="modal-alert modal-alert-err">${escapeHtml(validationErr)}</div>` : ""}
    ${!appState.student.email ? `<div class="modal-alert modal-alert-err">Configura primero tu estudiante en el botón superior <strong>Configurar estudiante</strong>.</div>` : ""}
    <div id="ep-auth-fb"></div>
    <label for="ep-auth-user">Usuario o Correo institucional</label>
    <input id="ep-auth-user" type="text" value="" placeholder="Escribe tu usuario (parte antes de @)" style="margin-bottom:0.75rem" />
    <label for="ep-auth-pass">Contraseña (hash SHA-256 hex minúsculas)</label>
    <input id="ep-auth-pass" type="password" value="" placeholder="SHA256('DEVSECGR2SW' + email + codigo_unico)" style="margin-bottom:0.9rem" />
    <button class="btn btn-primary" type="button" ${validationErr ? "disabled" : ""} onclick="submitEndpointAuthorize()">
      Autorizar y Redirigir a /callback
    </button>
  `;

  document.getElementById("tab-endpoint").innerHTML = renderEndpointShell({
    method: "GET",
    simulatedUrl: simUrl,
    newTabUrl: `${window.location.pathname}${window.location.search}`,
    leftHtml,
    epKey: "authorize",
    hints: [
      "Pista 1: El usuario es la parte de tu correo antes de '@'.",
      "Pista 2: La contraseña es SHA256('DEVSECGR2SW' + email + codigo_unico) en minúsculas (puedes usar Herramientas → Calculadora SHA-256).",
      "Solución: Ingresa tus credenciales y al acertar serás redirigido a callback/?code=...&state=....",
    ],
    curlCmd: `curl -i -G "http://127.0.0.1:8000/authorize" \\\n  --data-urlencode "response_type=${responseType || "code"}" \\\n  --data-urlencode "client_id=${clientId || "lab-pkce-client"}" \\\n  --data-urlencode "redirect_uri=http://127.0.0.1:8000/callback" \\\n  --data-urlencode "scope=${scope || "profile:read products:read"}" \\\n  --data-urlencode "state=${state || "demo123"}"`,
    postmanSpec: {
      method: "GET",
      url: `http://127.0.0.1:8000/authorize?${qs}`,
      headers: {},
    },
  });
}

window.submitEndpointAuthorize = async function () {
  const params = new URLSearchParams(window.location.search);
  const res = await window.OAuthMockServer.authorizePost({
    response_type: params.get("response_type") || "",
    client_id: params.get("client_id") || "",
    redirect_uri: params.get("redirect_uri") || "",
    scope: params.get("scope") || "",
    state: params.get("state") || "",
    code_challenge: params.get("code_challenge") || "",
    code_challenge_method: params.get("code_challenge_method") || "",
    username: document.getElementById("ep-auth-user")?.value || "",
    password: document.getElementById("ep-auth-pass")?.value || "",
  });

  if (!res.ok) {
    document.getElementById("ep-auth-fb").innerHTML = `<div class="modal-alert modal-alert-err">HTTP ${res.status}: ${escapeHtml(res.body.error_description || res.body.error)}</div>`;
    return;
  }

  if (params.get("response_type") === "token" && res.body.fragment) {
    const fragQs = new URLSearchParams(res.body.fragment).toString();
    appState.labs.lab4.callbackDone = true;
    saveLabState();
    window.location.href = appUrl(`callback#${fragQs}`);
    return;
  }

  const labKey = params.get("client_id") === "lab-pkce-client" ? "lab2" : "lab1";
  appState.labs[labKey].callbackDone = true;
  saveLabState();
  const cbQs = new URLSearchParams({ code: res.body.code, state: res.body.state }).toString();
  window.location.href = appUrl(`callback?${cbQs}`);
};

/* ---------- 2. Vista /callback (NO auto-copia al siguiente paso) ---------- */
function renderCallbackPage(query, fragment) {
  const fragToken = fragment.get("access_token") || "";
  const code = query.get("code") || "";
  const state = fragment.get("state") || query.get("state") || "";
  const isImplicit = Boolean(fragToken);

  const simUrl = isImplicit
    ? `${AUTH_URL}/callback/#${fragment.toString()}`
    : `${AUTH_URL}/callback/${query.toString() ? `?${query.toString()}` : ""}`;

  const leftHtml = isImplicit
    ? `
      <div class="card-head">
        <div>
          <h2>Callback — Fragmento (#access_token)</h2>
          <p class="muted">Copia el <code>access_token</code> desde el fragmento y úsalo manualmente en <code>/api/profile</code>.</p>
        </div>
        <span class="badge badge-red">DEPRECATED</span>
      </div>
      <div class="field-group">
        <div class="field-head"><label>access_token (en #)</label><button class="btn-copy" type="button" onclick='copyText(${JSON.stringify(fragToken)}, this)'>Copiar</button></div>
        <textarea rows="3" readonly>${escapeHtml(fragToken)}</textarea>
      </div>
      <div class="modal-meta" style="margin-top:0.75rem">
        <div><strong>refresh_token:</strong> <code>NO EMITIDO</code> · <strong>state:</strong> <code>${escapeHtml(state)}</code></div>
      </div>
      <div class="inline-row" style="margin-top:1rem;margin-bottom:0">
        <a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/profile"))}">Ir a GET /api/profile</a>
      </div>`
    : `
      <div class="card-head">
        <div>
          <h2>Callback — Authorization Code</h2>
          <p class="muted">Copia el <code>code</code> y verifica <code>state</code>. Deberás pegarlo manualmente en <code>POST /token</code>.</p>
        </div>
        <span class="badge badge-green">302 Found</span>
      </div>
      <div class="field-group">
        <div class="field-head"><label>code (?code=...)</label><button class="btn-copy" type="button" onclick='copyText(${JSON.stringify(code)}, this)'>Copiar code</button></div>
        <input type="text" value="${escapeHtml(code)}" readonly />
      </div>
      <div class="field-group">
        <div class="field-head"><label>state (?state=...)</label></div>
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
      "Pista 1: El code solo puede usarse una vez en POST /token.",
      "Pista 2: Si estás en PKCE, necesitarás el mismo code_verifier del Paso 1.",
      "Solución: Copia el code y entra a POST /token.",
    ],
    curlCmd: isImplicit
      ? `curl -i "http://127.0.0.1:8001/api/profile" -H "Authorization: Bearer ${fragToken}"`
      : `curl -s -X POST "http://127.0.0.1:8000/token" \\\n  -d "grant_type=authorization_code" \\\n  -d "code=${code}" \\\n  -d "redirect_uri=http://127.0.0.1:8000/callback" \\\n  -d "client_id=lab-pkce-client" \\\n  -d "code_verifier=TU_CODE_VERIFIER"`,
    postmanSpec: {
      method: "POST",
      url: "http://127.0.0.1:8000/token",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: isImplicit ? {} : { grant_type: "authorization_code", code, redirect_uri: `${AUTH_URL}/callback/`, client_id: "<client_id>" },
    },
  });
}

/* ---------- 3. Vista POST /token (Campos vacíos estilo Postman) ---------- */
function renderTokenPage() {
  const resp = appState.lastHttpResponse && appState.lastHttpResponse.ep === "/token" ? appState.lastHttpResponse : null;

  const leftHtml = `
    <div class="card-head">
      <div>
        <h2>Cliente HTTP — POST /token</h2>
        <p class="muted">Completa manualmente los parámetros del body (no se auto-rellenan).</p>
      </div>
    </div>
    <div class="form-grid-3" style="margin-bottom:0.75rem">
      <div>
        <label for="tok-ct">Content-Type</label>
        <select id="tok-ct">
          <option value="application/x-www-form-urlencoded">application/x-www-form-urlencoded</option>
          <option value="application/json">application/json</option>
        </select>
      </div>
      <div>
        <label for="tok-grant">grant_type</label>
        <select id="tok-grant" onchange="toggleTokenFields()">
          <option value="authorization_code">authorization_code</option>
          <option value="client_credentials">client_credentials</option>
          <option value="password">password (ROPC)</option>
          <option value="urn:ietf:params:oauth:grant-type:device_code">urn:ietf:params:oauth:grant-type:device_code</option>
        </select>
      </div>
      <div>
        <label for="tok-cid">client_id</label>
        <input id="tok-cid" type="text" value="" placeholder="ej. lab-pkce-client" />
      </div>
    </div>

    <div class="form-grid-3" style="margin-bottom:0.75rem">
      <div><label for="tok-scope">scope (opcional)</label><input id="tok-scope" type="text" value="" placeholder="profile:read products:read" /></div>
      <div id="tok-wrap-redir"><label for="tok-redir">redirect_uri</label><input id="tok-redir" type="text" value="" placeholder="${escapeHtml(`${AUTH_URL}/callback/`)}" /></div>
    </div>

    <div id="tok-fields-authcode" class="form-grid-3" style="margin-bottom:0.75rem">
      <div><label for="tok-code">code</label><input id="tok-code" type="text" value="" placeholder="Pega el code de /callback" /></div>
      <div><label for="tok-verifier">code_verifier (PKCE)</label><input id="tok-verifier" type="text" value="" placeholder="Tu code_verifier original" /></div>
      <div><label for="tok-secret">client_secret (Confidencial)</label><input id="tok-secret" type="text" value="" placeholder="Solo si es cliente confidencial" /></div>
    </div>

    <div id="tok-fields-ropc" class="form-grid-3 hidden" style="margin-bottom:0.75rem">
      <div><label for="tok-user">username</label><input id="tok-user" type="text" value="" placeholder="nombre.apellido" /></div>
      <div><label for="tok-pass">password (SHA-256)</label><input id="tok-pass" type="password" value="" placeholder="Hash SHA-256" /></div>
    </div>

    <div id="tok-fields-device" class="hidden" style="margin-bottom:0.75rem">
      <label for="tok-devcode">device_code</label>
      <input id="tok-devcode" type="text" value="" placeholder="Pega el device_code de /device/code" />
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
    simulatedUrl: `${AUTH_URL}/token/`,
    newTabUrl: appUrl("token"),
    leftHtml,
    epKey: "token",
    hints: [
      "Pista 1: Para PKCE usa client_id='lab-pkce-client', redirect_uri exacto, code y code_verifier (sin client_secret).",
      "Pista 2: Para Client Credentials usa client_id='lab-m2m-client' y client_secret='lab-m2m-secret'.",
      "Solución: Si reutilizas el code o cambias el code_verifier, obtendrás HTTP 400 invalid_grant.",
    ],
    curlCmd: `curl -s -X POST "http://127.0.0.1:8000/token" \\\n  -H "Content-Type: application/x-www-form-urlencoded" \\\n  -d "grant_type=authorization_code" \\\n  -d "client_id=lab-pkce-client" \\\n  -d "code=PEGA_TU_CODE" \\\n  -d "redirect_uri=http://127.0.0.1:8000/callback" \\\n  -d "code_verifier=PEGA_TU_VERIFIER"`,
    postmanSpec: {
      method: "POST",
      url: "http://127.0.0.1:8000/token",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: { grant_type: "authorization_code", client_id: "lab-pkce-client", code: "{{auth_code}}", redirect_uri: "http://127.0.0.1:8000/callback", code_verifier: "{{code_verifier}}" },
    },
  });
  toggleTokenFields();
}

window.toggleTokenFields = function () {
  const gt = document.getElementById("tok-grant")?.value;
  document.getElementById("tok-fields-authcode")?.classList.toggle("hidden", gt !== "authorization_code" && gt !== "client_credentials");
  document.getElementById("tok-wrap-redir")?.classList.toggle("hidden", gt !== "authorization_code");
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
    redirect_uri: document.getElementById("tok-redir")?.value.trim() || "",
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
    if (cid === "lab-pkce-client") appState.labs.lab2.tokenDone = true;
    else if (cid === "lab-web-client") appState.labs.lab1.tokenDone = true;
    else if (cid === "lab-m2m-client") appState.labs.lab3.tokenDone = true;
    else if (cid === "lab-ropc-client") appState.labs.lab5.tokenDone = true;
    else if (cid === "lab-device-client") appState.labs.lab6.tokenDone = true;
    saveLabState();
  }
  routeApp();
};

/* ---------- 4. Vista POST /refresh (Campo vacío) ---------- */
function renderRefreshPage() {
  const resp = appState.lastHttpResponse && appState.lastHttpResponse.ep === "/refresh" ? appState.lastHttpResponse : null;

  const leftHtml = `
    <div class="card-head">
      <div>
        <h2>Cliente HTTP — POST /refresh</h2>
        <p class="muted">Pega manualmente el <code>refresh_token</code> (no el <code>access_token</code>).</p>
      </div>
    </div>
    <div class="field-group">
      <label for="ref-tok-input">refresh_token</label>
      <textarea id="ref-tok-input" rows="3" placeholder="Pega aquí el refresh_token obtenido en POST /token"></textarea>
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
    simulatedUrl: `${AUTH_URL}/refresh/`,
    newTabUrl: appUrl("refresh"),
    leftHtml,
    epKey: "refresh",
    hints: [
      "Pista 1: Solo los refresh_token emitidos por Auth Code, PKCE, ROPC o Device Code son válidos.",
      "Pista 2: Al usarse, el refresh_token anterior se revoca (rotación) y se devuelve uno nuevo.",
      "Solución: Pega tu refresh_token; si envías un access_token o uno ya rotado, devolverá error.",
    ],
    curlCmd: `curl -s -X POST "http://127.0.0.1:8000/refresh" \\\n  -H "Content-Type: application/json" \\\n  -d '{"refresh_token": "PEGA_TU_REFRESH_TOKEN"}'`,
    postmanSpec: {
      method: "POST",
      url: "http://127.0.0.1:8000/refresh",
      headers: { "Content-Type": "application/json" },
      body: { refresh_token: "{{refresh_token}}" },
    },
  });
}

window.submitEndpointRefresh = async function () {
  const tok = document.getElementById("ref-tok-input").value.trim();
  const res = await window.OAuthMockServer.refreshPost({ refresh_token: tok });
  appState.lastHttpResponse = { ep: "/refresh", ...res };
  if (res.ok) {
    appState.labs.lab2.refreshDone = true;
    saveLabState();
  }
  routeApp();
};

/* ---------- 5. Vistas Device Code (/device/code y /device) ---------- */
function renderDeviceCodePage() {
  const resp = appState.lastHttpResponse && appState.lastHttpResponse.ep === "/device/code" ? appState.lastHttpResponse : null;
  const leftHtml = `
    <div class="card-head">
      <div>
        <h2>Device Authorization — POST /device/code</h2>
        <p class="muted">Ingresa <code>client_id</code> y <code>scope</code> para solicitar <code>device_code</code> y <code>user_code</code>.</p>
      </div>
    </div>
    <div class="form-grid-3" style="margin-bottom:0.85rem">
      <div><label for="dc-cid">client_id</label><input id="dc-cid" type="text" value="" placeholder="lab-device-client" /></div>
      <div><label for="dc-scope">scope</label><input id="dc-scope" type="text" value="" placeholder="profile:read products:read" /></div>
    </div>
    <div class="inline-row">
      <button class="btn btn-primary" type="button" onclick="submitEndpointDeviceCode()">Enviar POST /device/code</button>
      <a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl("device"))}" target="_blank" rel="noopener">Abrir /device en nueva pestaña ↗</a>
      <a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl("token"))}">Ir a Polling (POST /token)</a>
    </div>
    ${resp ? renderRawHttpResponse(resp) : ""}
  `;

  document.getElementById("tab-endpoint").innerHTML = renderEndpointShell({
    method: "POST",
    simulatedUrl: `${AUTH_URL}/device/code/`,
    newTabUrl: appUrl("device/code"),
    leftHtml,
    epKey: "device_code",
    hints: [
      "Pista 1: Usa client_id='lab-device-client' y scope='profile:read products:read'.",
      "Pista 2: Copia el user_code para aprobarlo en /device y el device_code para hacer polling en /token.",
      "Solución: Prueba hacer polling en POST /token antes de aprobar para observar 400 authorization_pending.",
    ],
    curlCmd: `curl -s -X POST "http://127.0.0.1:8000/device/code" \\\n  -d "client_id=lab-device-client" -d "scope=profile:read products:read"`,
    postmanSpec: {
      method: "POST",
      url: "http://127.0.0.1:8000/device/code",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: { client_id: "lab-device-client", scope: "profile:read products:read" },
    },
  });
}

window.submitEndpointDeviceCode = function () {
  const res = window.OAuthMockServer.deviceCodePost({
    client_id: document.getElementById("dc-cid").value.trim(),
    scope: document.getElementById("dc-scope").value.trim(),
  });
  appState.lastHttpResponse = { ep: "/device/code", ...res };
  if (res.ok) {
    appState.labs.lab6.deviceCodeDone = true;
    saveLabState();
  }
  routeApp();
};

function renderDeviceVerifyPage(query) {
  const userCode = query.get("user_code") || "";
  const leftHtml = `
    <div class="card-head">
      <div>
        <h2>Verificación de Dispositivo — /device</h2>
        <p class="muted">Ingresa el <code>user_code</code> y tus credenciales manualmente.</p>
      </div>
    </div>
    <div id="ep-dev-fb"></div>
    <label for="ep-dev-code">user_code</label>
    <input id="ep-dev-code" type="text" value="${escapeHtml(userCode)}" placeholder="XXXX-XXXX" style="margin-bottom:0.7rem;text-transform:uppercase" />
    <label for="ep-dev-user">Usuario o Correo</label>
    <input id="ep-dev-user" type="text" value="" placeholder="nombre.apellido" style="margin-bottom:0.7rem" />
    <label for="ep-dev-pass">Contraseña (SHA-256 hex minúsculas)</label>
    <input id="ep-dev-pass" type="password" value="" placeholder="Hash SHA-256" style="margin-bottom:0.9rem" />
    <div class="inline-row" style="margin-bottom:0">
      <button class="btn btn-green" type="button" onclick="submitEndpointDeviceVerify('approve')">Autorizar dispositivo</button>
      <button class="btn btn-danger" type="button" onclick="submitEndpointDeviceVerify('deny')">Rechazar</button>
      <a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl("token"))}">Ir a Polling (/token)</a>
    </div>
  `;

  document.getElementById("tab-endpoint").innerHTML = renderEndpointShell({
    method: "POST",
    simulatedUrl: `${AUTH_URL}/device/${userCode ? `?user_code=${userCode}` : ""}`,
    newTabUrl: appUrl(`device${userCode ? `?user_code=${userCode}` : ""}`),
    leftHtml,
    epKey: "device",
    hints: [
      "Pista 1: Ingresa el user_code exacto devuelto por POST /device/code.",
      "Pista 2: Autentícate con el estudiante configurado en el botón superior.",
      "Solución: Pulsa 'Autorizar dispositivo' y luego vuelve a POST /token para completar el polling.",
    ],
    curlCmd: `curl -s -X POST "http://127.0.0.1:8000/device" \\\n  -d "user_code=XXXX-XXXX" -d "username=usuario" -d "password=HASH_SHA256" -d "action=approve"`,
    postmanSpec: {
      method: "POST",
      url: "http://127.0.0.1:8000/device",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: { user_code: "{{user_code}}", username: "{{username}}", password: "{{password_hash}}", action: "approve" },
    },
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
  if (res.ok && action === "approve") {
    appState.labs.lab6.deviceVerifyDone = true;
    saveLabState();
  }
  fb.innerHTML = res.ok
    ? `<div class="modal-alert ${action === "approve" ? "modal-alert-ok" : "modal-alert-err"}">${escapeHtml(res.body.message)}</div>`
    : `<div class="modal-alert modal-alert-err">HTTP ${res.status}: ${escapeHtml(res.body.detail)}</div>`;
};

/* ---------- 6. Vistas Resource Server (/api/profile y /api/products) ---------- */
function renderResourceApiPage(path) {
  const reqScope = path.includes("profile") ? "profile:read" : "products:read";
  const resp = appState.lastHttpResponse && appState.lastHttpResponse.ep === path ? appState.lastHttpResponse : null;

  const leftHtml = `
    <div class="card-head">
      <div>
        <h2>Resource Server — GET ${escapeHtml(path)}</h2>
        <p class="muted">Requiere header completo <code>Authorization: Bearer &lt;access_token&gt;</code> y scope <code>${reqScope}</code>.</p>
      </div>
    </div>
    <div class="field-group">
      <label for="api-auth-header">Header Authorization</label>
      <textarea id="api-auth-header" rows="3" placeholder="Bearer eyJhbGciOiJIUzI1NiIs..."></textarea>
    </div>
    <div class="inline-row" style="margin-top:0.85rem">
      <button class="btn btn-green" type="button" onclick="submitResourceApi('${path}')">Enviar GET ${escapeHtml(path)}</button>
      <a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl(path === "/api/profile" ? "api/products" : "api/profile"))}">Ir a ${path === "/api/profile" ? "/api/products" : "/api/profile"}</a>
    </div>
    ${resp ? renderRawHttpResponse(resp) : ""}
  `;

  document.getElementById("tab-endpoint").innerHTML = renderEndpointShell({
    method: "GET",
    simulatedUrl: `${RES_URL}${path}/`,
    newTabUrl: appUrl(path.replace(/^\//, "")),
    leftHtml,
    epKey: path,
    hints: [
      `Pista 1: Escribe literalmente 'Bearer ' seguido de tu access_token (sin comillas).`,
      `Pista 2: ${path} exige scope '${reqScope}'. Un token de Client Credentials en /api/profile devuelve 403.`,
      "Solución: Si falta 'Bearer ', el token está alterado o expiró, devolverá 401 Unauthorized.",
    ],
    curlCmd: `curl -i "http://127.0.0.1:8001${path}" \\\n  -H "Authorization: Bearer PEGA_TU_ACCESS_TOKEN"`,
    postmanSpec: {
      method: "GET",
      url: `http://127.0.0.1:8001${path}`,
      headers: { Authorization: "Bearer {{access_token}}" },
    },
  });
}

window.submitResourceApi = async function (path) {
  const headerVal = document.getElementById("api-auth-header").value.trim();
  const headers = headerVal ? { Authorization: headerVal } : {};
  const res = await window.OAuthMockServer.resourceApiGet(path, headers);
  appState.lastHttpResponse = { ep: path, ...res };
  if (res.ok) {
    ["lab1", "lab3", "lab4", "lab5", "lab6"].forEach((k) => {
      if (appState.labs[k]) appState.labs[k].apiDone = true;
    });
    saveLabState();
  }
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

/* ---------- Retos por Lab (Pasos bloqueados hasta resolver) ---------- */
function getLabSteps(labId) {
  const st = appState.labs[labId];

  if (labId === "lab2") {
    return [
      {
        num: 1, title: "1. Par PKCE (S256)", dir: "req", arrow: "Client (Local)", method: "CHALLENGE",
        done: Boolean(st.pkceDone), unlocked: true,
        renderAction: () => `
          <p class="muted text-xs" style="margin-top:0">Ingresa un <code>code_verifier</code> (43–128 chars) y su <code>code_challenge</code> S256 (puedes calcularlo en Herramientas → PKCE).</p>
          <div id="pkce-ch-fb"></div>
          <label for="ch-pkce-ver">code_verifier</label>
          <input id="ch-pkce-ver" type="text" value="${escapeHtml(st.codeVerifier)}" placeholder="43–128 caracteres seguros" style="margin-bottom:0.65rem" />
          <label for="ch-pkce-chal">code_challenge (Base64URL SHA-256)</label>
          <input id="ch-pkce-chal" type="text" value="${escapeHtml(st.codeChallenge)}" placeholder="Hash S256 sin padding '='" style="margin-bottom:0.8rem" />
          <button class="btn btn-primary btn-sm" type="button" onclick="validateLab2Pkce()">Validar PKCE</button>`,
        postman: { note: "Generación local en cliente antes de GET /authorize", code_challenge_method: "S256" },
        hints: ["code_verifier debe tener entre 43 y 128 caracteres.", "code_challenge = Base64URL(SHA256(code_verifier)) sin '='.", "Usa Herramientas → Generador PKCE para crear el par y pégalo aquí."],
      },
      {
        num: 2, title: "2. Authorization Request", dir: "req", arrow: "Client → Auth Server", method: "GET /authorize",
        done: Boolean(st.authReqDone), unlocked: Boolean(st.pkceDone),
        renderAction: () => `
          <p class="muted text-xs" style="margin-top:0">Completa los parámetros de la petición. Se rechazará si falta alguno o si usas <code>plain</code>.</p>
          <div id="authreq-fb"></div>
          <div class="form-grid-3" style="margin-bottom:0.65rem">
            <div><label>response_type</label><input id="ar-rt" type="text" placeholder="code" /></div>
            <div><label>client_id</label><input id="ar-cid" type="text" placeholder="lab-pkce-client" /></div>
            <div><label>code_challenge_method</label><input id="ar-ccm" type="text" placeholder="S256" /></div>
          </div>
          <div class="form-grid-3" style="margin-bottom:0.65rem">
            <div><label>redirect_uri</label><input id="ar-redir" type="text" placeholder="${escapeHtml(`${AUTH_URL}/callback/`)}" /></div>
            <div><label>scope</label><input id="ar-scope" type="text" placeholder="profile:read products:read" /></div>
            <div><label>state</label><input id="ar-state" type="text" placeholder="valor_aleatorio" /></div>
          </div>
          <label>code_challenge</label>
          <input id="ar-cc" type="text" placeholder="Tu code_challenge S256" style="margin-bottom:0.8rem" />
          <button class="btn btn-primary btn-sm" type="button" onclick="submitChallengeAuthorize('lab2')">Validar y Redirigir a /authorize</button>`,
        postman: { method: "GET", url: "http://127.0.0.1:8000/authorize?response_type=code&client_id=lab-pkce-client&redirect_uri=http://127.0.0.1:8000/callback&scope=profile:read%20products:read&state=demo123&code_challenge={{code_challenge}}&code_challenge_method=S256" },
        hints: ["response_type='code', client_id='lab-pkce-client', method='S256'.", "redirect_uri debe coincidir con la ruta /callback/.", "Al validar, serás redirigido a la página real de login /authorize."],
      },
      {
        num: 3, title: "3. Login & Callback", dir: "res", arrow: "User → /authorize → /callback", method: "302",
        done: Boolean(st.callbackDone), unlocked: Boolean(st.authReqDone),
        renderAction: () => `<p class="muted">Completa el login en <code>/authorize</code> y copia tu <code>code</code> en <code>/callback</code>.</p><a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl("token"))}">Ya tengo mi code → Ir a POST /token</a>`,
        postman: { note: "El login se realiza en el navegador sobre :8000/authorize" },
        hints: ["Autentícate con tu usuario y hash SHA-256.", "Copia el code desde la página /callback.", "Pasa al Paso 4 para canjearlo en POST /token."],
      },
      {
        num: 4, title: "4. Token Exchange (POST /token)", dir: "req", arrow: "Client → Auth Server", method: "POST /token",
        done: Boolean(st.tokenDone), unlocked: Boolean(st.callbackDone),
        renderAction: () => `<p class="muted">Abre el cliente HTTP de <code>POST /token</code> y pega tu <code>code</code> y <code>code_verifier</code>.</p><a class="btn btn-primary btn-sm" href="${escapeHtml(appUrl("token"))}">Ir a POST /token</a> <a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl("token"))}" target="_blank" rel="noopener">Nueva pestaña ↗</a>`,
        postman: { method: "POST", url: "http://127.0.0.1:8000/token", body: { grant_type: "authorization_code", client_id: "lab-pkce-client", code: "{{auth_code}}", redirect_uri: "http://127.0.0.1:8000/callback", code_verifier: "{{code_verifier}}" } },
        hints: ["grant_type='authorization_code', client_id='lab-pkce-client'.", "No envíes client_secret; envía code_verifier.", "Si el code ya se usó devolverá 400 invalid_grant."],
      },
      {
        num: 5, title: "5. Renovar Token (POST /refresh)", dir: "req", arrow: "Client → Auth Server", method: "POST /refresh",
        done: Boolean(st.refreshDone), unlocked: Boolean(st.tokenDone),
        renderAction: () => `<p class="muted">Ve a <code>POST /refresh</code> y pega el <code>refresh_token</code> (no el <code>access_token</code>).</p><a class="btn btn-primary btn-sm" href="${escapeHtml(appUrl("refresh"))}">Ir a POST /refresh</a> <a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl("refresh"))}" target="_blank" rel="noopener">Nueva pestaña ↗</a>`,
        postman: { method: "POST", url: "http://127.0.0.1:8000/refresh", body: { refresh_token: "{{refresh_token}}" } },
        hints: ["Solo el refresh_token funciona en /refresh.", "Cada uso rota el refresh_token.", "Luego usa el nuevo access_token en el Paso 6."],
      },
      {
        num: 6, title: "6. Resource Server (/api/profile y /products)", dir: "req", arrow: "Client → Resource Server", method: "GET /api/*",
        done: false, unlocked: Boolean(st.tokenDone),
        renderAction: () => `<p class="muted">Ingresa el header <code>Authorization: Bearer &lt;access_token&gt;</code> en cada endpoint.</p><a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/profile"))}">GET /api/profile</a> <a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/products"))}">GET /api/products</a>`,
        postman: { method: "GET", url: "http://127.0.0.1:8001/api/profile", headers: { Authorization: "Bearer {{access_token}}" } },
        hints: ["El header debe iniciar con 'Bearer '.", "/api/profile pide profile:read; /api/products pide products:read.", "Si falta o es inválido, devuelve 401."],
      },
    ];
  }

  if (labId === "lab1" || labId === "lab4") {
    const isImp = labId === "lab4";
    return [
      {
        num: 1, title: "1. Authorization Request", dir: "req", arrow: "Client → Auth Server", method: "GET /authorize",
        done: Boolean(st.authReqDone), unlocked: true,
        renderAction: () => `
          <div id="authreq-fb"></div>
          <div class="form-grid-3" style="margin-bottom:0.65rem">
            <div><label>response_type</label><input id="ar-rt" type="text" placeholder="${isImp ? "token" : "code"}" /></div>
            <div><label>client_id</label><input id="ar-cid" type="text" placeholder="${st.clientId}" /></div>
            <div><label>state</label><input id="ar-state" type="text" placeholder="estado123" /></div>
          </div>
          <div class="form-grid-3" style="margin-bottom:0.8rem">
            <div><label>redirect_uri</label><input id="ar-redir" type="text" placeholder="${escapeHtml(`${AUTH_URL}/callback/`)}" /></div>
            <div><label>scope</label><input id="ar-scope" type="text" placeholder="profile:read products:read" /></div>
          </div>
          <button class="btn ${isImp ? "btn-danger" : "btn-primary"} btn-sm" type="button" onclick="submitChallengeAuthorize('${labId}')">Validar y Redirigir a /authorize</button>`,
        postman: { method: "GET", url: `http://127.0.0.1:8000/authorize?response_type=${isImp ? "token" : "code"}&client_id=${st.clientId}&redirect_uri=http://127.0.0.1:8000/callback&scope=profile:read%20products:read&state=demo123` },
        hints: [`response_type='${isImp ? "token" : "code"}', client_id='${st.clientId}'.`, "Completa redirect_uri, scope y state.", "Al validar, serás redirigido a /authorize."],
      },
      {
        num: 2, title: isImp ? "2. Callback (#access_token)" : "2. Token Exchange (POST /token)", dir: isImp ? "res" : "req", arrow: isImp ? "Auth → Browser" : "Client → Auth", method: isImp ? "302" : "POST /token",
        done: Boolean(isImp ? st.callbackDone : st.tokenDone), unlocked: Boolean(st.authReqDone),
        renderAction: () => isImp
          ? `<p class="muted">En Implicit el token llega en el fragmento <code>#access_token=...</code> sin pasar por <code>/token</code>.</p><a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/profile"))}">Probar GET /api/profile</a>`
          : `<p class="muted">Canjea el <code>code</code> enviando <code>client_secret</code> en <code>POST /token</code>.</p><a class="btn btn-primary btn-sm" href="${escapeHtml(appUrl("token"))}">Ir a POST /token</a>`,
        postman: isImp ? { note: "No usa POST /token" } : { method: "POST", url: "http://127.0.0.1:8000/token", body: { grant_type: "authorization_code", client_id: "lab-web-client", client_secret: "lab-web-secret", code: "{{auth_code}}", redirect_uri: "http://127.0.0.1:8000/callback" } },
        hints: isImp ? ["No hay refresh_token en Implicit.", "Copia el token desde el fragmento #."] : ["Usa client_secret='lab-web-secret'.", "Copia el code desde /callback."],
      },
      {
        num: 3, title: "3. Resource Server", dir: "req", arrow: "Client → Resource Server", method: "GET /api/*",
        done: Boolean(st.apiDone), unlocked: Boolean(isImp ? st.callbackDone : st.tokenDone),
        renderAction: () => `<a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/profile"))}">GET /api/profile</a> <a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/products"))}">GET /api/products</a>`,
        postman: { method: "GET", url: "http://127.0.0.1:8001/api/profile", headers: { Authorization: "Bearer {{access_token}}" } },
        hints: ["Usa 'Bearer <access_token>' en Authorization."],
      },
    ];
  }

  if (labId === "lab3" || labId === "lab5") {
    const isM2m = labId === "lab3";
    return [
      {
        num: 1, title: isM2m ? "1. Token Request (client_credentials)" : "1. Token Request (password)", dir: "req", arrow: "Client → Auth Server", method: "POST /token",
        done: Boolean(st.tokenDone), unlocked: true,
        renderAction: () => `<p class="muted">Abre <code>POST /token</code> y completa manualmente los parámetros de <code>${isM2m ? "client_credentials" : "password"}</code>.</p><a class="btn ${isM2m ? "btn-primary" : "btn-danger"} btn-sm" href="${escapeHtml(appUrl("token"))}">Ir a POST /token</a>`,
        postman: isM2m
          ? { method: "POST", url: "http://127.0.0.1:8000/token", body: { grant_type: "client_credentials", client_id: "lab-m2m-client", client_secret: "lab-m2m-secret", scope: "products:read" } }
          : { method: "POST", url: "http://127.0.0.1:8000/token", body: { grant_type: "password", client_id: "lab-ropc-client", username: "{{username}}", password: "{{password_hash}}", scope: "profile:read products:read" } },
        hints: isM2m ? ["grant_type='client_credentials', client_id='lab-m2m-client', client_secret='lab-m2m-secret'."] : ["grant_type='password', client_id='lab-ropc-client', username y password SHA-256."],
      },
      {
        num: 2, title: "2. Resource Server", dir: "req", arrow: "Client → Resource Server", method: "GET /api/*",
        done: Boolean(st.apiDone), unlocked: Boolean(st.tokenDone),
        renderAction: () => `<a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/products"))}">GET /api/products</a> <a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl("api/profile"))}">GET /api/profile</a>`,
        postman: { method: "GET", url: "http://127.0.0.1:8001/api/products", headers: { Authorization: "Bearer {{access_token}}" } },
        hints: isM2m ? ["En M2M /api/profile devuelve 403 Forbidden por falta de scope profile:read."] : ["Usa 'Bearer <access_token>' en /api/profile."],
      },
    ];
  }

  // Lab 6: Device Code
  return [
    {
      num: 1, title: "1. Device Authorization (POST /device/code)", dir: "req", arrow: "Client → Auth Server", method: "POST /device/code",
      done: Boolean(st.deviceCodeDone), unlocked: true,
      renderAction: () => `<a class="btn btn-primary btn-sm" href="${escapeHtml(appUrl("device/code"))}">Ir a POST /device/code</a>`,
      postman: { method: "POST", url: "http://127.0.0.1:8000/device/code", body: { client_id: "lab-device-client", scope: "profile:read products:read" } },
      hints: ["Usa client_id='lab-device-client'."],
    },
    {
      num: 2, title: "2. Autorizar dispositivo (/device)", dir: "req", arrow: "User → /device", method: "POST /device",
      done: Boolean(st.deviceVerifyDone), unlocked: Boolean(st.deviceCodeDone),
      renderAction: () => `<a class="btn btn-primary btn-sm" href="${escapeHtml(appUrl("device"))}" target="_blank" rel="noopener">Abrir /device en nueva pestaña ↗</a>`,
      postman: { method: "POST", url: "http://127.0.0.1:8000/device", body: { user_code: "{{user_code}}", username: "{{username}}", password: "{{password_hash}}", action: "approve" } },
      hints: ["Ingresa el user_code devuelto en el Paso 1."],
    },
    {
      num: 3, title: "3. Polling en POST /token", dir: "req", arrow: "Client → Auth Server", method: "POST /token",
      done: Boolean(st.tokenDone), unlocked: Boolean(st.deviceCodeDone),
      renderAction: () => `<a class="btn btn-primary btn-sm" href="${escapeHtml(appUrl("token"))}">Ir a Polling (POST /token)</a>`,
      postman: { method: "POST", url: "http://127.0.0.1:8000/token", body: { grant_type: "urn:ietf:params:oauth:grant-type:device_code", client_id: "lab-device-client", device_code: "{{device_code}}" } },
      hints: ["Antes de aprobar verás authorization_pending; si consultas en <5s verás slow_down."],
    },
    {
      num: 4, title: "4. Resource Server", dir: "req", arrow: "Client → Resource Server", method: "GET /api/*",
      done: Boolean(st.apiDone), unlocked: Boolean(st.tokenDone),
      renderAction: () => `<a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/profile"))}">GET /api/profile</a> <a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/products"))}">GET /api/products</a>`,
      postman: { method: "GET", url: "http://127.0.0.1:8001/api/profile", headers: { Authorization: "Bearer {{access_token}}" } },
      hints: ["Envía 'Authorization: Bearer <access_token>'."],
    },
  ];
}

window.validateLab2Pkce = async function () {
  const ver = (document.getElementById("ch-pkce-ver")?.value || "").trim();
  const chal = (document.getElementById("ch-pkce-chal")?.value || "").trim();
  const fb = document.getElementById("pkce-ch-fb");
  if (ver.length < 43 || ver.length > 128) {
    fb.innerHTML = `<div class="modal-alert modal-alert-err"><code>invalid_pkce</code>: code_verifier debe tener entre 43 y 128 caracteres (actual: ${ver.length}).</div>`;
    return;
  }
  const computed = await computeS256Challenge(ver);
  if (computed !== chal) {
    fb.innerHTML = `<div class="modal-alert modal-alert-err"><code>invalid_pkce</code>: Base64URL(SHA256(code_verifier)) no coincide con code_challenge.</div>`;
    return;
  }
  appState.labs.lab2.codeVerifier = ver;
  appState.labs.lab2.codeChallenge = chal;
  appState.labs.lab2.pkceDone = true;
  appState.labs.lab2.selectedStep = 2;
  saveLabState();
  renderLabDetail();
};

window.submitChallengeAuthorize = function (labId) {
  const rt = (document.getElementById("ar-rt")?.value || "").trim();
  const cid = (document.getElementById("ar-cid")?.value || "").trim();
  const redir = (document.getElementById("ar-redir")?.value || "").trim();
  const scope = (document.getElementById("ar-scope")?.value || "").trim();
  const state = (document.getElementById("ar-state")?.value || "").trim();
  const cc = (document.getElementById("ar-cc")?.value || "").trim();
  const ccm = (document.getElementById("ar-ccm")?.value || "").trim();
  const fb = document.getElementById("authreq-fb");

  if (!rt || !cid || !redir || !scope || !state) {
    fb.innerHTML = `<div class="modal-alert modal-alert-err"><code>invalid_request</code>: Completa response_type, client_id, redirect_uri, scope y state.</div>`;
    return;
  }
  if (labId === "lab2") {
    if (!cc) {
      fb.innerHTML = `<div class="modal-alert modal-alert-err"><code>invalid_request</code>: Falta code_challenge para flujo PKCE.</div>`;
      return;
    }
    if (ccm !== "S256") {
      fb.innerHTML = `<div class="modal-alert modal-alert-err"><code>invalid_request</code>: code_challenge_method debe ser 'S256' (nunca '${escapeHtml(ccm || "vacío")}').</div>`;
      return;
    }
  }

  appState.labs[labId].authReqDone = true;
  saveLabState();

  const qs = new URLSearchParams({ response_type: rt, client_id: cid, redirect_uri: redir, scope, state });
  if (labId === "lab2") {
    qs.set("code_challenge", cc);
    qs.set("code_challenge_method", "S256");
  }
  window.location.href = appUrl(`authorize?${qs.toString()}`);
};

window.openLab = function (labId) {
  appState.activeLab = labId;
  appState.labViewMode = "detail";
  appState.detailTab = "action";
  appState.showPostmanBox = false;
  saveLabState();
  routeApp();
};

window.backToLabsGrid = function () {
  appState.labViewMode = "grid";
  routeApp();
};

window.selectLabStep = function (stepNum) {
  appState.labs[appState.activeLab].selectedStep = stepNum;
  appState.showPostmanBox = false;
  renderLabDetail();
};

window.setDetailTab = function (tab) {
  appState.detailTab = tab;
  renderLabDetail();
};

window.togglePostmanBox = function () {
  appState.showPostmanBox = !appState.showPostmanBox;
  renderLabDetail();
};

window.advanceStepHint = function (labId, stepNum) {
  const key = `${labId}-${stepNum}`;
  appState.stepHints[key] = ((appState.stepHints[key] || 0) + 1) % 4;
  renderLabDetail();
};

window.resetLab = function (labId) {
  appState.labs[labId] = DEFAULT_LABS()[labId];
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
        <span class="step-num">${s.done ? "✓" : s.unlocked ? s.num : "🔒"}</span>
        <div>
          <span class="step-label">${escapeHtml(s.title)}</span>
          <span class="step-arrow">${escapeHtml(s.arrow)}</span>
        </div>
      </div>
      <span class="dir-pill ${s.dir === "req" ? "dir-req" : "dir-res"}">${escapeHtml(s.method)}</span>
    </button>`).join("");

  const sHintKey = `${labId}-${currentStep.num}`;
  const sHintLvl = appState.stepHints[sHintKey] || 0;
  const sHintLabel = sHintLvl === 0 ? "Pista 1" : sHintLvl === 1 ? "Pista 2" : sHintLvl === 2 ? "Ver solución" : "Ocultar";
  const pmStr = JSON.stringify(currentStep.postman, null, 2);

  let rightPanel = "";
  if (appState.detailTab === "action") {
    rightPanel = currentStep.unlocked
      ? `${currentStep.renderAction()}
         <div style="margin-top:1rem;padding-top:0.75rem;border-top:1px solid var(--border)">
           <button class="btn btn-secondary btn-sm" type="button" onclick="togglePostmanBox()">${appState.showPostmanBox ? "Ocultar equivalente en Postman" : "Ver equivalente en Postman"}</button>
           ${appState.showPostmanBox ? `<div style="margin-top:0.65rem"><div class="field-head"><span class="muted text-xs">Postman (para <code>backend_local/</code>)</span><button class="btn-copy" type="button" onclick='copyText(${JSON.stringify(pmStr)}, this)'>Copiar</button></div><pre>${escapeHtml(pmStr)}</pre></div>` : ""}
         </div>`
      : `<div class="modal-alert modal-alert-err">🔒 Paso bloqueado. Resuelve primero el paso anterior para desbloquearlo.</div>`;
  } else if (appState.detailTab === "hints") {
    rightPanel = `
      <div class="inline-row">
        <button class="btn btn-secondary btn-sm" type="button" onclick="advanceStepHint('${labId}', ${currentStep.num})">${sHintLabel}</button>
        <span class="muted text-xs">Paso ${currentStep.num}</span>
      </div>
      ${sHintLvl > 0 ? `<div class="hint-panel">${escapeHtml(currentStep.hints[sHintLvl - 1])}</div>` : `<p class="muted text-xs">Las pistas están ocultas por defecto. Pulsa <strong>Pista 1</strong> solo si necesitas ayuda.</p>`}
      <details style="margin-top:1rem">
        <summary style="cursor:pointer;font-weight:600;font-size:0.84rem">Pistas de depuración / examen</summary>
        <ul class="clean-list" style="margin-top:0.6rem">${def.debugTips.map((t) => `<li>${escapeHtml(t)}</li>`).join("")}</ul>
      </details>`;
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
      <button class="btn btn-secondary btn-sm" type="button" onclick="resetLab('${labId}')">Reiniciar reto</button>
    </div>

    <div class="lab-columns">
      <section class="card">
        <div class="actors-strip">${def.actors.map((a) => `<span class="badge">${escapeHtml(a)}</span>`).join("")}</div>
        <div class="step-list">${stepsListHtml}</div>
      </section>

      <section class="card">
        <div class="detail-tabs">
          <button class="detail-tab ${appState.detailTab === "action" ? "active" : ""}" type="button" onclick="setDetailTab('action')">Reto / Acción</button>
          <button class="detail-tab ${appState.detailTab === "hints" ? "active" : ""}" type="button" onclick="setDetailTab('hints')">Pistas</button>
          <button class="detail-tab ${appState.detailTab === "security" ? "active" : ""}" type="button" onclick="setDetailTab('security')">Seguridad</button>
        </div>
        ${rightPanel}
      </section>
    </div>

    <details class="lab-accordion">
      <summary>Qué no olvidar en la prueba</summary>
      <div class="accordion-body">
        <ol class="clean-list">${def.examKeyPoints.map((k) => `<li>${escapeHtml(k)}</li>`).join("")}</ol>
      </div>
    </details>
  `;
}

/* ---------- Postman Downloaders ---------- */
function downloadJsonFile(filename, obj) {
  const blob = new Blob([JSON.stringify(obj, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function buildPostmanCollection() {
  return {
    info: {
      name: "OAuth 2.0 Security Lab (EPN)",
      _postman_id: "oauth2-lab-collection-epn-2026",
      description: "Colección de los 6 flujos OAuth 2.0 + Refresh + Resource Server para backend_local/ (:8000 y :8001).",
      schema: "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
    },
    item: [
      {
        name: "Lab 1 — Authorization Code",
        item: [
          { name: "1. GET /authorize", request: { method: "GET", url: "{{auth_url}}/authorize?response_type=code&client_id=lab-web-client&redirect_uri={{auth_url}}/callback&scope=profile:read%20products:read&state=state123" } },
          { name: "2. POST /token", request: { method: "POST", header: [{ key: "Content-Type", value: "application/x-www-form-urlencoded" }], body: { mode: "urlencoded", urlencoded: [{ key: "grant_type", value: "authorization_code" }, { key: "client_id", value: "lab-web-client" }, { key: "client_secret", value: "lab-web-secret" }, { key: "code", value: "{{auth_code}}" }, { key: "redirect_uri", value: "{{auth_url}}/callback" }] }, url: "{{auth_url}}/token" } },
        ],
      },
      {
        name: "Lab 2 — Authorization Code + PKCE",
        item: [
          { name: "1. GET /authorize (PKCE)", request: { method: "GET", url: "{{auth_url}}/authorize?response_type=code&client_id=lab-pkce-client&redirect_uri={{auth_url}}/callback&scope=profile:read%20products:read&state=pkce123&code_challenge={{code_challenge}}&code_challenge_method=S256" } },
          { name: "2. POST /token (PKCE)", request: { method: "POST", header: [{ key: "Content-Type", value: "application/x-www-form-urlencoded" }], body: { mode: "urlencoded", urlencoded: [{ key: "grant_type", value: "authorization_code" }, { key: "client_id", value: "lab-pkce-client" }, { key: "code", value: "{{auth_code}}" }, { key: "redirect_uri", value: "{{auth_url}}/callback" }, { key: "code_verifier", value: "{{code_verifier}}" }] }, url: "{{auth_url}}/token" } },
          { name: "3. POST /refresh", request: { method: "POST", header: [{ key: "Content-Type", value: "application/json" }], body: { mode: "raw", raw: "{\n  \"refresh_token\": \"{{refresh_token}}\"\n}" }, url: "{{auth_url}}/refresh" } },
        ],
      },
      {
        name: "Lab 3 — Client Credentials (M2M)",
        item: [
          { name: "POST /token (M2M)", request: { method: "POST", header: [{ key: "Content-Type", value: "application/x-www-form-urlencoded" }], body: { mode: "urlencoded", urlencoded: [{ key: "grant_type", value: "client_credentials" }, { key: "client_id", value: "lab-m2m-client" }, { key: "client_secret", value: "lab-m2m-secret" }, { key: "scope", value: "products:read" }] }, url: "{{auth_url}}/token" } },
        ],
      },
      {
        name: "Lab 4 — Implicit (Deprecated)",
        item: [{ name: "GET /authorize (token)", request: { method: "GET", url: "{{auth_url}}/authorize?response_type=token&client_id=lab-implicit-client&redirect_uri={{auth_url}}/callback&scope=profile:read%20products:read&state=imp123" } }],
      },
      {
        name: "Lab 5 — Resource Owner Password (Deprecated)",
        item: [{ name: "POST /token (password)", request: { method: "POST", header: [{ key: "Content-Type", value: "application/x-www-form-urlencoded" }], body: { mode: "urlencoded", urlencoded: [{ key: "grant_type", value: "password" }, { key: "client_id", value: "lab-ropc-client" }, { key: "username", value: "{{username}}" }, { key: "password", value: "{{password_hash}}" }, { key: "scope", value: "profile:read products:read" }] }, url: "{{auth_url}}/token" } }],
      },
      {
        name: "Lab 6 — Device Code (RFC 8628)",
        item: [
          { name: "1. POST /device/code", request: { method: "POST", header: [{ key: "Content-Type", value: "application/x-www-form-urlencoded" }], body: { mode: "urlencoded", urlencoded: [{ key: "client_id", value: "lab-device-client" }, { key: "scope", value: "profile:read products:read" }] }, url: "{{auth_url}}/device/code" } },
          { name: "2. POST /device", request: { method: "POST", header: [{ key: "Content-Type", value: "application/x-www-form-urlencoded" }], body: { mode: "urlencoded", urlencoded: [{ key: "user_code", value: "{{user_code}}" }, { key: "username", value: "{{username}}" }, { key: "password", value: "{{password_hash}}" }, { key: "action", value: "approve" }] }, url: "{{auth_url}}/device" } },
          { name: "3. POST /token (Polling)", request: { method: "POST", header: [{ key: "Content-Type", value: "application/x-www-form-urlencoded" }], body: { mode: "urlencoded", urlencoded: [{ key: "grant_type", value: "urn:ietf:params:oauth:grant-type:device_code" }, { key: "client_id", value: "lab-device-client" }, { key: "device_code", value: "{{device_code}}" }] }, url: "{{auth_url}}/token" } },
        ],
      },
      {
        name: "Resource Server (:8001)",
        item: [
          { name: "GET /api/profile", request: { method: "GET", header: [{ key: "Authorization", value: "Bearer {{access_token}}" }], url: "{{resource_url}}/api/profile" } },
          { name: "GET /api/products", request: { method: "GET", header: [{ key: "Authorization", value: "Bearer {{access_token}}" }], url: "{{resource_url}}/api/products" } },
        ],
      },
    ],
  };
}

function buildPostmanEnvironment() {
  const stu = appState.student;
  const st = appState.labs[appState.activeLab] || appState.labs.lab2;
  return {
    id: "oauth2-lab-env-epn-2026",
    name: "OAuth 2.0 Lab Local (backend_local)",
    values: [
      { key: "auth_url", value: "http://127.0.0.1:8000", enabled: true },
      { key: "resource_url", value: "http://127.0.0.1:8001", enabled: true },
      { key: "email", value: stu.email || "nombre.apellido@epn.edu.ec", enabled: true },
      { key: "username", value: stu.username || "nombre.apellido", enabled: true },
      { key: "password_hash", value: stu.passwordHash || "", enabled: true },
      { key: "client_id", value: st.clientId || "lab-pkce-client", enabled: true },
      { key: "code_verifier", value: appState.labs.lab2.codeVerifier || "", enabled: true },
      { key: "code_challenge", value: appState.labs.lab2.codeChallenge || "", enabled: true },
      { key: "auth_code", value: "", enabled: true },
      { key: "access_token", value: "", enabled: true },
      { key: "refresh_token", value: "", enabled: true },
      { key: "device_code", value: "", enabled: true },
      { key: "user_code", value: "", enabled: true },
    ],
    _postman_variable_scope: "environment",
  };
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

  const localAuth = "http://127.0.0.1:8000";
  const localRes = "http://127.0.0.1:8001";

  let out = "";
  if (lang === "curl") {
    if (ep === "authorize") out = `curl -i -G "${localAuth}/authorize" \\\n  --data-urlencode "response_type=code" \\\n  --data-urlencode "client_id=${cid}" \\\n  --data-urlencode "redirect_uri=${localAuth}/callback" \\\n  --data-urlencode "scope=profile:read products:read" \\\n  --data-urlencode "state=demo123"`;
    else if (ep === "implicit") out = `curl -i -G "${localAuth}/authorize" \\\n  --data-urlencode "response_type=token" \\\n  --data-urlencode "client_id=lab-implicit-client" \\\n  --data-urlencode "redirect_uri=${localAuth}/callback" \\\n  --data-urlencode "scope=profile:read products:read"`;
    else if (ep === "ropc") out = `curl -s -X POST "${localAuth}/token" \\\n  -d "grant_type=password" -d "client_id=lab-ropc-client" \\\n  -d "username=${u}" -d "password=${passSha}" -d "scope=profile:read products:read"`;
    else if (ep === "device_code") out = `curl -s -X POST "${localAuth}/device/code" \\\n  -d "client_id=lab-device-client" -d "scope=profile:read products:read"`;
    else if (ep === "device_verify") out = `curl -s -X POST "${localAuth}/device" \\\n  -d "user_code=ABCD-1234" -d "username=${u}" -d "password=${passSha}" -d "action=approve"`;
    else if (ep === "device_poll") out = `curl -s -X POST "${localAuth}/token" \\\n  -d "grant_type=urn:ietf:params:oauth:grant-type:device_code" \\\n  -d "client_id=lab-device-client" -d "device_code=${devCode}"`;
    else if (ep === "token") out = `curl -s -X POST "${localAuth}/token" \\\n  -d "grant_type=authorization_code" -d "client_id=${cid}" \\\n  -d "code=${code}" -d "redirect_uri=${localAuth}/callback"${csec ? ` \\\n  -d "client_secret=${csec}"` : ` \\\n  -d "code_verifier=${verifier}"`}`;
    else if (ep === "refresh") out = `curl -s -X POST "${localAuth}/refresh" \\\n  -H "Content-Type: application/json" \\\n  -d '{"refresh_token": "${refresh}"}'`;
    else out = `curl -s "${localRes}${ep === "profile" ? "/api/profile" : "/api/products"}" \\\n  -H "Authorization: Bearer ${access}"`;
  } else {
    if (ep === "authorize" || ep === "implicit") out = `import requests\n\nr = requests.get("${localAuth}/authorize", params={\n    "response_type": "${ep === "implicit" ? "token" : "code"}",\n    "client_id": "${cid}",\n    "redirect_uri": "${localAuth}/callback",\n    "scope": "profile:read products:read",\n    "state": "demo123",\n})\nprint(r.status_code)`;
    else if (ep === "ropc") out = `import requests\n\nr = requests.post("${localAuth}/token", data={\n    "grant_type": "password",\n    "client_id": "lab-ropc-client",\n    "username": "${u}",\n    "password": "${passSha}",\n    "scope": "profile:read products:read",\n})\nprint(r.status_code, r.json())`;
    else if (ep === "device_code") out = `import requests\n\nr = requests.post("${localAuth}/device/code", data={"client_id": "lab-device-client", "scope": "profile:read products:read"})\nprint(r.status_code, r.json())`;
    else if (ep === "device_verify") out = `import requests\n\nr = requests.post("${localAuth}/device", data={"user_code": "ABCD-1234", "username": "${u}", "password": "${passSha}", "action": "approve"})\nprint(r.status_code)`;
    else if (ep === "device_poll") out = `import requests\n\nr = requests.post("${localAuth}/token", data={"grant_type": "urn:ietf:params:oauth:grant-type:device_code", "client_id": "lab-device-client", "device_code": "${devCode}"})\nprint(r.status_code, r.json())`;
    else if (ep === "token") out = `import requests\n\nr = requests.post("${localAuth}/token", data={\n    "grant_type": "authorization_code",\n    "client_id": "${cid}",\n    "code": "${code}",\n    "redirect_uri": "${localAuth}/callback",\n${csec ? `    "client_secret": "${csec}",\n` : `    "code_verifier": "${verifier}",\n`}})\nprint(r.status_code, r.json())`;
    else if (ep === "refresh") out = `import requests\n\nr = requests.post("${localAuth}/refresh", json={"refresh_token": "${refresh}"})\nprint(r.status_code, r.json())`;
    else out = `import requests\n\nr = requests.get("${localRes}${ep === "profile" ? "/api/profile" : "/api/products"}", headers={"Authorization": "Bearer ${access}"})\nprint(r.status_code, r.json())`;
  }
  document.getElementById("snippet-title").textContent = `${lang.toUpperCase()} · ${ep}`;
  document.getElementById("snippet-output").textContent = out;
}

function syncSnippetsFromActiveLab() {
  const st = appState.labs[appState.activeLab];
  document.getElementById("snip-client-id").value = st.clientId || "";
  document.getElementById("snip-client-secret").value = "";
  document.getElementById("snip-code").value = "AUTH_CODE_AQUI";
  document.getElementById("snip-verifier").value = appState.labs.lab2.codeVerifier || "CODE_VERIFIER_AQUI";
  document.getElementById("snip-device-code").value = "DEVICE_CODE_AQUI";
  document.getElementById("snip-password").value =
    appState.student.passwordHash || document.getElementById("tool-sha-output")?.value || "HASH_SHA256_AQUI";
  document.getElementById("snip-refresh").value = "REFRESH_TOKEN_AQUI";
  document.getElementById("snip-access").value = "ACCESS_TOKEN_AQUI";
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

  document.getElementById("btn-load-access-jwt")?.addEventListener("click", () => {
    const tok = appState.lastHttpResponse?.body?.access_token;
    if (!tok) return alert("Ejecuta primero POST /token para obtener un access_token.");
    document.getElementById("tool-jwt-input").value = tok;
    updateJwtTool();
  });
  document.getElementById("btn-load-refresh-jwt")?.addEventListener("click", () => {
    const tok = appState.lastHttpResponse?.body?.refresh_token;
    if (!tok) return alert("Ejecuta primero POST /token para obtener un refresh_token.");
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

  document.getElementById("btn-dl-postman-col")?.addEventListener("click", () => {
    downloadJsonFile("oauth_lab.postman_collection.json", buildPostmanCollection());
  });
  document.getElementById("btn-dl-postman-env")?.addEventListener("click", () => {
    downloadJsonFile("oauth_lab.postman_environment.json", buildPostmanEnvironment());
  });

  document.getElementById("btn-gen-pkce").click();
  updateShaTool();
  renderSnippet();
  loadStudentFromStorage();
  routeApp();
});
