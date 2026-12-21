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
  "/guias",
  "/guides",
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
    credsDone: false,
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
  activeGuide: "pkce",
  guideEnv: "local",
  snippetEp: "authorize",
  stepHints: {},
  endpointHints: {},
  showPostmanBox: false,
  hintsDrawerOpen: {},
  labHintsOpen: false,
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
      "Usar siempre el método S256 (SHA-256) en lugar de plain.",
      "Generar un code_verifier criptográficamente aleatorio (43–128 caracteres URI no reservados).",
      "PKCE está recomendado para todos los clientes OAuth 2.0, no solo públicos (OAuth 2.1).",
      "El code_verifier se mantiene secreto y se envía únicamente en el back-channel (POST /token).",
      "Usar HTTPS en todos los endpoints y validar state contra CSRF.",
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
      "Usar siempre HTTPS en todos los endpoints.",
      "Validar el parámetro state para prevenir ataques CSRF.",
      "Guardar client_secret de forma segura en el servidor; nunca exponerlo en el navegador.",
      "Usar códigos de autorización de vida corta (recomendado: máximo 10 minutos).",
      "Los códigos de autorización son de un solo uso y deben invalidarse tras el intercambio.",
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
      "Usar únicamente en clientes confidenciales capaces de almacenar credenciales de forma segura.",
      "Nunca usar este flujo en aplicaciones de navegador (SPA) ni móviles.",
      "Rotar el client_secret periódicamente.",
      "No emite refresh_token: solicitar un nuevo access_token cuando expire.",
      "Limitar los scopes al mínimo necesario para el servicio.",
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
      "DEPRECATED: usar Authorization Code + PKCE en su lugar.",
      "El access_token queda expuesto en el fragmento de la URL, vulnerable a intercepción.",
      "No se emiten refresh_token.",
      "Puede filtrarse en el historial del navegador, cabeceras Referer y open redirectors.",
      "No permite verificar al destinatario legítimo del token (ataques de inyección de tokens).",
      "OAuth 2.1 elimina por completo este tipo de concesión.",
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
      "DEPRECATED: usar Authorization Code + PKCE en su lugar.",
      "El cliente maneja directamente las credenciales del usuario (riesgo grave si el cliente se ve comprometido).",
      "Solo aceptable en aplicaciones legacy durante migraciones a OAuth 2.0.",
      "No soporta MFA ni proveedores de identidad federados.",
      "Eliminado por completo en OAuth 2.1.",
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
  const { email, username } = appState.student;
  if (email && username) {
    if (lbl) lbl.textContent = `Estudiante: ${username}`;
  } else {
    if (lbl) lbl.textContent = "Configurar estudiante";
  }
  saveLabState();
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

const COPY_STORE = {};
let copySeq = 0;

function registerCopy(text) {
  const id = `cp-${++copySeq}`;
  COPY_STORE[id] = String(text ?? "");
  return `data-action="copy-store" data-copy-id="${id}"`;
}

function closeOAuthModal() {
  const modal = document.getElementById("oauth-modal");
  if (!modal) return;
  modal.classList.remove("is-open");
  modal.classList.add("hidden");
  document.querySelector("#oauth-modal .modal-card")?.classList.remove("modal-card-wide");
}

function openOAuthModal(title, htmlContent, wide = false) {
  const modal = document.getElementById("oauth-modal");
  const titleEl = document.getElementById("modal-title");
  const bodyEl = document.getElementById("modal-body");
  if (!modal || !titleEl || !bodyEl) return;
  titleEl.textContent = title;
  bodyEl.innerHTML = htmlContent;
  const card = document.querySelector("#oauth-modal .modal-card");
  if (card) card.classList.toggle("modal-card-wide", Boolean(wide));
  modal.classList.remove("hidden");
  modal.classList.add("is-open");
}

const LAB_TO_GUIDE_MAP = {
  lab2: "pkce",
  lab1: "authcode",
  lab3: "m2m",
  lab6: "device",
  lab4: "implicit",
  lab5: "ropc",
};

const LAB_MISSIONS = {
  lab2: {
    goal: "Consigue un access_token usando PKCE (S256), renueva la sesión con POST /refresh y consulta /api/profile y /api/products.",
    prereqs: "Tener configurado tu estudiante arriba (correo institucional y código único) y usar Herramientas → Generador PKCE / SHA-256 si lo necesitas.",
    checklist: [
      { label: "Generar y validar el par PKCE (S256)", key: "pkceDone" },
      { label: "Construir y enviar GET /authorize", key: "authReqDone" },
      { label: "Iniciar sesión y copiar el code en /callback", key: "callbackDone" },
      { label: "Canjear el code + code_verifier en POST /token", key: "tokenDone" },
      { label: "Renovar el token en POST /refresh y consultar la API", key: "refreshDone" },
    ],
    success: "Recibir 200 OK en POST /token, POST /refresh, GET /api/profile y GET /api/products.",
  },
  lab1: {
    goal: "Obtén un access_token mediante Authorization Code tradicional (cliente confidencial) y consume la API protegida.",
    prereqs: "Tener configurado tu estudiante arriba y conocer las credenciales del cliente confidencial.",
    checklist: [
      { label: "Construir y enviar GET /authorize", key: "authReqDone" },
      { label: "Autenticarte en /authorize y copiar el code en /callback", key: "callbackDone" },
      { label: "Intercambiar el code + client_secret en POST /token", key: "tokenDone" },
      { label: "Consultar /api/profile y /api/products con Bearer token", key: "apiDone" },
    ],
    success: "Recibir 200 OK en POST /token (con refresh_token) y 200 OK en /api/profile y /api/products.",
  },
  lab3: {
    goal: "Autentica un servicio máquina a máquina (M2M) en POST /token y consume /api/products sin usuario final.",
    prereqs: "No requiere usuario ni /authorize; solo las credenciales del cliente confidencial M2M.",
    checklist: [
      { label: "Enviar grant_type=client_credentials en POST /token", key: "tokenDone" },
      { label: "Verificar que la respuesta NO incluye refresh_token", key: "tokenDone" },
      { label: "Consultar GET /api/products (200) y comprobar 403 en /api/profile", key: "apiDone" },
    ],
    success: "Recibir 200 OK en /api/products y comprobar el rechazo 403 Forbidden en /api/profile.",
  },
  lab6: {
    goal: "Autoriza un dispositivo sin navegador (RFC 8628) mediante /device/code, aprobación en /device y polling en /token.",
    prereqs: "Tener configurado tu estudiante arriba para aprobar el user_code en /device.",
    checklist: [
      { label: "Solicitar device_code y user_code en POST /device/code", key: "deviceCodeDone" },
      { label: "Aprobar (o denegar) el user_code en /device", key: "deviceVerifyDone" },
      { label: "Hacer polling en POST /token respetando el interval", key: "tokenDone" },
      { label: "Consumir /api/profile y /api/products", key: "apiDone" },
    ],
    success: "Observar authorization_pending antes de aprobar, y recibir 200 OK tras la aprobación.",
  },
  lab4: {
    goal: "Comprueba cómo funciona el flujo Implicit (Deprecated) exponiendo el access_token en el fragmento # de la URL.",
    prereqs: "Tener configurado tu estudiante arriba.",
    checklist: [
      { label: "Enviar GET /authorize con response_type=token", key: "authReqDone" },
      { label: "Autenticarte y leer el token desde #access_token=... en /callback", key: "callbackDone" },
      { label: "Usar el token manualmente en /api/profile", key: "apiDone" },
    ],
    success: "Extraer el access_token del fragmento # sin pasar por POST /token y obtener 200 OK en /api/profile.",
  },
  lab5: {
    goal: "Simula el flujo Resource Owner Password (Deprecated) enviando usuario y contraseña directo a POST /token.",
    prereqs: "Tener configurado tu estudiante arriba y su hash SHA-256.",
    checklist: [
      { label: "Entregar username y password directamente al cliente", key: "credsDone" },
      { label: "Enviar grant_type=password en POST /token", key: "tokenDone" },
      { label: "Consumir /api/profile y /api/products con el access_token", key: "apiDone" },
    ],
    success: "Obtener 200 OK en POST /token y 200 OK en /api/profile.",
  },
};

const SEEN_MISSIONS_KEY = "oauth_lab_seen_missions";

function hasSeenMission(labId) {
  try {
    const raw = localStorage.getItem(SEEN_MISSIONS_KEY);
    const list = raw ? JSON.parse(raw) : [];
    return Array.isArray(list) && list.includes(labId);
  } catch {
    return false;
  }
}

window.acknowledgeMission = function (labId) {
  try {
    const raw = localStorage.getItem(SEEN_MISSIONS_KEY);
    const list = raw ? JSON.parse(raw) : [];
    if (Array.isArray(list) && !list.includes(labId)) {
      list.push(labId);
      localStorage.setItem(SEEN_MISSIONS_KEY, JSON.stringify(list));
    }
  } catch {
    // Ignorar
  }
  closeOAuthModal();
};

window.openMissionModal = function (labId) {
  const def = LAB_DEFS[labId];
  const m = LAB_MISSIONS[labId];
  const st = appState.labs[labId] || {};
  if (!def || !m) return;

  const listHtml = m.checklist
    .map((item) => {
      const done = Boolean(st[item.key]);
      return `<li><span class="${done ? "mission-check-done" : "muted"}">${done ? "✓" : "○"}</span><span>${escapeHtml(item.label)}</span></li>`;
    })
    .join("");

  openOAuthModal(
    `Misión del reto — ${def.title}`,
    `
      <div class="modal-meta">
        <div><strong>Objetivo:</strong> ${escapeHtml(m.goal)}</div>
      </div>
      <p style="font-size:0.86rem;margin:0 0 0.75rem"><strong>Antes de empezar:</strong> ${escapeHtml(m.prereqs)}</p>
      <h4 class="sub-label">Checklist del reto</h4>
      <ul class="mission-checklist">${listHtml}</ul>
      <p style="font-size:0.84rem;margin:0 0 1rem"><strong>Condición de éxito:</strong> ${escapeHtml(m.success)}</p>
      <button class="btn btn-primary" style="width:100%" type="button" onclick="acknowledgeMission('${labId}')">Entendido, empezar reto</button>
    `
  );
};

window.openExpandedDiagram = function (guideId) {
  if (!window.OAuthGuides) return;
  const g = window.OAuthGuides.GUIDES[guideId];
  if (!g) return;
  const svg = window.OAuthGuides.buildSequenceSvg(g.actors, g.seqSteps, { guideId: g.id, showExpand: false, expanded: true });
  openOAuthModal(`Diagrama — ${g.title}`, svg, true);
};

window.closeGuideDrawer = function () {
  const backdrop = document.getElementById("guide-drawer-backdrop");
  if (!backdrop) return;
  backdrop.classList.remove("is-open");
  backdrop.classList.add("hidden");
};

function getActorIconSvg(icon) {
  switch (icon) {
    case "user":
      return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>';
    case "shield":
      return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>';
    case "vault":
      return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="12" cy="12" r="3"/><path d="M12 9v-2M12 17v-2M9 12H7M17 12h-2"/></svg>';
    case "tv":
      return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="5" width="20" height="13" rx="2"/><path d="M8 21h8M12 18v3"/></svg>';
    default:
      return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="14" rx="2"/><path d="M8 21h8M12 17v4"/></svg>';
  }
}

function renderAnalogyFlow(g, compact = false) {
  const actorCardsHtml = (g.actorCards || [])
    .map(
      (a) => `
      <div class="actor-card">
        <div class="actor-icon" aria-hidden="true">${getActorIconSvg(a.icon)}</div>
        <div>
          <div class="actor-role">${escapeHtml(a.role)}</div>
          <div class="actor-alias">${escapeHtml(a.alias)}</div>
        </div>
      </div>`
    )
    .join("");

  const chipsHtml = (g.artifactChips || []).length
    ? `<div class="artifact-chips">${g.artifactChips
        .map((c) => {
          const [label, code] = Array.isArray(c) ? c : [c.label, c.code];
          return `<span class="artifact-chip"><span>${escapeHtml(label)}</span><code>${escapeHtml(code)}</code></span>`;
        })
        .join("")}</div>`
    : "";

  const stepperHtml = (g.doubleSteps || [])
    .map((ds, idx) => {
      const chCls = ["front", "back", "res", "warn"].includes(ds.channel) ? `ch-${ds.channel}` : "ch-front";
      const fieldsHtml = (ds.fields || [])
        .map((f) => `<code class="guide-field-chip">${escapeHtml(f)}</code>`)
        .join("");
      return `
      <div class="guide-step-card${ds.channel === "warn" ? " is-warn" : ""}">
        <div class="guide-step-head">
          <div class="guide-step-left">
            <span class="guide-step-num">${idx + 1}</span>
            <h4 class="guide-step-title">${escapeHtml(ds.title)}</h4>
          </div>
          ${ds.methodBadge ? `<span class="ch-badge ${chCls}">${escapeHtml(ds.methodBadge)}</span>` : ""}
        </div>
        <div class="guide-step-analogy">${escapeHtml(ds.analogy)}</div>
        <div class="guide-step-fields"><span class="guide-fields-label">Campos:</span>${fieldsHtml}</div>
      </div>`;
    })
    .join("");

  return {
    actorsAndChipsHtml: `
      <div class="actor-grid${compact ? " compact" : ""}">${actorCardsHtml}</div>
      ${chipsHtml}
    `,
    stepperHtml: `<div class="guide-steps-list${compact ? " compact" : ""}">${stepperHtml}</div>`,
  };
}

window.openGuideDrawer = function (labId) {
  if (!window.OAuthGuides) return;
  const guideId = LAB_TO_GUIDE_MAP[labId] || "pkce";
  const g = window.OAuthGuides.GUIDES[guideId];
  const backdrop = document.getElementById("guide-drawer-backdrop");
  const titleEl = document.getElementById("guide-drawer-title");
  const bodyEl = document.getElementById("guide-drawer-body");
  if (!g || !backdrop || !titleEl || !bodyEl) return;

  const envRows = g.envTable
    .map(([k, v]) => `<tr><td><code>${escapeHtml(k)}</code></td><td class="val-cell">${escapeHtml(v)}</td></tr>`)
    .join("");
  const svgDiagram = window.OAuthGuides.buildSequenceSvg(g.actors, g.seqSteps, { guideId: g.id, showExpand: true });
  const analogy = renderAnalogyFlow(g, true);

  titleEl.textContent = g.title;
  bodyEl.innerHTML = `
    <h4 class="sub-label" style="margin-top:0">Personajes</h4>
    ${analogy.actorsAndChipsHtml}
    <h4 class="sub-label" style="margin-top:0.9rem">Pasos del flujo</h4>
    ${analogy.stepperHtml}
    <h4 class="sub-label" style="margin-top:1rem">Diagrama de secuencia</h4>
    ${svgDiagram}
    <h4 class="sub-label" style="margin-top:1rem">Parámetros clave</h4>
    <table class="data-table"><tbody>${envRows}</tbody></table>
    <div class="field-group">
      <div class="field-head"><span class="sub-label" style="margin:0">cURL</span><button class="btn-copy" type="button" ${registerCopy(g.curl)}>Copiar</button></div>
      <pre>${escapeHtml(g.curl)}</pre>
    </div>
    <div class="field-group">
      <div class="field-head"><span class="sub-label" style="margin:0">Postman (backend_local/)</span><button class="btn-copy" type="button" ${registerCopy(g.postman)}>Copiar</button></div>
      <pre>${escapeHtml(g.postman)}</pre>
    </div>
    <h4 class="sub-label" style="margin-top:1rem">Errores comunes</h4>
    <ul class="clean-list">${g.pitfalls.map((p) => `<li>${escapeHtml(p)}</li>`).join("")}</ul>
    <div class="inline-row" style="margin-top:1rem;margin-bottom:0">
      <a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl("guias"))}" data-action="close-drawer">Abrir en pestaña Guías ↗</a>
    </div>
  `;
  backdrop.classList.remove("hidden");
  backdrop.classList.add("is-open");
};

window.openGuideModal = function (labId) {
  window.openGuideDrawer(labId);
};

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
  const guidesSec = document.getElementById("tab-guides");
  const epSec = document.getElementById("tab-endpoint");

  document.querySelectorAll(".nav-tab[data-nav-route]").forEach((a) => {
    a.setAttribute("href", appUrl(a.dataset.navRoute));
    a.classList.remove("active");
  });
  [labsSec, toolsSec, guidesSec, epSec].forEach((s) => s && s.classList.remove("active"));

  if (path === "/guias" || path === "/guides") {
    document.querySelector('.nav-tab[data-tab="guides"]')?.classList.add("active");
    guidesSec.classList.add("active");
    renderGuidesPage();
    return;
  }

  if (path === "/herramientas" || path === "/tools") {
    document.querySelector('.nav-tab[data-tab="tools"]')?.classList.add("active");
    toolsSec?.classList.add("active");
    ensureHttpBuilderMounted();
    const qTool = query.get("tool");
    const qFlow = query.get("flow");
    const qEp = query.get("ep");
    if (qTool) {
      activateToolTab(qTool);
    } else if (appState.activeTool) {
      activateToolTab(appState.activeTool);
    }
    if (qFlow || qEp) {
      applyHttpBuilderPreset(qFlow || builderState.flow, qEp || null, true);
    }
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

window.selectGuide = function (guideId) {
  appState.activeGuide = guideId;
  renderGuidesPage();
};

window.setGuideEnv = function (env) {
  appState.guideEnv = env === "web" ? "web" : "local";
  renderGuidesPage();
};

function renderGuidesPage() {
  const container = document.getElementById("tab-guides");
  if (!container || !window.OAuthGuides) return;
  const { GUIDES, ORDER, buildSequenceSvg } = window.OAuthGuides;
  const g = GUIDES[appState.activeGuide] || GUIDES.pkce;
  const isWeb = appState.guideEnv === "web";

  const sidebarHtml = ORDER.map((id) => {
    const item = GUIDES[id];
    const active = item.id === g.id ? "active" : "";
    return `
      <button class="guide-nav-btn ${active}" type="button" onclick="selectGuide('${item.id}')">
        <span>${escapeHtml(item.title)}</span>
        <span class="badge ${item.badge.cls}" style="align-self:flex-start">${escapeHtml(item.badge.text)}</span>
      </button>`;
  }).join("");

  const analogy = renderAnalogyFlow(g, false);

  const postmanRows = (g.postmanSteps || [])
    .map(
      (ps) => `
      <tr>
        <td><strong>${escapeHtml(ps.name)}</strong><br><code style="word-break:break-all">${escapeHtml(isWeb ? ps.methodWeb : ps.methodLocal)}</code></td>
        <td><code>${escapeHtml(ps.params)}</code></td>
        <td><code>${escapeHtml(ps.auth)}</code></td>
        <td><code>${escapeHtml(ps.headers)}</code></td>
        <td><code>${escapeHtml(ps.body)}</code></td>
      </tr>`
    )
    .join("");

  const envRows = g.envTable
    .map(([k, v]) => `<tr><td><code>${escapeHtml(k)}</code></td><td class="val-cell">${escapeHtml(v)}</td></tr>`)
    .join("");

  const svgDiagram = buildSequenceSvg(g.actors, g.seqSteps, { guideId: g.id, showExpand: true });

  container.innerHTML = `
    <div class="section-head">
      <h1>Guías de estudio OAuth 2.0</h1>
      <p class="muted">Analogía cotidiana, paso a paso exacto en la web, diagramas y guía de Postman.</p>
    </div>

    <div class="guides-layout">
      <aside class="guide-sidebar">${sidebarHtml}</aside>

      <article class="card guide-article">
        <div class="card-head">
          <div><h2>${escapeHtml(g.title)}</h2></div>
          <span class="badge ${g.badge.cls}">${escapeHtml(g.badge.text)}</span>
        </div>

        <section>
          <h3>1. Personajes y piezas clave</h3>
          ${analogy.actorsAndChipsHtml}
        </section>

        <section class="guide-section">
          <h3>2. Pasos del flujo (Analogía + Parámetros)</h3>
          ${analogy.stepperHtml}
        </section>

        <section class="guide-section">
          <h3>3. Diagrama de comunicación / secuencia</h3>
          ${svgDiagram}
        </section>

        <section class="guide-section">
          <div class="card-head" style="margin-bottom:0.65rem">
            <h3 style="margin:0">4. Cómo construir cada petición en Postman</h3>
            <div class="inline-row" style="margin-bottom:0">
              <button class="btn btn-sm ${!isWeb ? "btn-primary" : "btn-secondary"}" type="button" onclick="setGuideEnv('local')">Local (:8000 / :8001)</button>
              <button class="btn btn-sm ${isWeb ? "btn-primary" : "btn-secondary"}" type="button" onclick="setGuideEnv('web')">Web (GitHub Pages)</button>
            </div>
          </div>
          <div style="overflow-x:auto">
            <table class="data-table">
              <thead><tr><th>Método / URL</th><th>Params</th><th>Authorization</th><th>Headers</th><th>Body</th></tr></thead>
              <tbody>${postmanRows}</tbody>
            </table>
          </div>
          <h4 class="sub-label" style="margin-top:0.9rem">Checklist rápido si algo falla en Postman</h4>
          <ul class="clean-list">${(g.postmanChecklist || []).map((c) => `<li>${escapeHtml(c)}</li>`).join("")}</ul>
        </section>

        <section class="guide-section">
          <h3>5. Fundamentos y parámetros del entorno</h3>
          <ul class="clean-list" style="margin-bottom:0.85rem">${g.fundamentals.map((f) => `<li>${escapeHtml(f)}</li>`).join("")}</ul>
          <table class="data-table">
            <thead><tr><th>Parámetro</th><th>Valor</th></tr></thead>
            <tbody>${envRows}</tbody>
          </table>
        </section>

        <section class="guide-section">
          <h3>6. Ejemplos cURL / Python</h3>
          <div class="field-group" style="margin-top:0">
            <div class="field-head"><span class="sub-label" style="margin:0">cURL</span><button class="btn-copy" type="button" ${registerCopy(g.curl)}>Copiar</button></div>
            <pre>${escapeHtml(g.curl)}</pre>
          </div>
          <div class="field-group">
            <div class="field-head"><span class="sub-label" style="margin:0">Python (requests)</span><button class="btn-copy" type="button" ${registerCopy(g.python)}>Copiar</button></div>
            <pre>${escapeHtml(g.python)}</pre>
          </div>
        </section>

        <section class="guide-section">
          <h3>7. Checklist de DevTools y Errores comunes</h3>
          <ul class="clean-list" style="margin-bottom:0.75rem">${g.devtools.map((d) => `<li>${escapeHtml(d)}</li>`).join("")}</ul>
          <ul class="clean-list">${g.pitfalls.map((p) => `<li>${escapeHtml(p)}</li>`).join("")}</ul>
        </section>

        <section class="guide-section">
          <h3>8. Recursos oficiales</h3>
          <div class="inline-row" style="margin-bottom:0">
            ${g.resources.map(([label, url]) => `<a class="btn btn-secondary btn-sm" href="${escapeHtml(url)}" target="_blank" rel="noopener">${escapeHtml(label)} ↗</a>`).join("")}
          </div>
        </section>
      </article>
    </div>
  `;
}

/* ---------- Helper de barra URL + Drawer discreto de Pistas (oculto por defecto) ---------- */
function renderEndpointShell({ method, simulatedUrl, newTabUrl, leftHtml, epKey, hints, curlCmd, postmanSpec, centered = false }) {
  const isOpen = Boolean(appState.hintsDrawerOpen[epKey]);
  const hLvl = appState.endpointHints[epKey] || 0;
  const mCls = method === "GET" ? "method-get" : "method-post";
  const pmText = JSON.stringify(postmanSpec, null, 2);

  let hintBody = "";
  if (isOpen) {
    let content = "";
    if (hLvl === 1) content = `<div class="hint-panel">${escapeHtml(hints[0])}</div>`;
    else if (hLvl === 2) content = `<div class="hint-panel">${escapeHtml(hints[1])}</div>`;
    else if (hLvl === 3) {
      content = `
        <div class="hint-panel" style="margin-bottom:0.75rem">${escapeHtml(hints[2])}</div>
        <div class="two-col-equal">
          <div>
            <div class="field-head"><span class="sub-label" style="margin:0">Postman (backend_local/)</span><button class="btn-copy" type="button" onclick='copyText(${JSON.stringify(pmText)}, this)'>Copiar</button></div>
            <pre>${escapeHtml(pmText)}</pre>
          </div>
          <div>
            <div class="field-head"><span class="sub-label" style="margin:0">cURL</span><button class="btn-copy" type="button" onclick='copyText(${JSON.stringify(curlCmd)}, this)'>Copiar</button></div>
            <pre>${escapeHtml(curlCmd)}</pre>
          </div>
        </div>`;
    }
    hintBody = `
      <div class="hints-drawer">
        <div class="inline-row" style="margin-bottom:0.4rem">
          <button class="btn btn-secondary btn-sm" type="button" onclick="setEndpointHintLevel('${escapeHtml(epKey)}', 1)">Pista 1</button>
          <button class="btn btn-secondary btn-sm" type="button" onclick="setEndpointHintLevel('${escapeHtml(epKey)}', 2)">Pista 2</button>
          <button class="btn btn-secondary btn-sm" type="button" onclick="setEndpointHintLevel('${escapeHtml(epKey)}', 3)">Ver solución / Postman-cURL</button>
        </div>
        ${content}
      </div>`;
  }

  const mainContent = centered
    ? `<div class="site-center"><div class="site-card">${leftHtml}</div></div>`
    : `<section class="card">${leftHtml}</section>`;

  return `
    <div class="lab-detail-header">
      <div class="lab-detail-title">
        <a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl(""))}">← Inicio</a>
      </div>
      <a class="btn btn-secondary btn-sm" href="${escapeHtml(newTabUrl)}" target="_blank" rel="noopener">Abrir en nueva pestaña ↗</a>
    </div>

    <div class="url-bar">
      <span class="method-badge ${mCls}">${escapeHtml(method)}</span>
      <span class="url-text">${escapeHtml(simulatedUrl)}</span>
      <button class="btn-copy" type="button" onclick='copyText(${JSON.stringify(simulatedUrl)}, this)'>Copiar URL</button>
    </div>

    ${mainContent}

    <div class="hints-bar">
      <button class="btn btn-secondary btn-sm" type="button" onclick="toggleHintsDrawer('${escapeHtml(epKey)}')">${isOpen ? "Ocultar Pistas" : "Pistas"}</button>
    </div>
    ${hintBody}
  `;
}

window.toggleHintsDrawer = function (epKey) {
  appState.hintsDrawerOpen[epKey] = !appState.hintsDrawerOpen[epKey];
  routeApp();
};

window.setEndpointHintLevel = function (epKey, lvl) {
  appState.endpointHints[epKey] = lvl;
  routeApp();
};

/* ---------- 1. Vista GET/POST /authorize (Página real de Iniciar sesión) ---------- */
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
    validationErr = "Solicitud inválida: faltan parámetros requeridos en la URL.";
  } else if (clientId === "lab-pkce-client" && (!codeChallenge || codeChallengeMethod !== "S256")) {
    validationErr = "Solicitud inválida: se requiere code_challenge y code_challenge_method=S256.";
  }

  const leftHtml = `
    <div class="site-logo">O2</div>
    <h2>Iniciar sesión</h2>
    <p class="site-sub">Para continuar a <strong>${escapeHtml(clientId || "la aplicación")}</strong></p>
    ${validationErr ? `<div class="modal-alert modal-alert-err">${escapeHtml(validationErr)}</div>` : ""}
    ${!appState.student.email ? `<div class="modal-alert modal-alert-err">Configura tu estudiante en el botón superior para poder iniciar sesión.</div>` : ""}
    <div id="ep-auth-fb"></div>
    <label for="ep-auth-user">Usuario o correo</label>
    <input id="ep-auth-user" type="text" value="" placeholder="nombre.apellido" style="margin-bottom:0.8rem" />
    <label for="ep-auth-pass">Contraseña</label>
    <input id="ep-auth-pass" type="password" value="" placeholder="••••••••" style="margin-bottom:1rem" />
    <button class="btn btn-primary" style="width:100%" type="button" ${validationErr ? "disabled" : ""} onclick="submitEndpointAuthorize()">
      Continuar
    </button>
  `;

  document.getElementById("tab-endpoint").innerHTML = renderEndpointShell({
    method: "GET",
    simulatedUrl: simUrl,
    newTabUrl: `${window.location.pathname}${window.location.search}`,
    leftHtml,
    epKey: "authorize",
    centered: true,
    hints: [
      "Pista 1: El usuario es la parte de tu correo antes de '@'.",
      "Pista 2: La contraseña es SHA256('DEVSECGR2SW' + email + codigo_unico) en minúsculas (calcúlala en Herramientas → SHA-256).",
      "Solución: Ingresa tu usuario y hash SHA-256; al acertar serás redirigido a callback/?code=...&state=....",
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
      <div class="site-logo">O2</div>
      <h2>Autorización completada</h2>
      <p class="site-sub">Redirección recibida con token en el fragmento de la URL.</p>
      <div class="field-group">
        <div class="field-head"><label>access_token</label><button class="btn-copy" type="button" onclick='copyText(${JSON.stringify(fragToken)}, this)'>Copiar</button></div>
        <textarea rows="3" readonly>${escapeHtml(fragToken)}</textarea>
      </div>
      <div class="inline-row" style="margin-top:1rem;margin-bottom:0">
        <a class="btn btn-primary" href="${escapeHtml(appUrl("api/profile"))}">Continuar a /api/profile</a>
        <a class="btn btn-secondary" href="${escapeHtml(appUrl(""))}">Volver al inicio</a>
      </div>`
    : `
      <div class="site-logo">O2</div>
      <h2>Autorización completada</h2>
      <p class="site-sub">Redirección recibida en <code>/callback</code>.</p>
      <div class="field-group">
        <div class="field-head"><label>code</label><button class="btn-copy" type="button" onclick='copyText(${JSON.stringify(code)}, this)'>Copiar</button></div>
        <input type="text" value="${escapeHtml(code)}" readonly />
      </div>
      <div class="field-group">
        <div class="field-head"><label>state</label></div>
        <input type="text" value="${escapeHtml(state)}" readonly />
      </div>
      <div class="inline-row" style="margin-top:1rem;margin-bottom:0">
        <a class="btn btn-primary" href="${escapeHtml(appUrl("token"))}">Continuar a /token</a>
        <a class="btn btn-secondary" href="${escapeHtml(appUrl(""))}">Volver al inicio</a>
      </div>`;

  document.getElementById("tab-endpoint").innerHTML = renderEndpointShell({
    method: "GET",
    simulatedUrl: simUrl,
    newTabUrl: `${window.location.pathname}${window.location.search}${window.location.hash}`,
    leftHtml,
    epKey: "callback",
    centered: true,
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
          <option value="">-- Selecciona grant_type --</option>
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
      <div id="tok-wrap-basic"><label for="tok-basic">Header Authorization (opcional)</label><input id="tok-basic" type="text" value="" placeholder="Basic base64(id:secret)" /></div>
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

  const basicHdr = document.getElementById("tok-basic")?.value.trim() || "";
  const reqHeaders = basicHdr ? { Authorization: basicHdr } : {};
  const res = await window.OAuthMockServer.tokenPost(payload, reqHeaders);
  appState.lastHttpResponse = { ep: "/token", ...res };
  if (res.ok) {
    const usedCid = cid || (res.body?.access_token ? decodeJwtPart(res.body.access_token.split(".")[1]).client_id : "");
    if (usedCid === "lab-pkce-client") appState.labs.lab2.tokenDone = true;
    else if (usedCid === "lab-web-client") appState.labs.lab1.tokenDone = true;
    else if (usedCid === "lab-m2m-client") appState.labs.lab3.tokenDone = true;
    else if (usedCid === "lab-ropc-client") appState.labs.lab5.tokenDone = true;
    else if (usedCid === "lab-device-client") appState.labs.lab6.tokenDone = true;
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
    <div class="site-logo">O2</div>
    <h2>Vincular dispositivo</h2>
    <p class="site-sub">Ingresa el código que aparece en tu dispositivo.</p>
    <div id="ep-dev-fb"></div>
    <label for="ep-dev-code">Código de dispositivo</label>
    <input id="ep-dev-code" type="text" value="${escapeHtml(userCode)}" placeholder="XXXX-XXXX" style="margin-bottom:0.75rem;text-transform:uppercase" />
    <label for="ep-dev-user">Usuario o correo</label>
    <input id="ep-dev-user" type="text" value="" placeholder="nombre.apellido" style="margin-bottom:0.75rem" />
    <label for="ep-dev-pass">Contraseña</label>
    <input id="ep-dev-pass" type="password" value="" placeholder="••••••••" style="margin-bottom:1rem" />
    <div class="inline-row" style="margin-bottom:0">
      <button class="btn btn-primary" type="button" onclick="submitEndpointDeviceVerify('approve')">Autorizar</button>
      <button class="btn btn-danger" type="button" onclick="submitEndpointDeviceVerify('deny')">Rechazar</button>
    </div>
  `;

  document.getElementById("tab-endpoint").innerHTML = renderEndpointShell({
    method: "POST",
    simulatedUrl: `${AUTH_URL}/device/${userCode ? `?user_code=${userCode}` : ""}`,
    newTabUrl: appUrl(`device${userCode ? `?user_code=${userCode}` : ""}`),
    leftHtml,
    epKey: "device",
    centered: true,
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
          <div class="inline-row" style="margin-bottom:0">
            <button class="btn btn-primary btn-sm" type="button" onclick="validateLab2Pkce()">Validar PKCE</button>
            <button class="btn btn-secondary btn-sm" type="button" onclick="generateLab2PkceOptional()">Generar</button>
          </div>`,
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

  if (labId === "lab1") {
    return [
      {
        num: 1, title: "1. Authorization Request (GET /authorize)", dir: "req", arrow: "Client → Auth Server", method: "GET /authorize",
        done: Boolean(st.authReqDone), unlocked: true,
        renderAction: () => `
          <div id="authreq-fb"></div>
          <div class="form-grid-3" style="margin-bottom:0.65rem">
            <div><label>response_type</label><input id="ar-rt" type="text" placeholder="code" /></div>
            <div><label>client_id</label><input id="ar-cid" type="text" placeholder="client_id" /></div>
            <div><label>state</label><input id="ar-state" type="text" placeholder="valor_aleatorio" /></div>
          </div>
          <div class="form-grid-3" style="margin-bottom:0.8rem">
            <div><label>redirect_uri</label><input id="ar-redir" type="text" placeholder="${escapeHtml(`${AUTH_URL}/callback/`)}" /></div>
            <div><label>scope</label><input id="ar-scope" type="text" placeholder="profile:read products:read" /></div>
          </div>
          <button class="btn btn-primary btn-sm" type="button" onclick="submitChallengeAuthorize('lab1')">Validar y Redirigir a /authorize</button>`,
        postman: { method: "GET", url: "http://127.0.0.1:8000/authorize?response_type=code&client_id=lab-web-client&redirect_uri=http://127.0.0.1:8000/callback&scope=profile:read%20products:read&state=demo123" },
        hints: [
          "Usa response_type='code' y grant_type='authorization_code' en POST /token (a diferencia de PKCE, aquí se usa client_secret en lugar de code_verifier).",
          "client_id es 'lab-web-client' y redirect_uri es la ruta /callback/.",
          "Completa response_type='code', client_id='lab-web-client', redirect_uri, scope y state.",
        ],
      },
      {
        num: 2, title: "2. User Authentication (/authorize)", dir: "req", arrow: "User → Auth Server", method: "POST /authorize",
        done: Boolean(st.callbackDone), unlocked: Boolean(st.authReqDone),
        renderAction: () => `<p class="muted text-xs" style="margin-top:0">Autentícate en la página de <code>/authorize</code> con tu <code>username</code> y hash SHA-256.</p>`,
        postman: { note: "Login en navegador sobre :8000/authorize" },
        hints: [
          "Ingresa tu username (parte local del correo) y SHA256('DEVSECGR2SW' + email + codigo_unico).",
          "Si las credenciales fallan, devolverá 401 Credenciales inválidas.",
          "Al acertar, serás redirigido a callback/?code=...&state=....",
        ],
      },
      {
        num: 3, title: "3. Authorization Code (302 → /callback)", dir: "res", arrow: "Auth Server → Client", method: "302 Found",
        done: Boolean(st.callbackDone), unlocked: Boolean(st.callbackDone),
        renderAction: () => `<p class="muted text-xs" style="margin-top:0">Copia el <code>code</code> desde <code>/callback</code> y verifica que <code>state</code> coincida antes de ir a <code>POST /token</code>.</p>`,
        postman: { note: "El code dura máximo 10 minutos y es de un solo uso" },
        hints: [
          "El code no se auto-copia al siguiente paso; cópialo manualmente desde la URL o tarjeta de /callback.",
          "Validar state protege contra ataques CSRF.",
          "Continúa al Paso 4 para canjear el code en POST /token.",
        ],
      },
      {
        num: 4, title: "4. Token Exchange (POST /token)", dir: "req", arrow: "Client → Auth Server", method: "POST /token",
        done: Boolean(st.tokenDone), unlocked: Boolean(st.callbackDone),
        renderAction: () => `<a class="btn btn-primary btn-sm" href="${escapeHtml(appUrl("token"))}">Ir a POST /token</a> <a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl("token"))}" target="_blank" rel="noopener">Nueva pestaña ↗</a>`,
        postman: { method: "POST", url: "http://127.0.0.1:8000/token", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: { grant_type: "authorization_code", code: "{{auth_code}}", redirect_uri: "http://127.0.0.1:8000/callback", client_id: "lab-web-client", client_secret: "lab-web-secret" } },
        hints: [
          "Envía grant_type='authorization_code', code, redirect_uri, client_id='lab-web-client' y client_secret='lab-web-secret' (o Basic Auth).",
          "Si reutilizas el code devolverá 400 invalid_grant; si falla el secreto devolverá 401 invalid_client.",
          "Asegúrate de que redirect_uri coincida exactamente con el usado en /authorize.",
        ],
      },
      {
        num: 5, title: "5. Access Token (+ POST /refresh)", dir: "res", arrow: "Auth Server → Client", method: "200 OK",
        done: Boolean(st.tokenDone), unlocked: Boolean(st.tokenDone),
        renderAction: () => `<p class="muted text-xs" style="margin-top:0">Copia tu <code>access_token</code> manualmente. También puedes probar <code>POST /refresh</code> con el <code>refresh_token</code>.</p><a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl("refresh"))}">Ir a POST /refresh</a>`,
        postman: { method: "POST", url: "http://127.0.0.1:8000/refresh", headers: { "Content-Type": "application/json" }, body: { refresh_token: "{{refresh_token}}" } },
        hints: [
          "La respuesta incluye access_token, token_type: Bearer, expires_in (300s), scope y refresh_token.",
          "En /refresh debes pegar el refresh_token (no el access_token).",
          "Continúa al Paso 6 para consumir la API.",
        ],
      },
      {
        num: 6, title: "6. API Request (GET /api/profile y /products)", dir: "req", arrow: "Client → Resource Server", method: "GET /api/*",
        done: Boolean(st.apiDone), unlocked: Boolean(st.tokenDone),
        renderAction: () => `<a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/profile"))}">GET /api/profile</a> <a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/products"))}">GET /api/products</a>`,
        postman: { method: "GET", url: "http://127.0.0.1:8001/api/profile", headers: { Authorization: "Bearer {{access_token}}" } },
        hints: [
          "Ingresa 'Bearer <access_token>' en el header Authorization.",
          "Sin 'Bearer ' o con token inválido devuelve 401; sin el scope requerido devuelve 403.",
          "Prueba /api/profile y /api/products.",
        ],
      },
    ];
  }

  if (labId === "lab4") {
    return [
      {
        num: 1, title: "1. Authorization Request (GET /authorize)", dir: "req", arrow: "Client → Auth Server", method: "GET /authorize",
        done: Boolean(st.authReqDone), unlocked: true,
        renderAction: () => `
          <div id="authreq-fb"></div>
          <div class="form-grid-3" style="margin-bottom:0.65rem">
            <div><label>response_type</label><input id="ar-rt" type="text" placeholder="token" /></div>
            <div><label>client_id</label><input id="ar-cid" type="text" placeholder="lab-implicit-client" /></div>
            <div><label>state</label><input id="ar-state" type="text" placeholder="estado123" /></div>
          </div>
          <div class="form-grid-3" style="margin-bottom:0.8rem">
            <div><label>redirect_uri</label><input id="ar-redir" type="text" placeholder="${escapeHtml(`${AUTH_URL}/callback/`)}" /></div>
            <div><label>scope</label><input id="ar-scope" type="text" placeholder="profile:read products:read" /></div>
          </div>
          <button class="btn btn-danger btn-sm" type="button" onclick="submitChallengeAuthorize('lab4')">Validar y Redirigir a /authorize</button>`,
        postman: { method: "GET", url: "http://127.0.0.1:8000/authorize?response_type=token&client_id=lab-implicit-client&redirect_uri=http://127.0.0.1:8000/callback&scope=profile:read%20products:read&state=imp123" },
        hints: [
          "Implicit usa response_type='token' y el token llega directamente en el fragmento '#' de la URL.",
          "No existe POST /token ni refresh_token en este flujo; el access_token se extrae de #access_token=...",
          "Completa response_type='token', client_id='lab-implicit-client', redirect_uri, scope y state.",
        ],
      },
      {
        num: 2, title: "2. User Authentication (/authorize)", dir: "req", arrow: "User → Auth Server", method: "POST /authorize",
        done: Boolean(st.callbackDone), unlocked: Boolean(st.authReqDone),
        renderAction: () => `<p class="muted text-xs" style="margin-top:0">Autentícate en la página real de <code>/authorize</code> con tu <code>username</code> y hash SHA-256.</p>`,
        postman: { note: "Login en navegador sobre :8000/authorize" },
        hints: [
          "Usa tu username (antes de @) y SHA256('DEVSECGR2SW' + email + codigo_unico).",
          "Si fallas mostrará 401 Credenciales inválidas.",
          "Al acertar redirige a callback/#access_token=....",
        ],
      },
      {
        num: 3, title: "3. Access Token in Fragment (#access_token=...)", dir: "res", arrow: "Auth Server → Browser", method: "302 Found",
        done: Boolean(st.callbackDone), unlocked: Boolean(st.callbackDone),
        renderAction: () => `<p class="muted text-xs" style="margin-top:0">En Implicit no hay <code>POST /token</code> ni <code>refresh_token</code>. Copia el <code>access_token</code> desde el fragmento <code>#</code> en <code>/callback</code>.</p>`,
        postman: { note: "No existe POST /token ni refresh_token en Implicit Flow" },
        hints: [
          "El fragmento # nunca se envía al servidor HTTP; solo lo lee el navegador.",
          "Verifica que el parámetro state coincida para evitar CSRF.",
          "Copia el access_token y ve al Paso 4.",
        ],
      },
      {
        num: 4, title: "4. Consumir API (/api/profile y /products)", dir: "req", arrow: "Client → Resource Server", method: "GET /api/*",
        done: Boolean(st.apiDone), unlocked: Boolean(st.callbackDone),
        renderAction: () => `<a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/profile"))}">GET /api/profile</a> <a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/products"))}">GET /api/products</a>`,
        postman: { method: "GET", url: "http://127.0.0.1:8001/api/profile", headers: { Authorization: "Bearer {{access_token}}" } },
        hints: [
          "Escribe 'Bearer ' seguido de tu access_token en el header Authorization.",
          "Sin 'Bearer ' o con token inválido devuelve 401; sin el scope requerido devuelve 403.",
          "Prueba /api/profile y /api/products.",
        ],
      },
    ];
  }

  if (labId === "lab3") {
    return [
      {
        num: 1, title: "1. Token Request (POST /token)", dir: "req", arrow: "Client → Auth Server", method: "POST /token",
        done: Boolean(st.tokenDone), unlocked: true,
        renderAction: () => `<a class="btn btn-primary btn-sm" href="${escapeHtml(appUrl("token"))}">Ir a POST /token</a>`,
        postman: { method: "POST", url: "http://127.0.0.1:8000/token", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: { grant_type: "client_credentials", client_id: "lab-m2m-client", client_secret: "lab-m2m-secret", scope: "products:read" } },
        hints: [
          "En comunicación M2M se usa grant_type='client_credentials' y no existe paso /authorize ni usuario.",
          "Envía client_id='lab-m2m-client', client_secret='lab-m2m-secret' y scope='products:read' (o Authorization: Basic ...). No devuelve refresh_token.",
          "Si pides scope='profile:read' devolverá 400 invalid_scope; si fallas el secreto devolverá 401 invalid_client.",
        ],
      },
      {
        num: 2, title: "2. Access Token (sin refresh_token)", dir: "res", arrow: "Auth Server → Client", method: "200 OK",
        done: Boolean(st.tokenDone), unlocked: Boolean(st.tokenDone),
        renderAction: () => `<p class="muted text-xs" style="margin-top:0">Verifica que la respuesta de <code>POST /token</code> <strong>NO</strong> incluya <code>refresh_token</code> y copia manualmente el <code>access_token</code>.</p><a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl("token"))}">Volver a POST /token</a>`,
        postman: { note: "Devuelve access_token, token_type: Bearer, expires_in y scope (sin refresh_token)" },
        hints: [
          "En Client Credentials nunca se emite refresh_token.",
          "Cuando el token expire, el servicio backend solicita uno nuevo directamente a POST /token.",
          "Copia el access_token para usarlo en el Paso 3.",
        ],
      },
      {
        num: 3, title: "3. API Request (GET /api/products)", dir: "req", arrow: "Client → Resource Server", method: "GET /api/*",
        done: Boolean(st.apiDone), unlocked: Boolean(st.tokenDone),
        renderAction: () => `<a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/products"))}">GET /api/products</a> <a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl("api/profile"))}">Probar 403 en /api/profile</a>`,
        postman: { method: "GET", url: "http://127.0.0.1:8001/api/products", headers: { Authorization: "Bearer {{access_token}}" } },
        hints: [
          "Ingresa 'Bearer <access_token>' en el header Authorization.",
          "GET /api/products devolverá 200 OK; GET /api/profile devolverá 403 Forbidden por falta de scope profile:read.",
          "Si falta 'Bearer ' o el token es inválido, devolverá 401 Unauthorized.",
        ],
      },
    ];
  }

  if (labId === "lab5") {
    return [
      {
        num: 1, title: "1. User Credentials (vista del cliente)", dir: "req", arrow: "User → Client", method: "INPUT",
        done: Boolean(st.credsDone), unlocked: true,
        renderAction: () => `
          <div id="ropc-ch-fb"></div>
          <label for="ropc-ch-user">Usuario (parte antes de @)</label>
          <input id="ropc-ch-user" type="text" value="" placeholder="nombre.apellido" style="margin-bottom:0.65rem" />
          <label for="ropc-ch-pass">Contraseña</label>
          <input id="ropc-ch-pass" type="password" value="" placeholder="••••••••" style="margin-bottom:0.85rem" />
          <button class="btn btn-danger btn-sm" type="button" onclick="validateLab5Credentials()">Entregar credenciales al cliente</button>`,
        postman: { note: "En ROPC el usuario entrega username y password directo a la app cliente" },
        hints: [
          "Este flujo exige grant_type='password', username, password, client_id='lab-ropc-client' y scope.",
          "No hay /authorize porque el cliente pide la contraseña directamente; recuerda la fórmula SHA256('DEVSECGR2SW' + email + codigo_unico).",
          "Ingresa tu username y hash SHA-256 en el formulario y continúa a POST /token.",
        ],
      },
      {
        num: 2, title: "2. Token Request (POST /token)", dir: "req", arrow: "Client → Auth Server", method: "POST /token",
        done: Boolean(st.tokenDone), unlocked: Boolean(st.credsDone),
        renderAction: () => `<a class="btn btn-danger btn-sm" href="${escapeHtml(appUrl("token"))}">Ir a POST /token</a> <a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl("token"))}" target="_blank" rel="noopener">Nueva pestaña ↗</a>`,
        postman: { method: "POST", url: "http://127.0.0.1:8000/token", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: { grant_type: "password", client_id: "lab-ropc-client", username: "{{username}}", password: "{{password_hash}}", scope: "profile:read products:read" } },
        hints: [
          "Selecciona grant_type='password', client_id='lab-ropc-client' y scope='profile:read products:read'.",
          "No hay /authorize; el servidor valida username y password SHA-256 en /token.",
          "Si las credenciales fallan devuelve 400 invalid_grant; si falta un campo devuelve 400 invalid_request.",
        ],
      },
      {
        num: 3, title: "3. Access Token (200 OK)", dir: "res", arrow: "Auth Server → Client", method: "200 OK",
        done: Boolean(st.tokenDone), unlocked: Boolean(st.tokenDone),
        renderAction: () => `<p class="muted text-xs" style="margin-top:0">Copia manualmente el <code>access_token</code> devuelto por <code>POST /token</code> para probarlo en el Resource Server.</p><a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl("token"))}">Volver a POST /token</a>`,
        postman: { note: "Devuelve access_token, token_type: Bearer, expires_in, scope y refresh_token" },
        hints: [
          "El token no se auto-copia al siguiente paso.",
          "Puedes decodificarlo en Herramientas → Decodificador JWT.",
          "Continúa al Paso 4 para consumir /api/profile y /api/products.",
        ],
      },
      {
        num: 4, title: "4. Consumir API (/api/profile y /products)", dir: "req", arrow: "Client → Resource Server", method: "GET /api/*",
        done: Boolean(st.apiDone), unlocked: Boolean(st.tokenDone),
        renderAction: () => `<a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/profile"))}">GET /api/profile</a> <a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/products"))}">GET /api/products</a>`,
        postman: { method: "GET", url: "http://127.0.0.1:8001/api/profile", headers: { Authorization: "Bearer {{access_token}}" } },
        hints: [
          "Ingresa 'Bearer <access_token>' en el header Authorization.",
          "Si falta 'Bearer ' o el token es inválido devuelve 401; si falta scope devuelve 403.",
          "Prueba /api/profile y /api/products.",
        ],
      },
    ];
  }

  // Lab 6: Device Code (RFC 8628) — 6 pasos secuenciales
  return [
    {
      num: 1, title: "1. Device Authorization Request (POST /device/code)", dir: "req", arrow: "Client → Auth Server", method: "POST /device/code",
      done: Boolean(st.deviceCodeDone), unlocked: true,
      renderAction: () => `<a class="btn btn-primary btn-sm" href="${escapeHtml(appUrl("device/code"))}">Ir a POST /device/code</a>`,
      postman: { method: "POST", url: "http://127.0.0.1:8000/device/code", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: { client_id: "lab-device-client", scope: "profile:read products:read" } },
      hints: [
        "Ingresa client_id='lab-device-client' y scope='profile:read products:read'.",
        "POST /device/code devuelve device_code, user_code, verification_uri, expires_in (900) e interval (5).",
        "Abre POST /device/code y envía la petición con client_id='lab-device-client'.",
      ],
    },
    {
      num: 2, title: "2. Device Code Response & Display", dir: "res", arrow: "Auth Server → Client", method: "200 JSON",
      done: Boolean(st.deviceCodeDone), unlocked: Boolean(st.deviceCodeDone),
      renderAction: () => `<p class="muted text-xs" style="margin-top:0">Asegúrate de haber copiado manualmente <code>user_code</code>, <code>device_code</code> y <code>verification_uri</code> desde la respuesta de <code>POST /device/code</code>.</p><a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl("device/code"))}">Ver respuesta en /device/code</a>`,
      postman: { note: "Copia user_code para /device y device_code para el polling en POST /token" },
      hints: [
        "No se auto-copian los códigos al siguiente paso: cópialos tú mismo.",
        "verification_uri apunta a la ruta /device/ de esta misma app.",
        "Continúa al Paso 3 para abrir /device e ingresar el user_code.",
      ],
    },
    {
      num: 3, title: "3. Abrir /device (Vincular dispositivo)", dir: "req", arrow: "User → /device", method: "POST /device",
      done: Boolean(st.deviceVerifyDone), unlocked: Boolean(st.deviceCodeDone),
      renderAction: () => `<a class="btn btn-primary btn-sm" href="${escapeHtml(appUrl("device"))}" target="_blank" rel="noopener">Abrir /device en nueva pestaña ↗</a>`,
      postman: { method: "POST", url: "http://127.0.0.1:8000/device", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: { user_code: "{{user_code}}", username: "{{username}}", password: "{{password_hash}}", action: "approve" } },
      hints: [
        "Escribe manualmente el user_code (formato XXXX-XXXX) en /device.",
        "Autentícate con tu username (antes de @) y tu hash SHA-256.",
        "Pulsa Autorizar (o Denegar si quieres probar el error access_denied en el polling).",
      ],
    },
    {
      num: 4, title: "4. Poll for Token (POST /token)", dir: "req", arrow: "Client → Auth Server", method: "POST /token",
      done: Boolean(st.tokenDone), unlocked: Boolean(st.deviceCodeDone),
      renderAction: () => `<a class="btn btn-primary btn-sm" href="${escapeHtml(appUrl("token"))}">Ir a Polling (POST /token)</a>`,
      postman: { method: "POST", url: "http://127.0.0.1:8000/token", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: { grant_type: "urn:ietf:params:oauth:grant-type:device_code", client_id: "lab-device-client", device_code: "{{device_code}}" } },
      hints: [
        "Selecciona grant_type='urn:ietf:params:oauth:grant-type:device_code', client_id='lab-device-client' y pega device_code.",
        "Si haces polling antes de aprobar verás 400 authorization_pending; si consultas en <5s verás 400 slow_down.",
        "Tras autorizar en /device y respetar interval (5s), recibirás 200 OK.",
      ],
    },
    {
      num: 5, title: "5. Access Token (+ refresh_token)", dir: "res", arrow: "Auth Server → Client", method: "200 OK",
      done: Boolean(st.tokenDone), unlocked: Boolean(st.tokenDone),
      renderAction: () => `<p class="muted text-xs" style="margin-top:0">Copia el <code>access_token</code> devuelto por <code>POST /token</code> para usarlo en el Resource Server.</p><a class="btn btn-secondary btn-sm" href="${escapeHtml(appUrl("token"))}">Volver a POST /token</a>`,
      postman: { note: "La respuesta incluye access_token, token_type: Bearer, expires_in, scope y refresh_token" },
      hints: [
        "Verifica que token_type sea 'Bearer' y que incluya refresh_token.",
        "Puedes inspeccionar el JWT en Herramientas → Decodificador JWT.",
        "Continúa al Paso 6 para consumir la API.",
      ],
    },
    {
      num: 6, title: "6. Consumir API (/api/profile y /products)", dir: "req", arrow: "Client → Resource Server", method: "GET /api/*",
      done: Boolean(st.apiDone), unlocked: Boolean(st.tokenDone),
      renderAction: () => `<a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/profile"))}">GET /api/profile</a> <a class="btn btn-green btn-sm" href="${escapeHtml(appUrl("api/products"))}">GET /api/products</a>`,
      postman: { method: "GET", url: "http://127.0.0.1:8001/api/profile", headers: { Authorization: "Bearer {{access_token}}" } },
      hints: [
        "Escribe literalmente 'Bearer ' seguido de tu access_token en el header Authorization.",
        "Sin 'Bearer ' o con token inválido devuelve 401; sin el scope requerido devuelve 403.",
        "Prueba ambos endpoints: /api/profile y /api/products.",
      ],
    },
  ];
}

window.validateLab5Credentials = function () {
  const u = (document.getElementById("ropc-ch-user")?.value || "").trim();
  const p = (document.getElementById("ropc-ch-pass")?.value || "").trim();
  const fb = document.getElementById("ropc-ch-fb");
  if (!u || !p) {
    fb.innerHTML = `<div class="modal-alert modal-alert-err">Ingresa tanto <code>username</code> como <code>password</code>.</div>`;
    return;
  }
  appState.labs.lab5.credsDone = true;
  appState.labs.lab5.selectedStep = 2;
  saveLabState();
  renderLabDetail();
};

window.generateLab2PkceOptional = async function () {
  const v = generateCodeVerifier(64);
  const c = await computeS256Challenge(v);
  const verEl = document.getElementById("ch-pkce-ver");
  const chalEl = document.getElementById("ch-pkce-chal");
  if (verEl) verEl.value = v;
  if (chalEl) chalEl.value = c;
};

window.validateLab2Pkce = async function () {
  const ver = (document.getElementById("ch-pkce-ver")?.value || "").trim();
  const chal = (document.getElementById("ch-pkce-chal")?.value || "").trim();
  const fb = document.getElementById("pkce-ch-fb");
  if (!/^[A-Za-z0-9\-._~]{43,128}$/.test(ver)) {
    fb.innerHTML = `<div class="modal-alert modal-alert-err"><code>invalid_pkce</code>: code_verifier debe tener 43–128 caracteres URI no reservados ([A-Za-z0-9-._~]).</div>`;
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
  if (labId === "lab4") {
    if (rt !== "token") {
      fb.innerHTML = `<div class="modal-alert modal-alert-err"><code>invalid_request</code>: En Implicit Flow, response_type debe ser 'token'.</div>`;
      return;
    }
    if (cid !== "lab-implicit-client") {
      fb.innerHTML = `<div class="modal-alert modal-alert-err"><code>unauthorized_client</code>: client_id no corresponde al escenario Implicit ('lab-implicit-client').</div>`;
      return;
    }
  } else if (rt !== "code") {
    fb.innerHTML = `<div class="modal-alert modal-alert-err"><code>invalid_request</code>: response_type debe ser 'code'.</div>`;
    return;
  }
  if (labId === "lab1" && cid !== "lab-web-client") {
    fb.innerHTML = `<div class="modal-alert modal-alert-err"><code>unauthorized_client</code>: client_id no corresponde a Authorization Code ('lab-web-client').</div>`;
    return;
  }
  if (labId === "lab2") {
    if (cid !== "lab-pkce-client") {
      fb.innerHTML = `<div class="modal-alert modal-alert-err"><code>invalid_request</code>: client_id debe ser 'lab-pkce-client'.</div>`;
      return;
    }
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
  const st = appState.labs[labId];
  const steps = getLabSteps(labId);
  const selected = steps.find((s) => s.num === st.selectedStep);
  const firstPending = steps.find((s) => s.unlocked && !s.done);
  if (firstPending && (!selected || selected.done)) {
    st.selectedStep = firstPending.num;
  }
  saveLabState();
  routeApp();
  if (!hasSeenMission(labId)) {
    openMissionModal(labId);
  }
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

window.toggleLabHintsDrawer = function () {
  appState.labHintsOpen = !appState.labHintsOpen;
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
  const pmStr = JSON.stringify(currentStep.postman, null, 2);

  const pendingStep = steps.find((s) => s.unlocked && !s.done);
  const goalText = currentStep.goal || `Completa este paso (${currentStep.title}) para avanzar en el flujo.`;
  const statusSuffix =
    currentStep.done && pendingStep
      ? ` <span class="badge badge-blue" style="margin-left:0.35rem">Completado · Siguiente pendiente: Paso ${pendingStep.num} (${escapeHtml(pendingStep.title)})</span>`
      : "";
  const builderEp = mapLabStepToBuilderEp(labId, currentStep.num);
  const stepBanner = `
    <div class="step-goal-banner">
      <p class="step-goal-text"><strong>Paso ${currentStep.num} · ${escapeHtml(currentStep.title)}:</strong> ${escapeHtml(goalText)}${statusSuffix}</p>
      <div class="step-goal-actions">
        <button class="btn btn-secondary btn-sm" type="button" data-action="open-builder" data-lab-id="${labId}" data-builder-ep="${builderEp}">Abrir en Constructor</button>
        <button class="btn btn-secondary btn-sm" type="button" data-action="open-guide" data-lab-id="${labId}">Ver guía</button>
      </div>
    </div>`;

  const mainPanel = currentStep.unlocked
    ? `${stepBanner}${currentStep.renderAction()}`
    : `${stepBanner}<div class="modal-alert modal-alert-err">🔒 Paso bloqueado. Resuelve primero el paso anterior para desbloquearlo.</div>`;

  let hintsContent = "";
  if (appState.labHintsOpen) {
    let stepHintOut = "";
    if (sHintLvl === 1) stepHintOut = `<div class="hint-panel">${escapeHtml(currentStep.hints[0])}</div>`;
    else if (sHintLvl === 2) stepHintOut = `<div class="hint-panel">${escapeHtml(currentStep.hints[1] || currentStep.hints[0])}</div>`;
    else if (sHintLvl === 3) {
      stepHintOut = `
        <div class="hint-panel" style="margin-bottom:0.75rem">${escapeHtml(currentStep.hints[2] || currentStep.hints[currentStep.hints.length - 1])}</div>
        <div class="field-head"><span class="sub-label" style="margin:0">Equivalente Postman (backend_local/)</span><button class="btn-copy" type="button" onclick='copyText(${JSON.stringify(pmStr)}, this)'>Copiar</button></div>
        <pre>${escapeHtml(pmStr)}</pre>`;
    }

    hintsContent = `
      <div class="hints-drawer">
        <div class="inline-row">
          <button class="btn btn-secondary btn-sm" type="button" onclick="setLabStepHint('${labId}', ${currentStep.num}, 1)">Pista 1</button>
          <button class="btn btn-secondary btn-sm" type="button" onclick="setLabStepHint('${labId}', ${currentStep.num}, 2)">Pista 2</button>
          <button class="btn btn-secondary btn-sm" type="button" onclick="setLabStepHint('${labId}', ${currentStep.num}, 3)">Ver solución / Postman</button>
        </div>
        ${stepHintOut}
        <div class="two-col-equal" style="margin-top:1rem">
          <div>
            <h4 class="sub-label">Seguridad</h4>
            <ul class="clean-list">${def.securityNotes.map((n) => `<li>${escapeHtml(n)}</li>`).join("")}</ul>
          </div>
          <div>
            <h4 class="sub-label">Qué no olvidar en la prueba</h4>
            <ol class="clean-list">${def.examKeyPoints.map((k) => `<li>${escapeHtml(k)}</li>`).join("")}</ol>
          </div>
        </div>
      </div>`;
  }

  container.innerHTML = `
    <div class="lab-detail-header">
      <div class="lab-detail-title">
        <button class="btn btn-secondary btn-sm" type="button" data-action="back-to-labs">← Volver a Labs</button>
        <h2>${escapeHtml(def.title)}</h2>
        <span class="badge ${def.badge.cls}">${escapeHtml(def.badge.text)}</span>
      </div>
      <div class="lab-header-actions">
        <button class="btn btn-secondary btn-sm btn-icon-text" type="button" data-action="open-instructions" data-lab-id="${labId}">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/></svg>
          Instrucciones
        </button>
        <button class="btn btn-secondary btn-sm btn-icon-text" type="button" data-action="open-guide" data-lab-id="${labId}">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/></svg>
          Guía
        </button>
        <button class="btn btn-secondary btn-sm btn-icon-text" type="button" data-action="toggle-hints">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 18h6"/><path d="M10 22h4"/><path d="M15.09 14c.18-.98.65-1.74 1.41-2.5A4.65 4.65 0 0 0 18 8 6 6 0 0 0 6 8c0 1 .23 2.23 1.5 3.5A4.61 4.61 0 0 1 8.91 14"/></svg>
          ${appState.labHintsOpen ? "Ocultar Pistas" : "Pistas"}
        </button>
        <button class="btn btn-secondary btn-sm" type="button" data-action="reset-lab" data-lab-id="${labId}">Reiniciar</button>
      </div>
    </div>

    <div class="lab-columns">
      <section class="card">
        <div class="actors-strip">${def.actors.map((a) => `<span class="badge">${escapeHtml(a)}</span>`).join("")}</div>
        <div class="step-list">${stepsListHtml}</div>
      </section>

      <section class="card">
        ${mainPanel}
      </section>
    </div>

    ${hintsContent}
  `;
}

window.setLabStepHint = function (labId, stepNum, lvl) {
  appState.stepHints[`${labId}-${stepNum}`] = lvl;
  renderLabDetail();
};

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
  const prefix = document.getElementById("tool-sha-prefix")?.value || "DEVSECGR2SW";
  const email = document.getElementById("tool-sha-email")?.value || "";
  const codigo = document.getElementById("tool-sha-codigo")?.value || "";
  const out = document.getElementById("tool-sha-output");
  if (out) out.value = await computeSha256Hex(`${prefix}${email}${codigo}`);
}

async function updateFreeShaTool() {
  const txt = document.getElementById("tool-sha-free-in")?.value ?? "";
  const out = document.getElementById("tool-sha-free-out");
  if (out) out.value = txt ? await computeSha256Hex(txt) : "";
  const sample = txt || "TEXTO";
  const escSh = sample.replace(/'/g, "'\\''");
  const escPs = sample.replace(/'/g, "''");
  const escPy = sample.replace(/\\/g, "\\\\").replace(/'/g, "\\'");
  const lEl = document.getElementById("sha-cmd-linux");
  const wEl = document.getElementById("sha-cmd-win");
  const pEl = document.getElementById("sha-cmd-py");
  if (lEl) lEl.textContent = `printf '%s' '${escSh}' | sha256sum`;
  if (wEl) wEl.textContent = `$s='${escPs}'; [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($s))).Replace('-','').ToLower()`;
  if (pEl) pEl.textContent = `python -c "import hashlib; print(hashlib.sha256('${escPy}'.encode()).hexdigest())"`;
}

function updateB64Tool() {
  const mode = document.getElementById("b64-mode")?.value || "b64url-enc";
  const input = document.getElementById("b64-in")?.value || "";
  const outEl = document.getElementById("b64-out");
  if (!outEl) return;
  if (!input) { outEl.value = ""; return; }
  try {
    if (mode === "b64url-enc") {
      const bytes = new TextEncoder().encode(input);
      outEl.value = base64UrlEncode(bytes);
    } else if (mode === "b64-enc") {
      outEl.value = btoa(unescape(encodeURIComponent(input)));
    } else {
      let norm = input.trim();
      if (mode === "b64url-dec") {
        norm = norm.replace(/-/g, "+").replace(/_/g, "/");
        while (norm.length % 4) norm += "=";
      }
      outEl.value = decodeURIComponent(escape(atob(norm)));
    }
  } catch {
    outEl.value = "Error: entrada Base64/Base64URL inválida";
  }
}

function updateUrlEncTool() {
  const mode = document.getElementById("urlenc-mode")?.value || "enc";
  const input = document.getElementById("urlenc-in")?.value || "";
  const outEl = document.getElementById("urlenc-out");
  if (!outEl) return;
  if (!input) { outEl.value = ""; return; }
  try {
    outEl.value = mode === "enc" ? encodeURIComponent(input) : decodeURIComponent(input.replace(/\+/g, " "));
  } catch {
    outEl.value = "Error: secuencia URL inválida";
  }
}

function updateBasicAuthTool() {
  const cid = document.getElementById("basic-cid")?.value || "";
  const csec = document.getElementById("basic-csec")?.value || "";
  const outEl = document.getElementById("basic-out");
  if (!outEl) return;
  if (!cid && !csec) { outEl.value = ""; return; }
  const b64 = btoa(unescape(encodeURIComponent(`${cid}:${csec}`)));
  outEl.value = `Authorization: Basic ${b64}`;
}

let jwtCountdownTimer = null;
function formatDurationSec(totalSec) {
  const abs = Math.abs(Math.floor(totalSec));
  const m = Math.floor(abs / 60);
  const s = abs % 60;
  return m > 0 ? `${m} min ${s} s` : `${s} s`;
}

function updateJwtTool() {
  const token = (document.getElementById("tool-jwt-input")?.value || "").trim();
  const statusEl = document.getElementById("jwt-status-badge");
  const typeEl = document.getElementById("jwt-type-val");
  const cidEl = document.getElementById("jwt-cid-val");
  const iatEl = document.getElementById("jwt-iat-val");
  const expEl = document.getElementById("jwt-exp-val");
  const chipsEl = document.getElementById("jwt-scope-chips");
  const hdrOut = document.getElementById("jwt-header-out");
  const payOut = document.getElementById("jwt-payload-out");
  if (!statusEl || !hdrOut || !payOut) return;

  if (jwtCountdownTimer) { clearInterval(jwtCountdownTimer); jwtCountdownTimer = null; }

  if (!token) {
    statusEl.className = "badge";
    statusEl.textContent = "Esperando token";
    if (typeEl) typeEl.textContent = "—";
    if (cidEl) cidEl.textContent = "—";
    if (iatEl) iatEl.textContent = "—";
    if (expEl) expEl.textContent = "—";
    if (chipsEl) chipsEl.innerHTML = `<span class="badge">scope: —</span>`;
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

    if (typeEl) typeEl.textContent = payload.token_type || payload.type || header.typ || "access";
    if (cidEl) cidEl.textContent = payload.client_id || payload.azp || payload.aud || "—";
    if (iatEl) iatEl.textContent = typeof payload.iat === "number" ? new Date(payload.iat * 1000).toLocaleString("es-EC") : "—";
    if (expEl) expEl.textContent = typeof payload.exp === "number" ? new Date(payload.exp * 1000).toLocaleString("es-EC") : "—";

    if (chipsEl) {
      const rawScope = String(payload.scope || "").trim();
      if (!rawScope) {
        chipsEl.innerHTML = `<span class="badge">(sin scope)</span>`;
      } else {
        chipsEl.innerHTML = rawScope.split(/\s+/).map((s) => `<code class="guide-field-chip">${escapeHtml(s)}</code>`).join("");
      }
    }

    const updateStatus = () => {
      const now = Math.floor(Date.now() / 1000);
      if (typeof payload.exp === "number") {
        const diff = payload.exp - now;
        if (diff <= 0) {
          statusEl.className = "badge badge-red";
          statusEl.textContent = `Expirado hace ${formatDurationSec(diff)}`;
        } else {
          statusEl.className = "badge badge-green";
          statusEl.textContent = `Vigente: quedan ${formatDurationSec(diff)}`;
        }
      } else {
        statusEl.className = "badge";
        statusEl.textContent = "Sin exp";
      }
    };
    updateStatus();
    if (typeof payload.exp === "number") {
      jwtCountdownTimer = setInterval(updateStatus, 1000);
    }
  } catch (err) {
    statusEl.className = "badge badge-red";
    statusEl.textContent = `JWT inválido (${err.message})`;
  }
}

function renderPkceCli(os = "linux") {
  const out = document.getElementById("pkce-cli-out");
  if (!out) return;
  if (os === "win") {
    out.textContent = `$bytes = New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$verifier = ([Convert]::ToBase64String($bytes) -replace '\\+','-' -replace '/','_' -replace '=','')
$hash = [Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::ASCII.GetBytes($verifier))
$challenge = ([Convert]::ToBase64String($hash) -replace '\\+','-' -replace '/','_' -replace '=','')
"code_verifier=$verifier"
"code_challenge=$challenge"`;
  } else {
    out.textContent = `python3 -c 'import secrets,hashlib,base64
v=base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
c=base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).decode().rstrip("=")
print("code_verifier="+v); print("code_challenge="+c)'`;
  }
}

const DL_STORE = {};
let DL_SEQ = 0;

function downloadScriptFile(filename, content, btnEl = null, crlf = false) {
  const normalized = crlf
    ? String(content).replace(/\r\n/g, "\n").replace(/\n/g, "\r\n")
    : String(content).replace(/\r\n/g, "\n");
  const blob = new Blob([normalized], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  if (btnEl) {
    const prev = btnEl.textContent;
    btnEl.textContent = "Descargado ✓";
    setTimeout(() => {
      btnEl.textContent = prev;
    }, 1500);
  }
}

function registerDownload(filename, content, crlf = false) {
  const id = `dl${++DL_SEQ}`;
  DL_STORE[id] = { filename, content, crlf };
  return `data-action="download-store" data-dl-id="${id}"`;
}

function getPkceScript(ext = "sh") {
  if (ext === "ps1") {
    return `$bytes = New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$verifier = ([Convert]::ToBase64String($bytes) -replace '\\+','-' -replace '/','_' -replace '=','')
$hash = [Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::ASCII.GetBytes($verifier))
$challenge = ([Convert]::ToBase64String($hash) -replace '\\+','-' -replace '/','_' -replace '=','')
$stateBytes = New-Object byte[] 16
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($stateBytes)
$state = ([Convert]::ToBase64String($stateBytes) -replace '\\+','-' -replace '/','_' -replace '=','')
Write-Host "code_verifier=$verifier"
Write-Host "code_challenge=$challenge"
Write-Host "state=$state"
`;
  }
  if (ext === "py") {
    return `#!/usr/bin/env python3
import secrets, hashlib, base64

verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
state = base64.urlsafe_b64encode(secrets.token_bytes(16)).decode().rstrip("=")
print("code_verifier=" + verifier)
print("code_challenge=" + challenge)
print("state=" + state)
`;
  }
  return `#!/usr/bin/env bash
set -euo pipefail
python3 - <<'EOF'
import secrets, hashlib, base64
verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
state = base64.urlsafe_b64encode(secrets.token_bytes(16)).decode().rstrip("=")
print("code_verifier=" + verifier)
print("code_challenge=" + challenge)
print("state=" + state)
EOF
`;
}

function getShaScript(ext = "sh") {
  if (ext === "ps1") {
    return `$email = Read-Host "Correo institucional"
$codigo = Read-Host "Codigo unico"
$raw = "DEVSECGR2SW$email$codigo"
$hash = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($raw))).Replace('-','').ToLower()
Write-Host "SHA-256: $hash"
`;
  }
  if (ext === "py") {
    return `#!/usr/bin/env python3
import hashlib

email = input("Correo institucional: ").strip()
codigo = input("Codigo unico: ").strip()
raw = f"DEVSECGR2SW{email}{codigo}".encode("utf-8")
print("SHA-256:", hashlib.sha256(raw).hexdigest())
`;
  }
  return `#!/usr/bin/env bash
read -r -p "Correo institucional: " EMAIL
read -r -s -p "Codigo unico: " CODIGO
echo ""
printf '%s' "DEVSECGR2SW\${EMAIL}\${CODIGO}" | sha256sum | awk '{print $1}'
`;
}

function getBackendStartScript(ext = "sh") {
  if (ext === "ps1") {
    return `$ErrorActionPreference = "Stop"
Set-Location backend_local
if (!(Test-Path .venv)) { python -m venv .venv }
& .\\.venv\\Scripts\\Activate.ps1
pip install -r requirements.txt
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$PWD'; .\\.venv\\Scripts\\Activate.ps1; uvicorn auth_server:app --host 127.0.0.1 --port 8000 --reload"
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$PWD'; .\\.venv\\Scripts\\Activate.ps1; uvicorn resource_server:app --host 127.0.0.1 --port 8001 --reload"
`;
  }
  return `#!/usr/bin/env bash
set -euo pipefail
cd backend_local
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn auth_server:app --host 127.0.0.1 --port 8000 --reload &
uvicorn resource_server:app --host 127.0.0.1 --port 8001 --reload &
wait
`;
}

function getScriptEnvUrls() {
  const isCustom = builderState.env === "custom";
  const authBase = isCustom ? (cleanBaseUrl(builderState.customAuth) || "http://172.29.81.80:8000") : "http://127.0.0.1:8000";
  const resBase = isCustom ? (cleanBaseUrl(builderState.customRes) || "http://172.29.81.80:8001") : "http://127.0.0.1:8001";
  const redir = isCustom ? ((builderState.customRedir || "").trim() || `${authBase}/callback`) : "http://127.0.0.1:8000/callback";
  return { authBase, resBase, redir };
}

function compareJwtTokens() {
  const aRaw = (document.getElementById("jwt-cmp-a")?.value || "").trim();
  const bRaw = (document.getElementById("jwt-cmp-b")?.value || "").trim();
  const out = document.getElementById("jwt-cmp-out");
  if (!out) return;
  if (!aRaw || !bRaw) {
    out.innerHTML = '<span class="badge">Pega ambos JWT para comparar</span>';
    return;
  }
  try {
    const pA = decodeJwtPart(aRaw.split(".")[1]);
    const pB = decodeJwtPart(bRaw.split(".")[1]);
    const fields = ["jti", "sub", "client_id", "scope", "iat", "exp", "token_type"];
    const rows = fields.map((f) => {
      const vA = pA[f] !== undefined ? String(pA[f]) : "—";
      const vB = pB[f] !== undefined ? String(pB[f]) : "—";
      const changed = vA !== vB;
      return `<tr><td><code>${f}</code></td><td class="val-cell">${escapeHtml(vA)}</td><td class="val-cell">${escapeHtml(vB)}</td><td><span class="badge ${changed ? "badge-green" : "badge-blue"}">${changed ? "Cambió ✓" : "Igual"}</span></td></tr>`;
    }).join("");
    out.innerHTML = `<div style="overflow-x:auto"><table class="data-table"><thead><tr><th>Campo</th><th>JWT #1</th><th>JWT #2</th><th>Estado</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  } catch (err) {
    out.innerHTML = `<div class="modal-alert modal-alert-err">No se pudieron decodificar ambos JWT: ${escapeHtml(err.message)}</div>`;
  }
}

function parseCallbackUrl() {
  const raw = (document.getElementById("cb-parse-in")?.value || "").trim();
  const out = document.getElementById("cb-parse-out");
  if (!out) return;
  if (!raw) {
    out.innerHTML = '<span class="muted text-xs">Esperando URL de callback...</span>';
    return;
  }
  try {
    const u = raw.startsWith("http") ? new URL(raw) : new URL(raw, window.location.origin);
    const qParams = Array.from(u.searchParams.entries()).map(([k, v]) => ({ src: "Query (?)", k, v }));
    const fRaw = (u.hash || "").replace(/^#/, "");
    const fParams = fRaw ? Array.from(new URLSearchParams(fRaw).entries()).map(([k, v]) => ({ src: "Fragmento (#)", k, v })) : [];
    const all = [...qParams, ...fParams];
    if (!all.length) {
      out.innerHTML = '<span class="badge badge-amber">No se detectaron parámetros en ?query ni en #fragmento</span>';
      return;
    }
    const rows = all.map((p) => `
      <tr>
        <td><span class="badge ${p.src.startsWith("Frag") ? "badge-red" : "badge-blue"}">${p.src}</span></td>
        <td><code>${escapeHtml(p.k)}</code></td>
        <td class="val-cell">${escapeHtml(p.v)}</td>
        <td><button class="btn-copy" type="button" ${registerCopy(p.v)}>Copiar</button></td>
      </tr>`).join("");
    out.innerHTML = `<div style="overflow-x:auto"><table class="data-table"><thead><tr><th>Origen</th><th>Parámetro</th><th>Valor</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`;
  } catch (err) {
    out.innerHTML = `<div class="modal-alert modal-alert-err">URL inválida: ${escapeHtml(err.message)}</div>`;
  }
}

function renderAutoTestScript(flow = "pkce", lang = "py") {
  const out = document.getElementById("auto-script-out");
  if (!out) return;
  const { authBase, resBase, redir } = getScriptEnvUrls();
  const stu = getStudent();
  const u = stu.username || "USUARIO";
  const p = stu.passwordHash || "SHA256_PASSWORD";
  if (lang === "py" || lang === "python") {
    if (flow === "m2m") {
      out.textContent = `#!/usr/bin/env python3
import requests

tok = requests.post("${authBase}/token", data={
    "grant_type": "client_credentials",
    "client_id": "lab-m2m-client",
    "client_secret": "lab-m2m-secret",
    "scope": "products:read",
}).json()
print("Token:", tok)
r = requests.get("${resBase}/api/products", headers={"Authorization": f"Bearer {tok['access_token']}"})
print("Products:", r.status_code, r.json())`;
    } else if (flow === "ropc") {
      out.textContent = `#!/usr/bin/env python3
import requests

tok = requests.post("${authBase}/token", data={
    "grant_type": "password",
    "client_id": "lab-ropc-client",
    "username": "${u}",
    "password": "${p}",
    "scope": "profile:read products:read",
}).json()
print("Token:", tok)
r = requests.get("${resBase}/api/profile", headers={"Authorization": f"Bearer {tok['access_token']}"})
print("Profile:", r.status_code, r.json())`;
    } else if (flow === "device") {
      out.textContent = `#!/usr/bin/env python3
import time, requests

dc = requests.post("${authBase}/device/code", data={"client_id": "lab-device-client", "scope": "profile:read products:read"}).json()
print("Abre ${authBase}/device e ingresa user_code:", dc["user_code"])
while True:
    time.sleep(dc.get("interval", 5))
    r = requests.post("${authBase}/token", data={
        "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
        "client_id": "lab-device-client",
        "device_code": dc["device_code"],
    })
    if r.status_code == 200:
        tok = r.json()
        print("Access Token:", tok["access_token"][:30], "...")
        print(requests.get("${resBase}/api/profile", headers={"Authorization": f"Bearer {tok['access_token']}"}).json())
        break
    print("Estado:", r.json())`;
    } else if (flow === "authcode") {
      out.textContent = `#!/usr/bin/env python3
import requests

# 1) Abre en el navegador: ${authBase}/authorize?response_type=code&client_id=lab-web-client&redirect_uri=${encodeURIComponent(redir)}&scope=profile:read%20products:read&state=st1
code = input("Pega el code de /callback: ").strip()
tok = requests.post("${authBase}/token", data={
    "grant_type": "authorization_code",
    "client_id": "lab-web-client",
    "client_secret": "lab-web-secret",
    "code": code,
    "redirect_uri": "${redir}",
}).json()
print("Profile:", requests.get("${resBase}/api/profile", headers={"Authorization": f"Bearer {tok['access_token']}"}).json())`;
    } else {
      out.textContent = `#!/usr/bin/env python3
import secrets, hashlib, base64, urllib.parse, requests

verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
qs = urllib.parse.urlencode({
    "response_type": "code", "client_id": "lab-pkce-client",
    "redirect_uri": "${redir}", "scope": "profile:read products:read",
    "state": "st123", "code_challenge": challenge, "code_challenge_method": "S256",
})
print("1) Abre en navegador:\\n${authBase}/authorize?" + qs)
code = input("2) Pega el code de /callback: ").strip()
tok = requests.post("${authBase}/token", data={
    "grant_type": "authorization_code", "client_id": "lab-pkce-client",
    "code": code, "redirect_uri": "${redir}", "code_verifier": verifier,
}).json()
print("3) Profile:", requests.get("${resBase}/api/profile", headers={"Authorization": f"Bearer {tok['access_token']}"}).json())
ref = requests.post("${authBase}/refresh", json={"refresh_token": tok["refresh_token"]}).json()
print("4) Refresh OK:", list(ref.keys()))`;
    }
  } else if (lang === "sh" || lang === "bash") {
    if (flow === "m2m") {
      out.textContent = `#!/usr/bin/env bash
TOKEN=$(curl -s -X POST "${authBase}/token" -d "grant_type=client_credentials" -d "client_id=lab-m2m-client" -d "client_secret=lab-m2m-secret" -d "scope=products:read" | python3 -c "import sys,json;print(json.load(sys.stdin)['access_token'])")
curl -s "${resBase}/api/products" -H "Authorization: Bearer $TOKEN"`;
    } else if (flow === "ropc") {
      out.textContent = `#!/usr/bin/env bash
curl -s -X POST "${authBase}/token" \\
  -d "grant_type=password" -d "client_id=lab-ropc-client" \\
  -d "username=${u}" -d "password=${p}" -d "scope=profile:read products:read"`;
    } else if (flow === "device") {
      out.textContent = `#!/usr/bin/env bash
RESP=$(curl -s -X POST "${authBase}/device/code" -d "client_id=lab-device-client" -d "scope=profile:read products:read")
echo "$RESP"
read -p "Aprueba user_code en ${authBase}/device y presiona Enter..."
DEVCODE=$(echo "$RESP" | python3 -c "import sys,json;print(json.load(sys.stdin)['device_code'])")
curl -s -X POST "${authBase}/token" -d "grant_type=urn:ietf:params:oauth:grant-type:device_code" -d "client_id=lab-device-client" -d "device_code=$DEVCODE"`;
    } else {
      out.textContent = `#!/usr/bin/env bash
# Abre ${authBase}/authorize en el navegador, inicia sesión (${u}) y copia el code:
read -p "code: " CODE
${flow === "pkce" ? 'read -p "code_verifier: " VERIFIER\n' : ""}curl -s -X POST "${authBase}/token" \\
  -d "grant_type=authorization_code" \\
  -d "client_id=${flow === "pkce" ? "lab-pkce-client" : "lab-web-client"}" \\
  ${flow === "pkce" ? '-d "code_verifier=$VERIFIER"' : '-d "client_secret=lab-web-secret"'} \\
  -d "code=$CODE" -d "redirect_uri=${redir}"`;
    }
  } else {
    if (flow === "m2m") {
      out.textContent = `$tok = Invoke-RestMethod -Method Post -Uri "${authBase}/token" -Body @{
  grant_type="client_credentials"; client_id="lab-m2m-client"; client_secret="lab-m2m-secret"; scope="products:read"
}
Invoke-RestMethod -Uri "${resBase}/api/products" -Headers @{ Authorization = "Bearer $($tok.access_token)" }`;
    } else if (flow === "ropc") {
      out.textContent = `$tok = Invoke-RestMethod -Method Post -Uri "${authBase}/token" -Body @{
  grant_type="password"; client_id="lab-ropc-client"; username="${u}"; password="${p}"; scope="profile:read products:read"
}
Invoke-RestMethod -Uri "${resBase}/api/profile" -Headers @{ Authorization = "Bearer $($tok.access_token)" }`;
    } else if (flow === "device") {
      out.textContent = `$dc = Invoke-RestMethod -Method Post -Uri "${authBase}/device/code" -Body @{ client_id="lab-device-client"; scope="profile:read products:read" }
Write-Host "Abre ${authBase}/device e ingresa: $($dc.user_code)"
Read-Host "Presiona Enter tras aprobar"
$tok = Invoke-RestMethod -Method Post -Uri "${authBase}/token" -Body @{
  grant_type="urn:ietf:params:oauth:grant-type:device_code"; client_id="lab-device-client"; device_code=$dc.device_code
}
$tok`;
    } else {
      out.textContent = `$code = Read-Host "Pega el code de /callback"
${flow === "pkce" ? '$verifier = Read-Host "Pega code_verifier"\n' : ""}$tok = Invoke-RestMethod -Method Post -Uri "${authBase}/token" -Body @{
  grant_type="authorization_code"; client_id="${flow === "pkce" ? "lab-pkce-client" : "lab-web-client"}"; ${flow === "pkce" ? "code_verifier=$verifier" : 'client_secret="lab-web-secret"'}; code=$code; redirect_uri="${redir}"
}
Invoke-RestMethod -Uri "${resBase}/api/profile" -Headers @{ Authorization = "Bearer $($tok.access_token)" }`;
    }
  }
}

const OAUTH_ERROR_DICT = [
  ["invalid_grant", "El authorization code ya fue usado, expiró, el code_verifier no abre el code_challenge, o el refresh_token es inválido/rotado.", "Genera un nuevo code en /authorize (son de 1 solo uso) y verifica que code_verifier y redirect_uri coincidan exactamente."],
  ["invalid_client", "client_id o client_secret incorrectos o faltantes en flujo confidencial/M2M.", "Revisa client_id y client_secret (o Basic Auth) según el cliente del laboratorio."],
  ["invalid_scope", "Se pidió un scope no permitido para ese cliente (ej. profile:read en lab-m2m-client).", "Usa únicamente los scopes permitidos para el cliente (ej. products:read en M2M)."],
  ["unauthorized_client", "El client_id no está autorizado para ese response_type o grant_type.", "Usa el client_id correcto de cada flujo (ej. lab-pkce-client para PKCE, lab-implicit-client para Implicit)."],
  ["redirect_uri_mismatch", "La redirect_uri enviada en /token no coincide carácter por carácter con la usada en /authorize.", "Verifica http vs https, puerto y la barra '/' final (ej. /callback vs /callback/)."],
  ["authorization_pending", "En Device Code, estás haciendo polling en POST /token antes de que el usuario apruebe en /device.", "Abre /device, ingresa el user_code, autentícate y pulsa Autorizar antes de repetir el polling."],
  ["slow_down", "Hiciste polling en POST /token más rápido que el interval (5 s) indicado por el servidor.", "Espera al menos los segundos de interval antes de volver a enviar POST /token."],
  ["access_denied", "El usuario rechazó/denegó la solicitud en /authorize o en /device.", "Vuelve a iniciar el flujo y selecciona Autorizar."],
  ["expired_token", "El device_code o refresh_token superó su tiempo de vida.", "Solicita un nuevo device_code en POST /device/code o vuelve a autenticar."],
  ["401 Unauthorized", "Falta el header Authorization: Bearer <token>, está mal formado ('Bearer Bearer ...'), expiró o la firma es inválida.", "Envía Authorization: Bearer eyJ... con un access_token vigente (no refresh_token)."],
  ["403 Forbidden", "El access_token es válido, pero no incluye el scope requerido por el endpoint.", "Solicita el scope necesario (ej. profile:read para /api/profile) y obtén un nuevo token."],
];

function renderErrorDict(filter = "") {
  const tbody = document.getElementById("dbg-err-tbody");
  if (!tbody) return;
  const q = filter.trim().toLowerCase();
  const rows = OAUTH_ERROR_DICT.filter(
    ([err, cause, fix]) => !q || err.toLowerCase().includes(q) || cause.toLowerCase().includes(q) || fix.toLowerCase().includes(q)
  );
  tbody.innerHTML = rows.length
    ? rows
        .map(
          ([err, cause, fix]) =>
            `<tr><td><span class="badge badge-red">${escapeHtml(err)}</span></td><td>${escapeHtml(cause)}</td><td>${escapeHtml(fix)}</td></tr>`
        )
        .join("")
    : `<tr><td colspan="3" class="muted">Sin coincidencias para "${escapeHtml(filter)}".</td></tr>`;
}

function updateRedirectComparator() {
  const a = document.getElementById("dbg-redir-a")?.value || "";
  const b = document.getElementById("dbg-redir-b")?.value || "";
  const out = document.getElementById("dbg-redir-result");
  if (!out) return;
  if (!a && !b) {
    out.innerHTML = 'Ingresa ambas URLs para detectar diferencias exactas (ej. <code>/</code> final, <code>http</code> vs <code>https</code>, <code>www.</code>).';
    return;
  }
  if (a === b) {
    out.innerHTML = '<span class="badge badge-green">Coincidencia exacta (carácter por carácter)</span>';
    return;
  }
  let idx = 0;
  while (idx < a.length && idx < b.length && a[idx] === b[idx]) idx++;
  const mark = (str) => {
    const ok = escapeHtml(str.slice(0, idx));
    const diff = escapeHtml(str.slice(idx)) || "∅ (fin)";
    return `<code>${ok}<span class="diff-bad">${diff}</span></code>`;
  };
  out.innerHTML = `
    <span class="badge badge-red">Difieren en la posición ${idx + 1}</span>
    <div style="margin-top:0.35rem;font-size:0.8rem">
      <div><strong>/authorize:</strong> ${mark(a)}</div>
      <div><strong>/token:</strong> ${mark(b)}</div>
    </div>`;
}

function updateScopeValidator() {
  const raw = document.getElementById("dbg-scope-in")?.value || "";
  const out = document.getElementById("dbg-scope-result");
  if (!out) return;
  if (!raw.trim()) {
    out.textContent = "Separados por un espacio simple, sin espacios después de ':'.";
    return;
  }
  if (/:\s+|\s+:/.test(raw)) {
    out.innerHTML = '<span class="badge badge-red">Error: hay un espacio alrededor de ":" (ej. "products: read" debe ser "products:read")</span>';
    return;
  }
  if (/[,;]/.test(raw)) {
    out.innerHTML = '<span class="badge badge-red">Error: en OAuth 2.0 los scopes se separan con espacio, no con comas.</span>';
    return;
  }
  const parts = raw.trim().split(/\s+/);
  out.innerHTML = `<span class="badge badge-green">Formato válido (${parts.length} scope(s))</span> ${parts.map((p) => `<code class="guide-field-chip">${escapeHtml(p)}</code>`).join(" ")}`;
}

const TOOL_INSTRUCTIONS = {
  pkce: {
    title: "Instrucciones · PKCE & State",
    purpose: "Generar y verificar el par criptográfico PKCE (S256) y un state aleatorio anti-CSRF.",
    steps: [
      "Pulsa 'Generar Par PKCE' para crear code_verifier (43–128 chars) y code_challenge (S256).",
      "Si ya tienes un par, usa la sección 'Validar' para comprobar que Base64URL(SHA-256(verifier)) coincide con challenge.",
      "Genera un state antes de ir a /authorize y compáralo con el recibido en /callback.",
      "Opcionalmente descarga el script .sh, .ps1 o .py para generarlo desde tu terminal.",
    ],
    whenToUse: "Úsala en el Paso 1 y Paso 2 de Lab 2 (Authorization Code + PKCE) y para validar state en cualquier flujo con /authorize.",
  },
  builder: {
    title: "Instrucciones · Constructor HTTP",
    purpose: "Armar peticiones GET/POST limpias y exportarlas a URL directa, cURL, PowerShell, CMD, Python o Postman.",
    steps: [
      "Elige Flujo, Paso/Endpoint y Entorno (Local :8000/:8001, Web GitHub Pages o Personalizado).",
      "Pulsa 'Cargar plantilla del paso' si quieres partir de las claves estándar, o edita Params, Auth, Headers y Body.",
      "Copia la URL directa (o ábrela en nueva pestaña si es GET) o elige la pestaña de salida para tu terminal/Postman.",
    ],
    whenToUse: "Úsala en cualquier paso de los 6 labs cuando quieras probar la petición en Postman, cURL o navegador.",
  },
  jwt: {
    title: "Instrucciones · JWT & Expiración",
    purpose: "Inspeccionar el contenido de un access_token o refresh_token JWT y verificar su vigencia.",
    steps: [
      "Pega un JWT o usa 'Cargar Access Token' / 'Cargar Refresh Token' si ya ejecutaste POST /token.",
      "Revisa en la franja superior token_type, client_id, scopes y el contador en vivo de expiración.",
      "Usa el comparador inferior para contrastar el token original vs el renovado tras POST /refresh.",
    ],
    whenToUse: "Úsala tras POST /token o POST /refresh para comprobar scopes (evitar 403) y expiración (evitar 401).",
  },
  sha: {
    title: "Instrucciones · SHA-256 & Codificadores",
    purpose: "Calcular tu contraseña de clase, codificar Base64URL/URL, generar Basic Auth y parsear URLs de callback.",
    steps: [
      "En la sub-pestaña SHA-256 ingresa tu correo institucional y código único para obtener el hash de clase.",
      "Usa Base64/Base64URL o URL Encode para codificar redirect_uri y scope.",
      "En 'Basic Auth' genera el header Authorization: Basic para clientes confidenciales.",
      "En 'Parser de Callback' pega la URL de redirección para extraer y copiar ?code, state o #access_token.",
    ],
    whenToUse: "Úsala antes de iniciar sesión en /authorize o /device, y al recibir redirecciones en /callback.",
  },
  postman: {
    title: "Instrucciones · Postman & Scripts",
    purpose: "Descargar la colección/environment de Postman y scripts automatizados para Linux, Windows y Python.",
    steps: [
      "Descarga la Colección (.json) y el Environment (.json) e impórtalos en Postman.",
      "Arranca backend_local/ en los puertos 8000 y 8001 usando el script start_local (.sh o .ps1).",
      "En el Centro de descargas elige tu sistema (.sh, .ps1 o .py) y descarga el script de prueba del flujo.",
    ],
    whenToUse: "Úsala cuando practiques peticiones POST reales contra backend_local/ o un servidor de examen.",
  },
  ref: {
    title: "Instrucciones · Referencia & Debug",
    purpose: "Diagnosticar errores comunes de OAuth 2.0 como redirect_uri_mismatch, invalid_grant, 401 y 403.",
    steps: [
      "Pega la redirect_uri de /authorize y la de /token para detectar exactamente en qué carácter difieren.",
      "Valida tu cadena de scope para asegurar que está separada por espacios simples (sin ':' con espacios ni comas).",
      "Busca cualquier código de error en el diccionario inferior para ver su causa y solución.",
    ],
    whenToUse: "Úsala cada vez que el servidor responda 400, 401 o 403 y necesites encontrar la causa exacta.",
  },
};

function openToolInstructionsModal(toolId) {
  const info = TOOL_INSTRUCTIONS[toolId];
  if (!info) return;
  openOAuthModal(
    info.title,
    `
      <div class="modal-meta" style="margin-top:0"><strong>¿Para qué sirve?</strong><br>${escapeHtml(info.purpose)}</div>
      <h4 class="sub-label">Cómo usarla paso a paso</h4>
      <ul class="clean-list" style="margin-bottom:0.85rem">${info.steps.map((s) => `<li>${escapeHtml(s)}</li>`).join("")}</ul>
      <div class="modal-meta" style="margin-bottom:0"><strong>¿Cuándo usarla en los labs?</strong><br>${escapeHtml(info.whenToUse)}</div>
    `
  );
}

/* ---------- Inicialización ---------- */
/* ---------- Delegación global de eventos + Inicialización ---------- */
document.addEventListener("click", (e) => {
  const pill = e.target.closest("#tab-tools .tool-pill[data-tool]");
  if (pill) {
    activateToolTab(pill.dataset.tool);
    return;
  }

  const shaBtn = e.target.closest("[data-sha-sub]");
  if (shaBtn) {
    const targetSub = shaBtn.dataset.shaSub;
    document.querySelectorAll("[data-sha-sub]").forEach((b) => {
      const isAct = b === shaBtn;
      b.classList.toggle("active", isAct);
      b.setAttribute("aria-selected", isAct ? "true" : "false");
    });
    document.querySelectorAll(".sha-subpanel").forEach((p) => {
      p.classList.toggle("active", p.id === `sha-sub-${targetSub}`);
    });
    return;
  }

  const pkceOsBtn = e.target.closest("[data-pkce-os]");
  if (pkceOsBtn) {
    document.querySelectorAll("[data-pkce-os]").forEach((b) => b.classList.toggle("active", b === pkceOsBtn));
    renderPkceCli(pkceOsBtn.dataset.pkceOs);
    return;
  }

  const backendOsBtn = e.target.closest("[data-backend-os]");
  if (backendOsBtn) {
    document.querySelectorAll("[data-backend-os]").forEach((b) => b.classList.toggle("active", b === backendOsBtn));
    appState.backendOs = backendOsBtn.dataset.backendOs;
    const out = document.getElementById("backend-start-out");
    if (out) out.textContent = getBackendStartScript(appState.backendOs === "win" ? "ps1" : "sh");
    return;
  }

  const centerOsBtn = e.target.closest("[data-center-os]");
  if (centerOsBtn) {
    document.querySelectorAll("[data-center-os]").forEach((b) => b.classList.toggle("active", b === centerOsBtn));
    appState.centerOs = centerOsBtn.dataset.centerOs;
    renderAutoTestScript(document.getElementById("auto-script-flow")?.value || "pkce", appState.centerOs);
    return;
  }

  const copyTargetBtn = e.target.closest(".btn-copy[data-copy-target]");
  if (copyTargetBtn) {
    const target = document.getElementById(copyTargetBtn.dataset.copyTarget);
    if (target) copyText(target.value !== undefined ? target.value : target.textContent, copyTargetBtn);
    return;
  }

  const actionEl = e.target.closest("[data-action]");
  if (!actionEl) return;
  const action = actionEl.dataset.action;
  const labId = actionEl.dataset.labId;
  const guideId = actionEl.dataset.guideId;

  if (action === "open-lab" && labId) return openLab(labId);
  if (action === "open-instructions" && labId) return openMissionModal(labId);
  if (action === "open-tool-instructions" && actionEl.dataset.toolId) {
    return openToolInstructionsModal(actionEl.dataset.toolId);
  }
  if (action === "open-guide" && labId) return openGuideDrawer(labId);
  if (action === "open-builder" && labId) {
    return openLabStepInBuilder(labId, actionEl.dataset.builderEp || "");
  }
  if (action === "toggle-hints") return toggleLabHintsDrawer();
  if (action === "expand-diagram" && guideId) return openExpandedDiagram(guideId);
  if (action === "back-to-labs") return backToLabsGrid();
  if (action === "reset-lab" && labId) return resetLab(labId);
  if (action === "close-drawer") return closeGuideDrawer();
  if (action === "copy-store") {
    const text = COPY_STORE[actionEl.dataset.copyId];
    if (text !== undefined) copyText(text, actionEl);
  }
  if (action === "download-store") {
    const item = DL_STORE[actionEl.dataset.dlId];
    if (item) downloadScriptFile(item.filename, item.content, actionEl, item.crlf);
  }
});

document.addEventListener("DOMContentLoaded", () => {
  initTheme();
  loadLabState();

  document.getElementById("btn-theme-toggle")?.addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme");
    applyTheme(cur === "light" ? "dark" : "light");
  });

  document.getElementById("btn-open-student")?.addEventListener("click", openStudentModal);
  document.getElementById("modal-close")?.addEventListener("click", closeOAuthModal);
  document.getElementById("oauth-modal")?.addEventListener("click", (e) => {
    if (e.target.id === "oauth-modal") closeOAuthModal();
  });

  document.getElementById("btn-gen-pkce")?.addEventListener("click", async () => {
    const v = generateCodeVerifier(document.getElementById("tool-pkce-len")?.value);
    const c = await computeS256Challenge(v);
    const vEl = document.getElementById("tool-pkce-verifier");
    const cEl = document.getElementById("tool-pkce-challenge");
    if (vEl) vEl.value = v;
    if (cEl) cEl.value = c;
  });

  document.getElementById("btn-val-pkce")?.addEventListener("click", async () => {
    const v = (document.getElementById("pkce-val-verifier")?.value || "").trim();
    const c = (document.getElementById("pkce-val-challenge")?.value || "").trim();
    const badge = document.getElementById("pkce-val-status");
    if (!badge) return;
    if (!v || !c) {
      badge.className = "badge badge-amber";
      badge.textContent = "Ingresa code_verifier y code_challenge";
      return;
    }
    if (v.length < 43 || v.length > 128 || !/^[A-Za-z0-9\-._~]+$/.test(v)) {
      badge.className = "badge badge-red";
      badge.textContent = "Error: code_verifier debe tener 43–128 chars URI-seguros";
      return;
    }
    const expected = await computeS256Challenge(v);
    if (expected === c) {
      badge.className = "badge badge-green";
      badge.textContent = "✓ Válido (S256 coincide)";
    } else {
      badge.className = "badge badge-red";
      badge.textContent = "✗ invalid_pkce (no coincide con S256)";
    }
  });

  document.getElementById("tool-sha-email")?.addEventListener("input", updateShaTool);
  document.getElementById("tool-sha-codigo")?.addEventListener("input", updateShaTool);
  document.getElementById("tool-sha-free-in")?.addEventListener("input", updateFreeShaTool);
  document.getElementById("b64-in")?.addEventListener("input", updateB64Tool);
  document.getElementById("b64-mode")?.addEventListener("change", updateB64Tool);
  document.getElementById("urlenc-in")?.addEventListener("input", updateUrlEncTool);
  document.getElementById("urlenc-mode")?.addEventListener("change", updateUrlEncTool);
  document.getElementById("basic-cid")?.addEventListener("input", updateBasicAuthTool);
  document.getElementById("basic-csec")?.addEventListener("input", updateBasicAuthTool);
  updateFreeShaTool();

  document.getElementById("tool-jwt-input")?.addEventListener("input", updateJwtTool);

  document.getElementById("btn-load-access-jwt")?.addEventListener("click", () => {
    const tok = appState.lastHttpResponse?.body?.access_token;
    if (!tok) return alert("Ejecuta primero POST /token para obtener un access_token.");
    const el = document.getElementById("tool-jwt-input");
    if (el) el.value = tok;
    updateJwtTool();
  });
  document.getElementById("btn-load-refresh-jwt")?.addEventListener("click", () => {
    const tok = appState.lastHttpResponse?.body?.refresh_token;
    if (!tok) return alert("Ejecuta primero POST /token para obtener un refresh_token.");
    const el = document.getElementById("tool-jwt-input");
    if (el) el.value = tok;
    updateJwtTool();
  });

  renderPkceCli("linux");

  document.getElementById("btn-dl-pkce-sh")?.addEventListener("click", (e) => {
    downloadScriptFile("gen_pkce.sh", getPkceScript("sh"), e.currentTarget, false);
  });
  document.getElementById("btn-dl-pkce-ps1")?.addEventListener("click", (e) => {
    downloadScriptFile("gen_pkce.ps1", getPkceScript("ps1"), e.currentTarget, true);
  });
  document.getElementById("btn-dl-pkce-py")?.addEventListener("click", (e) => {
    downloadScriptFile("gen_pkce.py", getPkceScript("py"), e.currentTarget, false);
  });

  document.getElementById("btn-clear-jwt")?.addEventListener("click", () => {
    const el = document.getElementById("tool-jwt-input");
    if (el) el.value = "";
    updateJwtTool();
  });
  document.getElementById("btn-cmp-jwt")?.addEventListener("click", compareJwtTokens);

  document.getElementById("cb-parse-in")?.addEventListener("input", parseCallbackUrl);
  document.getElementById("btn-cb-parse-clear")?.addEventListener("click", () => {
    const el = document.getElementById("cb-parse-in");
    if (el) el.value = "";
    parseCallbackUrl();
  });

  appState.backendOs = "linux";
  const startOut = document.getElementById("backend-start-out");
  if (startOut) startOut.textContent = getBackendStartScript("sh");
  document.getElementById("btn-dl-start-script")?.addEventListener("click", (e) => {
    const ext = appState.backendOs === "win" ? "ps1" : "sh";
    downloadScriptFile(`start_local.${ext}`, getBackendStartScript(ext), e.currentTarget, ext === "ps1");
  });

  appState.centerOs = "sh";
  document.getElementById("auto-script-flow")?.addEventListener("change", (e) => {
    renderAutoTestScript(e.target.value, appState.centerOs);
  });
  renderAutoTestScript("pkce", appState.centerOs);

  document.getElementById("btn-center-dl-pkce")?.addEventListener("click", (e) => {
    downloadScriptFile(`gen_pkce.${appState.centerOs}`, getPkceScript(appState.centerOs), e.currentTarget, appState.centerOs === "ps1");
  });
  document.getElementById("btn-center-dl-sha")?.addEventListener("click", (e) => {
    downloadScriptFile(`sha256_gen.${appState.centerOs}`, getShaScript(appState.centerOs), e.currentTarget, appState.centerOs === "ps1");
  });
  document.getElementById("btn-center-dl-start")?.addEventListener("click", (e) => {
    const ext = appState.centerOs === "ps1" ? "ps1" : "sh";
    downloadScriptFile(`start_local.${ext}`, getBackendStartScript(ext), e.currentTarget, ext === "ps1");
  });
  document.getElementById("btn-center-dl-flow")?.addEventListener("click", (e) => {
    const flow = document.getElementById("auto-script-flow")?.value || "pkce";
    renderAutoTestScript(flow, appState.centerOs);
    const content = document.getElementById("auto-script-out")?.textContent || "";
    downloadScriptFile(`test_${flow}.${appState.centerOs}`, content + "\n", e.currentTarget, appState.centerOs === "ps1");
  });

  document.getElementById("dbg-redir-a")?.addEventListener("input", updateRedirectComparator);
  document.getElementById("dbg-redir-b")?.addEventListener("input", updateRedirectComparator);
  document.getElementById("dbg-scope-in")?.addEventListener("input", updateScopeValidator);
  document.getElementById("dbg-err-search")?.addEventListener("input", (e) => renderErrorDict(e.target.value));
  renderErrorDict("");

function validateStateComparison() {
  const sent = (document.getElementById("tool-state-sent")?.value || "").trim();
  const recv = (document.getElementById("tool-state-recv")?.value || "").trim();
  const badge = document.getElementById("tool-state-status");
  if (!badge) return;
  if (!sent && !recv) {
    badge.className = "badge";
    badge.textContent = "Esperando comparación";
    return;
  }
  if (sent === recv) {
    badge.className = "badge badge-green";
    badge.textContent = "✓ Válido (coinciden)";
  } else {
    badge.className = "badge badge-red";
    badge.textContent = "⚠️ Posible ataque CSRF (no coinciden)";
  }
}

const CURL_ENV_STORAGE_KEY = "oauth_curl_custom_env";

function cleanBaseUrl(url) {
  return String(url || "").trim().replace(/\/+$/, "");
}

function loadCurlCustomEnv() {
  try {
    const raw = localStorage.getItem(CURL_ENV_STORAGE_KEY);
    if (!raw) return;
    const saved = JSON.parse(raw);
    const envEl = document.getElementById("curl-env");
    const authEl = document.getElementById("curl-custom-auth");
    const resEl = document.getElementById("curl-custom-res");
    const redirEl = document.getElementById("curl-custom-redir");
    if (envEl && saved.env && ["local", "web", "custom"].includes(saved.env)) envEl.value = saved.env;
    if (authEl && saved.authBase !== undefined) authEl.value = saved.authBase;
    if (resEl && saved.resBase !== undefined) resEl.value = saved.resBase;
    if (redirEl && saved.redir !== undefined) redirEl.value = saved.redir;
  } catch {
    // ignore storage errors
  }
}

function saveCurlCustomEnv() {
  try {
    const payload = {
      env: document.getElementById("curl-env")?.value || "local",
      authBase: document.getElementById("curl-custom-auth")?.value || "",
      resBase: document.getElementById("curl-custom-res")?.value || "",
      redir: document.getElementById("curl-custom-redir")?.value || "",
    };
    localStorage.setItem(CURL_ENV_STORAGE_KEY, JSON.stringify(payload));
  } catch {
    // ignore storage errors
  }
}

function renderCurlTool() {
  const flow = document.getElementById("curl-flow")?.value || "pkce";
  const step = document.getElementById("curl-step")?.value || "authorize";
  const env = document.getElementById("curl-env")?.value || "local";
  const cid = (document.getElementById("curl-cid")?.value || "").trim() || (flow === "pkce" ? "lab-pkce-client" : flow === "authcode" ? "lab-web-client" : flow === "m2m" ? "lab-m2m-client" : flow === "device" ? "lab-device-client" : flow === "implicit" ? "lab-implicit-client" : "lab-ropc-client");
  const csec = (document.getElementById("curl-csec")?.value || "").trim() || "CLIENT_SECRET";
  const code = (document.getElementById("curl-code")?.value || "").trim() || "CODE_AQUI";
  const pkce = (document.getElementById("curl-pkce")?.value || "").trim() || "CODE_VERIFIER_O_CHALLENGE";
  const refresh = (document.getElementById("curl-refresh")?.value || "").trim() || "REFRESH_TOKEN";
  const access = (document.getElementById("curl-access")?.value || "").trim() || "ACCESS_TOKEN";
  const state = (document.getElementById("curl-state")?.value || "").trim() || "state123";

  const customBox = document.getElementById("curl-custom-env-box");
  if (customBox) customBox.classList.toggle("hidden", env !== "custom");
  saveCurlCustomEnv();

  let authBase = env === "web" ? cleanBaseUrl(AUTH_URL) : "http://127.0.0.1:8000";
  let resBase = env === "web" ? cleanBaseUrl(RES_URL) : "http://127.0.0.1:8001";
  const slash = env === "web" ? "/" : "";
  let redir = `${authBase}/callback${slash}`;

  if (env === "custom") {
    authBase = cleanBaseUrl(document.getElementById("curl-custom-auth")?.value) || "http://172.29.81.80:8000";
    resBase = cleanBaseUrl(document.getElementById("curl-custom-res")?.value) || "http://172.29.81.80:8001";
    const customRedir = (document.getElementById("curl-custom-redir")?.value || "").trim();
    redir = customRedir || `${authBase}/callback`;
  }

  let cmd = "";
  let httpMethod = "GET";
  let directUrl = "";
  let bodyType = "";
  let bodyText = "";
  let isResourceApi = false;

  if (step === "authorize") {
    httpMethod = "GET";
    const rt = flow === "implicit" ? "token" : "code";
    const params = new URLSearchParams({
      response_type: rt,
      client_id: cid,
      redirect_uri: redir,
      scope: "profile:read products:read",
      state,
    });
    if (flow === "pkce") {
      params.set("code_challenge", pkce);
      params.set("code_challenge_method", "S256");
    }
    directUrl = `${authBase}/authorize${slash}?${params.toString()}`;
    const pkcePart = flow === "pkce" ? ` \\\n  --data-urlencode "code_challenge=${pkce}" \\\n  --data-urlencode "code_challenge_method=S256"` : "";
    cmd = `curl -i -G "${authBase}/authorize${slash}" \\\n  --data-urlencode "response_type=${rt}" \\\n  --data-urlencode "client_id=${cid}" \\\n  --data-urlencode "redirect_uri=${redir}" \\\n  --data-urlencode "scope=profile:read products:read" \\\n  --data-urlencode "state=${state}"${pkcePart}`;
  } else if (step === "device_code") {
    httpMethod = "POST";
    directUrl = `${authBase}/device/code${slash}`;
    bodyType = "application/x-www-form-urlencoded";
    const bp = new URLSearchParams({ client_id: cid, scope: "profile:read products:read" });
    bodyText = bp.toString();
    cmd = `curl -s -X POST "${directUrl}" \\\n  -d "client_id=${cid}" \\\n  -d "scope=profile:read products:read"`;
  } else if (step === "token") {
    httpMethod = "POST";
    directUrl = `${authBase}/token${slash}`;
    bodyType = "application/x-www-form-urlencoded";
    const bp = new URLSearchParams();
    if (flow === "m2m") {
      bp.set("grant_type", "client_credentials");
      bp.set("client_id", cid);
      bp.set("client_secret", csec);
      bp.set("scope", "products:read");
      cmd = `curl -s -X POST "${directUrl}" \\\n  -H "Content-Type: application/x-www-form-urlencoded" \\\n  -d "grant_type=client_credentials" \\\n  -d "client_id=${cid}" \\\n  -d "client_secret=${csec}" \\\n  -d "scope=products:read"`;
    } else if (flow === "ropc") {
      const uname = appState.student.username || "usuario";
      const phash = appState.student.passwordHash || "SHA256_HASH";
      bp.set("grant_type", "password");
      bp.set("client_id", cid);
      bp.set("username", uname);
      bp.set("password", phash);
      bp.set("scope", "profile:read products:read");
      cmd = `curl -s -X POST "${directUrl}" \\\n  -H "Content-Type: application/x-www-form-urlencoded" \\\n  -d "grant_type=password" \\\n  -d "client_id=${cid}" \\\n  -d "username=${uname}" \\\n  -d "password=${phash}" \\\n  -d "scope=profile:read products:read"`;
    } else if (flow === "device") {
      bp.set("grant_type", "urn:ietf:params:oauth:grant-type:device_code");
      bp.set("client_id", cid);
      bp.set("device_code", code);
      cmd = `curl -s -X POST "${directUrl}" \\\n  -H "Content-Type: application/x-www-form-urlencoded" \\\n  -d "grant_type=urn:ietf:params:oauth:grant-type:device_code" \\\n  -d "client_id=${cid}" \\\n  -d "device_code=${code}"`;
    } else {
      bp.set("grant_type", "authorization_code");
      bp.set("client_id", cid);
      bp.set("code", code);
      bp.set("redirect_uri", redir);
      if (flow === "authcode") bp.set("client_secret", csec);
      else bp.set("code_verifier", pkce);
      const extra = flow === "authcode" ? ` \\\n  -d "client_secret=${csec}"` : ` \\\n  -d "code_verifier=${pkce}"`;
      cmd = `curl -s -X POST "${directUrl}" \\\n  -H "Content-Type: application/x-www-form-urlencoded" \\\n  -d "grant_type=authorization_code" \\\n  -d "client_id=${cid}" \\\n  -d "code=${code}" \\\n  -d "redirect_uri=${redir}"${extra}`;
    }
    bodyText = bp.toString();
  } else if (step === "refresh") {
    httpMethod = "POST";
    directUrl = `${authBase}/refresh${slash}`;
    bodyType = "application/json";
    bodyText = JSON.stringify({ refresh_token: refresh }, null, 2);
    cmd = `curl -s -X POST "${directUrl}" \\\n  -H "Content-Type: application/json" \\\n  -d '{"refresh_token": "${refresh}"}'`;
  } else {
    httpMethod = "GET";
    isResourceApi = true;
    const path = step === "profile" ? "/api/profile" : "/api/products";
    directUrl = `${resBase}${path}${slash}`;
    cmd = `curl -i "${directUrl}" \\\n  -H "Authorization: Bearer ${access}"`;
  }

  const outEl = document.getElementById("curl-tool-output");
  if (outEl) outEl.textContent = cmd;

  let directBox = document.getElementById("curl-direct-url-box");
  if (!directBox && outEl && outEl.parentElement) {
    directBox = document.createElement("div");
    directBox.id = "curl-direct-url-box";
    directBox.className = "direct-url-box";
    outEl.parentElement.parentElement.insertBefore(directBox, outEl.parentElement);
  }
  if (directBox) {
    const mBadgeCls = httpMethod === "GET" ? "ch-res" : "ch-back";
    const openTabBtn =
      httpMethod === "GET"
        ? `<a class="btn btn-primary btn-sm" href="${escapeHtml(directUrl)}" target="_blank" rel="noopener">Abrir en nueva pestaña ↗</a>`
        : "";
    const postBodyHtml =
      httpMethod === "POST"
        ? `
        <div class="direct-sub-block">
          <div class="field-head">
            <span class="sub-label" style="margin:0">Body listo para copiar (<code>${escapeHtml(bodyType)}</code>)</span>
            <button class="btn-copy" type="button" ${registerCopy(bodyText)}>Copiar Body</button>
          </div>
          <pre class="direct-url-pre">${escapeHtml(bodyText)}</pre>
        </div>`
        : "";
    const cleanTok = access.replace(/^Bearer\s+/i, "");
    const authHdr = `Authorization: Bearer ${cleanTok}`;
    const apiHeadersHtml = isResourceApi
      ? `
        <div class="direct-sub-block">
          <div class="field-head">
            <span class="sub-label" style="margin:0">Header para petición HTTP</span>
            <button class="btn-copy" type="button" ${registerCopy(authHdr)}>Copiar Header</button>
          </div>
          <pre class="direct-url-pre">${escapeHtml(authHdr)}</pre>
        </div>
        <div class="direct-sub-block">
          <div class="field-head">
            <span class="sub-label" style="margin:0">Token solo (para Postman → Auth Type: Bearer Token)</span>
            <button class="btn-copy" type="button" ${registerCopy(cleanTok)}>Copiar Token</button>
          </div>
          <pre class="direct-url-pre">${escapeHtml(cleanTok)}</pre>
        </div>`
      : "";

    directBox.innerHTML = `
      <div class="field-head" style="margin-bottom:0.45rem">
        <div class="inline-row" style="margin-bottom:0;gap:0.45rem">
          <span class="ch-badge ${mBadgeCls}">${httpMethod}</span>
          <span class="sub-label" style="margin:0">URL directa (Navegador / Postman)</span>
        </div>
        <div class="inline-row" style="margin-bottom:0;gap:0.4rem">
          <button class="btn-copy" type="button" ${registerCopy(directUrl)}>Copiar URL</button>
          ${openTabBtn}
        </div>
      </div>
      <pre class="direct-url-pre">${escapeHtml(directUrl)}</pre>
      ${postBodyHtml}
      ${apiHeadersHtml}
    `;
  }
}

  document.getElementById("btn-gen-state")?.addEventListener("click", () => {
    const arr = new Uint8Array(18);
    crypto.getRandomValues(arr);
    const s = base64UrlEncode(arr);
    const genEl = document.getElementById("tool-state-gen");
    if (genEl) genEl.value = s;
  });
  document.getElementById("tool-state-sent")?.addEventListener("input", validateStateComparison);
  document.getElementById("tool-state-recv")?.addEventListener("input", validateStateComparison);

  document.getElementById("btn-dl-postman-col")?.addEventListener("click", () => {
    downloadJsonFile("oauth_lab.postman_collection.json", buildPostmanCollection());
  });
  document.getElementById("btn-dl-postman-env")?.addEventListener("click", () => {
    downloadJsonFile("oauth_lab.postman_environment.json", buildPostmanEnvironment());
  });

  document.getElementById("guide-drawer-close")?.addEventListener("click", closeGuideDrawer);
  document.getElementById("guide-drawer-backdrop")?.addEventListener("click", (e) => {
    if (e.target.id === "guide-drawer-backdrop") closeGuideDrawer();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      closeGuideDrawer();
      closeOAuthModal();
    }
  });

  ensureHttpBuilderMounted();
  loadBuilderCustomEnv();
  loadStudentFromStorage();
  routeApp();
});

/* ---------- Constructor HTTP (Postman / cURL) ---------- */
const BUILDER_FLOWS = {
  pkce: { label: "1. Authorization Code + PKCE", endpoints: ["authorize", "token", "refresh", "profile", "products"] },
  authcode: { label: "2. Authorization Code (Confidencial)", endpoints: ["authorize", "token", "refresh", "profile", "products"] },
  m2m: { label: "3. Client Credentials (M2M)", endpoints: ["token", "products", "profile"] },
  device: { label: "4. Device Code (RFC 8628)", endpoints: ["device_code", "token", "refresh", "profile", "products"] },
  implicit: { label: "5. Implicit (Deprecated)", endpoints: ["authorize", "profile", "products"] },
  ropc: { label: "6. Resource Owner Password (Deprecated)", endpoints: ["token", "refresh", "profile", "products"] },
};

const BUILDER_ENDPOINT_META = {
  authorize: { label: "GET /authorize", method: "GET", server: "auth", path: "authorize" },
  device_code: { label: "POST /device/code", method: "POST", server: "auth", path: "device/code" },
  token: { label: "POST /token", method: "POST", server: "auth", path: "token" },
  refresh: { label: "POST /refresh", method: "POST", server: "auth", path: "refresh" },
  profile: { label: "GET /api/profile", method: "GET", server: "resource", path: "api/profile" },
  products: { label: "GET /api/products", method: "GET", server: "resource", path: "api/products" },
};

const builderState = {
  flow: "pkce",
  endpoint: "authorize",
  env: "local",
  customAuth: "http://172.29.81.80:8000",
  customRes: "http://172.29.81.80:8001",
  customRedir: "http://172.29.81.80:8000/callback",
  method: "GET",
  url: "http://127.0.0.1:8000/authorize",
  activeEditorTab: "params",
  activeExportTab: "curl",
  params: [],
  authType: "none",
  bearerToken: "",
  basicUser: "",
  basicPass: "",
  headers: [],
  bodyMode: "none",
  bodyRows: [],
  bodyJson: "",
};

function loadBuilderCustomEnv() {
  try {
    const raw = localStorage.getItem(CURL_ENV_STORAGE_KEY);
    if (!raw) return;
    const saved = JSON.parse(raw);
    if (saved.env && ["local", "web", "custom"].includes(saved.env)) builderState.env = saved.env;
    if (saved.authBase) builderState.customAuth = saved.authBase;
    if (saved.resBase) builderState.customRes = saved.resBase;
    if (saved.redir) builderState.customRedir = saved.redir;
    builderState.url = getBuilderBaseUrl(builderState.endpoint, builderState.env);
  } catch {
    // ignore storage errors
  }
}

function saveBuilderCustomEnv() {
  try {
    localStorage.setItem(
      CURL_ENV_STORAGE_KEY,
      JSON.stringify({
        env: builderState.env,
        authBase: builderState.customAuth,
        resBase: builderState.customRes,
        redir: builderState.customRedir,
      })
    );
  } catch {
    // ignore storage errors
  }
}

function mapLabStepToBuilderEp(labId, stepNum) {
  const n = Number(stepNum) || 1;
  if (labId === "pkce") {
    if (n <= 3) return "authorize";
    if (n === 4) return "token";
    if (n === 5) return "refresh";
    return "profile";
  }
  if (labId === "authcode") {
    if (n <= 2) return "authorize";
    if (n === 3) return "token";
    if (n === 4) return "refresh";
    return "profile";
  }
  if (labId === "m2m") return n <= 2 ? "token" : "products";
  if (labId === "device") {
    if (n <= 3) return "device_code";
    if (n <= 5) return "token";
    return "profile";
  }
  if (labId === "implicit") return n <= 3 ? "authorize" : "profile";
  if (labId === "ropc") return n <= 3 ? "token" : "profile";
  return "authorize";
}

function getBuilderBaseUrl(endpoint, env) {
  const meta = BUILDER_ENDPOINT_META[endpoint] || BUILDER_ENDPOINT_META.authorize;
  if (env === "web") {
    return `${window.location.origin}${appUrl(meta.path)}`;
  }
  if (env === "custom") {
    const base = cleanBaseUrl(meta.server === "resource" ? builderState.customRes : builderState.customAuth) ||
      (meta.server === "resource" ? "http://172.29.81.80:8001" : "http://172.29.81.80:8000");
    return `${base}/${meta.path}`;
  }
  const host = meta.server === "resource" ? "http://127.0.0.1:8001" : "http://127.0.0.1:8000";
  return `${host}/${meta.path}`;
}

function getBuilderRedirectUri(env) {
  if (env === "web") return `${window.location.origin}${appUrl("callback")}`;
  if (env === "custom") {
    const r = (builderState.customRedir || "").trim();
    if (r) return r;
    const base = cleanBaseUrl(builderState.customAuth) || "http://172.29.81.80:8000";
    return `${base}/callback`;
  }
  return "http://127.0.0.1:8000/callback";
}

function getBuilderTemplate(flow, endpoint, env) {
  const redirect = getBuilderRedirectUri(env);
  if (endpoint === "authorize") {
    const cidMap = { pkce: "lab-pkce-client", authcode: "lab-web-client", implicit: "lab-implicit-client" };
    const rtype = flow === "implicit" ? "token" : "code";
    const rows = [
      { enabled: true, key: "response_type", value: rtype },
      { enabled: true, key: "client_id", value: cidMap[flow] || "lab-pkce-client" },
      { enabled: true, key: "redirect_uri", value: redirect },
      { enabled: true, key: "scope", value: "profile:read products:read" },
      { enabled: true, key: "state", value: "<STATE_ALEATORIO>" },
    ];
    if (flow === "pkce") {
      rows.push({ enabled: true, key: "code_challenge", value: "<CODE_CHALLENGE_S256>" });
      rows.push({ enabled: true, key: "code_challenge_method", value: "S256" });
    }
    return { activeEditorTab: "params", params: rows, authType: "none", headers: [], bodyMode: "none", bodyRows: [], bodyJson: "" };
  }
  if (endpoint === "device_code") {
    return {
      activeEditorTab: "body",
      params: [],
      authType: "none",
      headers: [{ enabled: true, key: "Content-Type", value: "application/x-www-form-urlencoded" }],
      bodyMode: "urlencoded",
      bodyRows: [
        { enabled: true, key: "client_id", value: "lab-device-client" },
        { enabled: true, key: "scope", value: "profile:read products:read" },
      ],
      bodyJson: "",
    };
  }
  if (endpoint === "token") {
    let bodyRows = [];
    if (flow === "pkce") {
      bodyRows = [
        { enabled: true, key: "grant_type", value: "authorization_code" },
        { enabled: true, key: "client_id", value: "lab-pkce-client" },
        { enabled: true, key: "code", value: "<CODE_DEL_CALLBACK>" },
        { enabled: true, key: "redirect_uri", value: redirect },
        { enabled: true, key: "code_verifier", value: "<CODE_VERIFIER>" },
      ];
    } else if (flow === "authcode") {
      bodyRows = [
        { enabled: true, key: "grant_type", value: "authorization_code" },
        { enabled: true, key: "client_id", value: "lab-web-client" },
        { enabled: true, key: "client_secret", value: "lab-web-secret" },
        { enabled: true, key: "code", value: "<CODE_DEL_CALLBACK>" },
        { enabled: true, key: "redirect_uri", value: redirect },
      ];
    } else if (flow === "m2m") {
      bodyRows = [
        { enabled: true, key: "grant_type", value: "client_credentials" },
        { enabled: true, key: "client_id", value: "lab-m2m-client" },
        { enabled: true, key: "client_secret", value: "lab-m2m-secret" },
        { enabled: true, key: "scope", value: "products:read" },
      ];
    } else if (flow === "device") {
      bodyRows = [
        { enabled: true, key: "grant_type", value: "urn:ietf:params:oauth:grant-type:device_code" },
        { enabled: true, key: "client_id", value: "lab-device-client" },
        { enabled: true, key: "device_code", value: "<DEVICE_CODE>" },
      ];
    } else if (flow === "ropc") {
      bodyRows = [
        { enabled: true, key: "grant_type", value: "password" },
        { enabled: true, key: "client_id", value: "lab-ropc-client" },
        { enabled: true, key: "username", value: "<USERNAME>" },
        { enabled: true, key: "password", value: "<SHA256_PASSWORD>" },
        { enabled: true, key: "scope", value: "profile:read products:read" },
      ];
    }
    return {
      activeEditorTab: "body",
      params: [],
      authType: "none",
      headers: [{ enabled: true, key: "Content-Type", value: "application/x-www-form-urlencoded" }],
      bodyMode: "urlencoded",
      bodyRows,
      bodyJson: "",
    };
  }
  if (endpoint === "refresh") {
    return {
      activeEditorTab: "body",
      params: [],
      authType: "none",
      headers: [{ enabled: true, key: "Content-Type", value: "application/json" }],
      bodyMode: "json",
      bodyRows: [],
      bodyJson: JSON.stringify({ refresh_token: "<REFRESH_TOKEN>" }, null, 2),
    };
  }
  return {
    activeEditorTab: "auth",
    params: [],
    authType: "bearer",
    bearerToken: "<ACCESS_TOKEN_JWT>",
    headers: [],
    bodyMode: "none",
    bodyRows: [],
    bodyJson: "",
  };
}

function applyHttpBuilderPreset(flow, endpoint, loadTemplate = false) {
  if (!BUILDER_FLOWS[flow]) flow = "pkce";
  builderState.flow = flow;
  const allowed = BUILDER_FLOWS[flow].endpoints;
  if (!endpoint || !allowed.includes(endpoint)) {
    endpoint = allowed[0];
  }
  builderState.endpoint = endpoint;
  const meta = BUILDER_ENDPOINT_META[endpoint] || BUILDER_ENDPOINT_META.authorize;
  builderState.method = meta.method;
  builderState.url = getBuilderBaseUrl(endpoint, builderState.env);

  if (loadTemplate) {
    const tpl = getBuilderTemplate(flow, endpoint, builderState.env);
    builderState.activeEditorTab = tpl.activeEditorTab;
    builderState.params = tpl.params;
    builderState.authType = tpl.authType;
    if (tpl.bearerToken !== undefined) builderState.bearerToken = tpl.bearerToken;
    builderState.headers = tpl.headers;
    builderState.bodyMode = tpl.bodyMode;
    builderState.bodyRows = tpl.bodyRows;
    builderState.bodyJson = tpl.bodyJson;
  } else {
    builderState.activeEditorTab = meta.method === "GET" ? (endpoint === "authorize" ? "params" : "auth") : "body";
    if (builderState.headers.length === 0 && meta.method === "POST") {
      builderState.headers = [{ enabled: true, key: "Content-Type", value: "application/x-www-form-urlencoded" }];
    }
    if (meta.method === "GET" && (endpoint === "profile" || endpoint === "products")) {
      builderState.authType = "bearer";
    }
  }
  renderHttpBuilder();
}

function ensureHttpBuilderMounted() {
  const nav = document.querySelector("#tab-tools .tools-nav");
  const tabTools = document.getElementById("tab-tools");
  if (!nav || !tabTools) return;
  if (!nav.querySelector('.tool-pill[data-tool="builder"]')) {
    const btn = document.createElement("button");
    btn.className = "tool-pill";
    btn.dataset.tool = "builder";
    btn.type = "button";
    btn.textContent = "Constructor HTTP (Postman / cURL)";
    const pkcePill = nav.querySelector('.tool-pill[data-tool="pkce"]');
    if (pkcePill && pkcePill.nextSibling) nav.insertBefore(btn, pkcePill.nextSibling);
    else nav.appendChild(btn);
  }
  if (!document.getElementById("tool-panel-builder")) {
    const art = document.createElement("article");
    art.id = "tool-panel-builder";
    art.className = "tool-panel card";
    tabTools.appendChild(art);
  }
}

function activateToolTab(toolName) {
  try {
    ensureHttpBuilderMounted();
    const targetName = toolName || "pkce";
    document.querySelectorAll("#tab-tools .tool-pill[data-tool]").forEach((p) => {
      const isAct = p.dataset.tool === targetName;
      p.classList.toggle("active", isAct);
      p.setAttribute("aria-selected", isAct ? "true" : "false");
    });
    document.querySelectorAll("#tab-tools .tool-panel").forEach((p) => {
      const isAct = p.id === `tool-panel-${targetName}`;
      p.classList.toggle("active", isAct);
      p.hidden = !isAct;
    });
    appState.activeTool = targetName;
    if (targetName === "builder") renderHttpBuilder();
  } catch (err) {
    console.error("activateToolTab error:", err);
  }
}

window.openLabStepInBuilder = function (labId, ep) {
  const flow = LAB_TO_GUIDE_MAP[labId] || "pkce";
  const endpoint = ep || mapLabStepToBuilderEp(labId, appState.labs[labId]?.selectedStep || 1);
  if (document.getElementById("tab-tools")) {
    document.querySelectorAll(".nav-tab[data-nav-route]").forEach((a) => a.classList.remove("active"));
    document.querySelector('.nav-tab[data-tab="tools"]')?.classList.add("active");
    document.getElementById("tab-labs")?.classList.remove("active");
    document.getElementById("tab-guides")?.classList.remove("active");
    document.getElementById("tab-endpoint")?.classList.remove("active");
    document.getElementById("tab-tools")?.classList.add("active");
    activateToolTab("builder");
    applyHttpBuilderPreset(flow, endpoint, false);
    window.scrollTo({ top: 0, behavior: "smooth" });
  } else {
    window.location.href = appUrl(`herramientas?tool=builder&flow=${encodeURIComponent(flow)}&ep=${encodeURIComponent(endpoint)}`);
  }
};

function computeBuilderFullUrl() {
  const base = (builderState.url || "").trim();
  const activeParams = builderState.params.filter((p) => p.enabled && p.key.trim());
  if (!activeParams.length) return base;
  const qs = activeParams
    .map((p) => `${encodeURIComponent(p.key.trim())}=${encodeURIComponent(p.value || "")}`)
    .join("&");
  return base.includes("?") ? `${base}&${qs}` : `${base}?${qs}`;
}

function computeBuilderHeaders() {
  const list = builderState.headers
    .filter((h) => h.enabled && h.key.trim())
    .map((h) => ({ key: h.key.trim(), value: h.value || "" }));
  if (builderState.authType === "bearer") {
    const cleanTok = (builderState.bearerToken || "").trim().replace(/^Bearer\s+/i, "");
    if (cleanTok) {
      const idx = list.findIndex((h) => h.key.toLowerCase() === "authorization");
      const val = `Bearer ${cleanTok}`;
      if (idx >= 0) list[idx].value = val;
      else list.unshift({ key: "Authorization", value: val });
    }
  } else if (builderState.authType === "basic") {
    const u = builderState.basicUser || "";
    const p = builderState.basicPass || "";
    if (u || p) {
      const b64 = btoa(unescape(encodeURIComponent(`${u}:${p}`)));
      const idx = list.findIndex((h) => h.key.toLowerCase() === "authorization");
      const val = `Basic ${b64}`;
      if (idx >= 0) list[idx].value = val;
      else list.unshift({ key: "Authorization", value: val });
    }
  }
  return list;
}

function generateBuilderExports() {
  const fullUrl = computeBuilderFullUrl();
  const headers = computeBuilderHeaders();
  const method = builderState.method || "GET";
  const bodyRows = builderState.bodyRows.filter((r) => r.enabled && r.key.trim());

  // 1. cURL (Linux / macOS)
  const curlLines = [`curl -X ${method} "${fullUrl}"`];
  headers.forEach((h) => {
    curlLines.push(`  -H "${h.key}: ${h.value}"`);
  });
  let bodyType = "";
  let bodyCopy = "";
  if (method !== "GET" && builderState.bodyMode === "urlencoded") {
    bodyType = "application/x-www-form-urlencoded";
    const bp = new URLSearchParams();
    bodyRows.forEach((r) => {
      bp.set(r.key.trim(), r.value || "");
      curlLines.push(`  --data-urlencode "${r.key.trim()}=${r.value || ""}"`);
    });
    bodyCopy = bp.toString();
  } else if (method !== "GET" && builderState.bodyMode === "json" && builderState.bodyJson.trim()) {
    bodyType = "application/json";
    bodyCopy = builderState.bodyJson.trim();
    const single = bodyCopy.replace(/\n/g, " ").replace(/'/g, "'\\''");
    curlLines.push(`  -d '${single}'`);
  }
  const curlStr = curlLines.join(" \\\n");

  // 2. PowerShell (Windows) - Invoke-RestMethod & curl.exe con backtick
  const psLines = [];
  if (headers.length) {
    psLines.push("$headers = @{");
    headers.forEach((h) => {
      psLines.push(`  "${h.key}" = "${String(h.value).replace(/"/g, '`"')}"`);
    });
    psLines.push("}");
  }
  if (method !== "GET" && builderState.bodyMode === "urlencoded" && bodyRows.length) {
    psLines.push("$body = @{");
    bodyRows.forEach((r) => {
      psLines.push(`  "${r.key.trim()}" = "${String(r.value || "").replace(/"/g, '`"')}"`);
    });
    psLines.push("}");
    psLines.push(`Invoke-RestMethod -Method Post -Uri "${fullUrl}" ${headers.length ? "-Headers $headers " : ""}-Body $body`);
  } else if (method !== "GET" && builderState.bodyMode === "json" && bodyCopy) {
    psLines.push(`$body = @'\n${bodyCopy}\n'@`);
    psLines.push(`Invoke-RestMethod -Method Post -Uri "${fullUrl}" ${headers.length ? "-Headers $headers " : ""}-ContentType "application/json" -Body $body`);
  } else {
    psLines.push(`Invoke-RestMethod -Method ${method === "GET" ? "Get" : "Post"} -Uri "${fullUrl}"${headers.length ? " -Headers $headers" : ""}`);
  }
  const psStr = psLines.join("\n");

  // 3. CMD (Windows) - una sola línea
  const cmdParts = [`curl.exe -X ${method} "${fullUrl}"`];
  headers.forEach((h) => {
    cmdParts.push(`-H "${h.key}: ${h.value}"`);
  });
  if (method !== "GET" && builderState.bodyMode === "urlencoded" && bodyCopy) {
    cmdParts.push(`-d "${bodyCopy}"`);
  } else if (method !== "GET" && builderState.bodyMode === "json" && bodyCopy) {
    const escaped = bodyCopy.replace(/\n/g, " ").replace(/"/g, '\\"');
    cmdParts.push(`-d "${escaped}"`);
  }
  const cmdStr = cmdParts.join(" ");

  // 4. Postman 4-line guide
  let pmAuth = "Type: No Auth";
  if (builderState.authType === "bearer") pmAuth = "Type: Bearer Token → pega solo el JWT (ej. eyJ...) sin escribir 'Bearer'";
  else if (builderState.authType === "basic") pmAuth = `Type: Basic Auth → Username: ${builderState.basicUser || "<client_id>"} | Password: ${builderState.basicPass ? "••••••" : "<secret>"}`;

  let pmBody = "Body: none";
  let pmBodyCopy = "";
  if (method !== "GET" && builderState.bodyMode === "urlencoded") {
    const pairs = bodyRows.map((r) => `${r.key.trim()}=${r.value || ""}`).join("\n");
    pmBody = `Body: x-www-form-urlencoded (${bodyRows.length} campo(s))`;
    pmBodyCopy = pairs;
  } else if (method !== "GET" && builderState.bodyMode === "json") {
    pmBody = "Body: raw → JSON";
    pmBodyCopy = builderState.bodyJson;
  }
  const pmHeaders = headers.length ? headers.map((h) => `${h.key}: ${h.value}`).join(" | ") : "Ninguno adicional";

  // 5. Python requests
  const pyLines = ["import requests", ""];
  const fn = method.toLowerCase();
  const hdrObj = {};
  headers.forEach((h) => {
    hdrObj[h.key] = h.value;
  });
  const pyArgs = [`"${builderState.url.trim()}"`];
  const activeParams = builderState.params.filter((p) => p.enabled && p.key.trim());
  if (activeParams.length) {
    const pObj = {};
    activeParams.forEach((p) => { pObj[p.key.trim()] = p.value || ""; });
    pyArgs.push(`params=${JSON.stringify(pObj, null, 2)}`);
  }
  if (Object.keys(hdrObj).length) {
    pyArgs.push(`headers=${JSON.stringify(hdrObj, null, 2)}`);
  }
  if (method !== "GET" && builderState.bodyMode === "urlencoded" && bodyRows.length) {
    const dObj = {};
    bodyRows.forEach((r) => { dObj[r.key.trim()] = r.value || ""; });
    pyArgs.push(`data=${JSON.stringify(dObj, null, 2)}`);
  } else if (method !== "GET" && builderState.bodyMode === "json" && builderState.bodyJson.trim()) {
    pyArgs.push(`json=${builderState.bodyJson.trim()}`);
  }
  pyLines.push(`resp = requests.${fn}(\n  ${pyArgs.join(",\n  ")}\n)`);
  pyLines.push("print(resp.status_code, resp.text)");
  const pyStr = pyLines.join("\n");

  const cleanBearer = (builderState.bearerToken || "").trim().replace(/^Bearer\s+/i, "");

  return { fullUrl, method, bodyType, bodyCopy, cleanBearer, curlStr, psStr, cmdStr, pmAuth, pmHeaders, pmBody, pmBodyCopy, pyStr };
}

function updateBuilderOutputOnly() {
  const outEl = document.getElementById("builder-export-area");
  const directEl = document.getElementById("builder-direct-url-box");
  const ex = generateBuilderExports();

  if (directEl) {
    const mCls = ex.method === "GET" ? "ch-res" : "ch-back";
    const openBtn = ex.method === "GET" ? `<a class="btn btn-primary btn-sm" href="${escapeHtml(ex.fullUrl)}" target="_blank" rel="noopener">Abrir en nueva pestaña ↗</a>` : "";
    const postBodyHtml = ex.method === "POST" && ex.bodyCopy
      ? `<div class="direct-sub-block"><div class="field-head"><span class="sub-label" style="margin:0">Body listo para copiar (<code>${escapeHtml(ex.bodyType)}</code>)</span><button class="btn-copy" type="button" ${registerCopy(ex.bodyCopy)}>Copiar Body</button></div><pre class="direct-url-pre">${escapeHtml(ex.bodyCopy)}</pre></div>`
      : "";
    const isApi = builderState.endpoint === "profile" || builderState.endpoint === "products";
    const apiHdrHtml = isApi
      ? `<div class="direct-sub-block"><div class="field-head"><span class="sub-label" style="margin:0">Header Authorization</span><button class="btn-copy" type="button" ${registerCopy(`Authorization: Bearer ${ex.cleanBearer || "<ACCESS_TOKEN>"}`)}>Copiar Header</button></div><pre class="direct-url-pre">${escapeHtml(`Authorization: Bearer ${ex.cleanBearer || "<ACCESS_TOKEN>"}`)}</pre></div>` +
        `<div class="direct-sub-block"><div class="field-head"><span class="sub-label" style="margin:0">Token solo (para Postman → Auth Type: Bearer Token)</span><button class="btn-copy" type="button" ${registerCopy(ex.cleanBearer || "<ACCESS_TOKEN>")}>Copiar Token</button></div><pre class="direct-url-pre">${escapeHtml(ex.cleanBearer || "<ACCESS_TOKEN>")}</pre></div>`
      : "";
    directEl.innerHTML = `
      <div class="field-head" style="margin-bottom:0.45rem">
        <div class="inline-row" style="margin:0;gap:0.45rem">
          <span class="ch-badge ${mCls}">${escapeHtml(ex.method)}</span>
          <span class="sub-label" style="margin:0">URL directa (Navegador / Postman)</span>
        </div>
        <div class="inline-row" style="margin:0;gap:0.4rem">
          <button class="btn-copy" type="button" ${registerCopy(ex.fullUrl)}>Copiar URL</button>
          ${openBtn}
        </div>
      </div>
      <pre class="direct-url-pre">${escapeHtml(ex.fullUrl)}</pre>
      ${postBodyHtml}${apiHdrHtml}`;
  }

  if (!outEl) return;
  let contentHtml = "";
  if (builderState.activeExportTab === "curl") {
    contentHtml = `
      <div class="field-head">
        <span class="sub-label" style="margin:0"><span class="os-badge os-linux">LINUX / MAC</span> cURL</span>
        <div class="inline-row" style="margin:0;gap:0.35rem">
          <button class="btn-copy" type="button" ${registerCopy(ex.curlStr)}>Copiar</button>
          <button class="btn-copy" type="button" ${registerDownload("oauth_request.sh", `#!/usr/bin/env bash\n${ex.curlStr}\n`, false)}>Descargar .sh</button>
        </div>
      </div>
      <pre>${escapeHtml(ex.curlStr)}</pre>`;
  } else if (builderState.activeExportTab === "ps") {
    contentHtml = `
      <div class="field-head">
        <span class="sub-label" style="margin:0"><span class="os-badge os-win">WINDOWS</span> PowerShell (Invoke-RestMethod)</span>
        <div class="inline-row" style="margin:0;gap:0.35rem">
          <button class="btn-copy" type="button" ${registerCopy(ex.psStr)}>Copiar</button>
          <button class="btn-copy" type="button" ${registerDownload("oauth_request.ps1", `${ex.psStr}\n`, true)}>Descargar .ps1</button>
        </div>
      </div>
      <pre>${escapeHtml(ex.psStr)}</pre>`;
  } else if (builderState.activeExportTab === "cmd") {
    contentHtml = `
      <div class="field-head">
        <span class="sub-label" style="margin:0"><span class="os-badge os-win">WINDOWS</span> CMD (una línea)</span>
        <div class="inline-row" style="margin:0;gap:0.35rem">
          <button class="btn-copy" type="button" ${registerCopy(ex.cmdStr)}>Copiar</button>
          <button class="btn-copy" type="button" ${registerDownload("oauth_request.bat", `@echo off\r\n${ex.cmdStr}\r\n`, true)}>Descargar .bat</button>
        </div>
      </div>
      <pre>${escapeHtml(ex.cmdStr)}</pre>`;
  } else if (builderState.activeExportTab === "postman") {
    const pmTxt = `Method: ${builderState.method}\nURL: ${ex.fullUrl}\nAuthorization: ${ex.pmAuth}\nHeaders: ${ex.pmHeaders}\nBody: ${ex.pmBody}\n${ex.pmBodyCopy ? `\nBody payload:\n${ex.pmBodyCopy}\n` : ""}`;
    contentHtml = `
      <div class="pm-guide-box">
        <div class="pm-guide-row"><strong>1. Method & URL:</strong> <code>${escapeHtml(builderState.method)}</code> <code>${escapeHtml(ex.fullUrl)}</code></div>
        <div class="pm-guide-row"><strong>2. Authorization:</strong> ${escapeHtml(ex.pmAuth)}</div>
        <div class="pm-guide-row"><strong>3. Headers:</strong> <code>${escapeHtml(ex.pmHeaders)}</code></div>
        <div class="pm-guide-row"><strong>4. Body:</strong> ${escapeHtml(ex.pmBody)}</div>
      </div>
      <div class="inline-row" style="margin-top:0.65rem;margin-bottom:0">
        <button class="btn btn-secondary btn-sm" type="button" ${registerCopy(ex.fullUrl)}>Copiar URL completa</button>
        ${ex.pmBodyCopy ? `<button class="btn btn-secondary btn-sm" type="button" ${registerCopy(ex.pmBodyCopy)}>Copiar Body</button>` : ""}
        <button class="btn btn-secondary btn-sm" type="button" ${registerDownload("postman_request.txt", pmTxt, false)}>Descargar guía .txt</button>
      </div>`;
  } else {
    contentHtml = `
      <div class="field-head">
        <span class="sub-label" style="margin:0"><span class="os-badge os-py">PYTHON</span> requests</span>
        <div class="inline-row" style="margin:0;gap:0.35rem">
          <button class="btn-copy" type="button" ${registerCopy(ex.pyStr)}>Copiar</button>
          <button class="btn-copy" type="button" ${registerDownload("oauth_request.py", `#!/usr/bin/env python3\n${ex.pyStr}\n`, false)}>Descargar .py</button>
        </div>
      </div>
      <pre>${escapeHtml(ex.pyStr)}</pre>`;
  }
  outEl.innerHTML = contentHtml;
}

function renderHttpBuilder() {
  const panel = document.getElementById("tool-panel-builder");
  if (!panel) return;

  const flowOptions = Object.entries(BUILDER_FLOWS)
    .map(([k, v]) => `<option value="${k}" ${builderState.flow === k ? "selected" : ""}>${escapeHtml(v.label)}</option>`)
    .join("");

  const epList = BUILDER_FLOWS[builderState.flow]?.endpoints || ["authorize"];
  const epOptions = epList
    .map((ep) => `<option value="${ep}" ${builderState.endpoint === ep ? "selected" : ""}>${escapeHtml(BUILDER_ENDPOINT_META[ep].label)}</option>`)
    .join("");

  const renderKvTable = (rows, kind) => `
    <table class="kv-table">
      <thead><tr><th style="width:32px"></th><th>Key</th><th>Value</th><th style="width:34px"></th></tr></thead>
      <tbody>
        ${rows
          .map(
            (r, idx) => `
          <tr>
            <td><input type="checkbox" ${r.enabled ? "checked" : ""} data-b-kv-toggle="${kind}:${idx}" /></td>
            <td><input type="text" value="${escapeHtml(r.key)}" placeholder="key" data-b-kv-key="${kind}:${idx}" /></td>
            <td><input type="text" value="${escapeHtml(r.value)}" placeholder="value" data-b-kv-val="${kind}:${idx}" /></td>
            <td><button class="btn-icon-del" type="button" title="Eliminar" data-b-kv-del="${kind}:${idx}">×</button></td>
          </tr>`
          )
          .join("")}
      </tbody>
    </table>
    <button class="btn btn-secondary btn-sm" type="button" data-b-kv-add="${kind}" style="margin-top:0.45rem">+ Agregar</button>`;

  let editorTabHtml = "";
  if (builderState.activeEditorTab === "params") {
    editorTabHtml = renderKvTable(builderState.params, "params");
  } else if (builderState.activeEditorTab === "auth") {
    editorTabHtml = `
      <div class="field-group" style="margin-top:0">
        <label for="b-auth-type">Tipo de Authorization</label>
        <select id="b-auth-type">
          <option value="none" ${builderState.authType === "none" ? "selected" : ""}>No Auth</option>
          <option value="bearer" ${builderState.authType === "bearer" ? "selected" : ""}>Bearer Token</option>
          <option value="basic" ${builderState.authType === "basic" ? "selected" : ""}>Basic Auth</option>
        </select>
      </div>
      ${
        builderState.authType === "bearer"
          ? `<div class="field-group"><label for="b-auth-bearer">Token (pega solo <code>eyJ...</code>; no escribas <code>Bearer</code>)</label><input id="b-auth-bearer" type="text" value="${escapeHtml(builderState.bearerToken)}" placeholder="eyJhbGciOiJIUzI1NiIs..." /></div>`
          : builderState.authType === "basic"
          ? `<div class="two-col-equal"><div class="field-group"><label for="b-auth-bu">Username / client_id</label><input id="b-auth-bu" type="text" value="${escapeHtml(builderState.basicUser)}" /></div><div class="field-group"><label for="b-auth-bp">Password / client_secret</label><input id="b-auth-bp" type="text" value="${escapeHtml(builderState.basicPass)}" /></div></div>`
          : `<p class="muted" style="font-size:0.82rem;margin:0.4rem 0 0">Sin cabecera Authorization automática.</p>`
      }`;
  } else if (builderState.activeEditorTab === "headers") {
    editorTabHtml = renderKvTable(builderState.headers, "headers");
  } else {
    editorTabHtml = `
      <div class="inline-row" style="margin-bottom:0.6rem">
        <label style="font-size:0.82rem"><input type="radio" name="b-body-mode" value="none" ${builderState.bodyMode === "none" ? "checked" : ""} /> none</label>
        <label style="font-size:0.82rem"><input type="radio" name="b-body-mode" value="urlencoded" ${builderState.bodyMode === "urlencoded" ? "checked" : ""} /> x-www-form-urlencoded</label>
        <label style="font-size:0.82rem"><input type="radio" name="b-body-mode" value="json" ${builderState.bodyMode === "json" ? "checked" : ""} /> raw JSON</label>
        ${builderState.bodyMode === "json" ? `<button class="btn btn-secondary btn-sm" type="button" id="b-fmt-json">Formatear JSON</button>` : ""}
      </div>
      ${
        builderState.bodyMode === "urlencoded"
          ? renderKvTable(builderState.bodyRows, "body")
          : builderState.bodyMode === "json"
          ? `<textarea id="b-body-json" rows="5" placeholder='{"refresh_token": "..."}'>${escapeHtml(builderState.bodyJson)}</textarea>`
          : `<p class="muted" style="font-size:0.82rem;margin:0">Esta petición no envía cuerpo (Body).</p>`
      }`;
  }

  const mCls = builderState.method === "GET" ? "method-get" : "method-post";

  panel.innerHTML = `
    <div class="card-head" style="margin-bottom:0.75rem">
      <div>
        <h2>Constructor HTTP (Postman / cURL)</h2>
        <p class="muted">Arma manualmente o carga una plantilla para copiar en Postman, cURL, PowerShell o Python.</p>
      </div>
      <button class="btn btn-secondary btn-sm btn-tool-info" type="button" data-action="open-tool-instructions" data-tool-id="builder">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
        <span>Instrucciones</span>
      </button>
    </div>

    <div class="builder-top-bar">
      <div class="field-group" style="margin:0">
        <label for="b-flow">Flujo</label>
        <select id="b-flow">${flowOptions}</select>
      </div>
      <div class="field-group" style="margin:0">
        <label for="b-ep">Paso / Endpoint</label>
        <select id="b-ep">${epOptions}</select>
      </div>
      <div class="field-group" style="margin:0">
        <label for="b-env">Entorno</label>
        <select id="b-env">
          <option value="local" ${builderState.env === "local" ? "selected" : ""}>Local (:8000 / :8001)</option>
          <option value="web" ${builderState.env === "web" ? "selected" : ""}>Web (GitHub Pages)</option>
          <option value="custom" ${builderState.env === "custom" ? "selected" : ""}>Personalizado (URLs manuales)</option>
        </select>
      </div>
    </div>

    <div id="b-custom-env-box" class="custom-env-box ${builderState.env === "custom" ? "" : "hidden"}">
      <div class="form-grid-3" style="margin-bottom:0">
        <div><label for="b-custom-auth">Auth Server Base URL</label><input id="b-custom-auth" type="text" value="${escapeHtml(builderState.customAuth)}" placeholder="http://172.29.81.80:8000" /></div>
        <div><label for="b-custom-res">Resource Server Base URL</label><input id="b-custom-res" type="text" value="${escapeHtml(builderState.customRes)}" placeholder="http://172.29.81.80:8001" /></div>
        <div><label for="b-custom-redir">redirect_uri</label><input id="b-custom-redir" type="text" value="${escapeHtml(builderState.customRedir)}" placeholder="http://172.29.81.80:8000/callback" /></div>
      </div>
    </div>

    <div class="builder-grid">
      <div class="builder-pane">
        <div class="builder-url-bar">
          <select id="b-method" class="builder-method-sel ${mCls}">
            <option value="GET" ${builderState.method === "GET" ? "selected" : ""}>GET</option>
            <option value="POST" ${builderState.method === "POST" ? "selected" : ""}>POST</option>
          </select>
          <input id="b-url" type="text" value="${escapeHtml(builderState.url)}" />
        </div>

        <div class="inline-row" style="margin:0.65rem 0">
          <button class="btn btn-secondary btn-sm" type="button" id="b-load-tpl">Cargar plantilla del paso</button>
          <button class="btn btn-secondary btn-sm" type="button" id="b-load-student">Traer mis datos de estudiante</button>
        </div>

        <div class="builder-tabs" role="tablist">
          <button class="builder-tab ${builderState.activeEditorTab === "params" ? "active" : ""}" type="button" data-b-etab="params">Params (${builderState.params.filter((p) => p.enabled && p.key).length})</button>
          <button class="builder-tab ${builderState.activeEditorTab === "auth" ? "active" : ""}" type="button" data-b-etab="auth">Auth</button>
          <button class="builder-tab ${builderState.activeEditorTab === "headers" ? "active" : ""}" type="button" data-b-etab="headers">Headers (${builderState.headers.filter((h) => h.enabled && h.key).length})</button>
          <button class="builder-tab ${builderState.activeEditorTab === "body" ? "active" : ""}" type="button" data-b-etab="body">Body</button>
        </div>

        <div class="builder-tab-body">${editorTabHtml}</div>
      </div>

      <div class="builder-pane">
        <div id="builder-direct-url-box" class="direct-url-box"></div>
        <div class="builder-tabs" role="tablist">
          <button class="builder-tab ${builderState.activeExportTab === "curl" ? "active" : ""}" type="button" data-b-xtab="curl">cURL (Linux/Mac)</button>
          <button class="builder-tab ${builderState.activeExportTab === "ps" ? "active" : ""}" type="button" data-b-xtab="ps">PowerShell</button>
          <button class="builder-tab ${builderState.activeExportTab === "cmd" ? "active" : ""}" type="button" data-b-xtab="cmd">CMD</button>
          <button class="builder-tab ${builderState.activeExportTab === "python" ? "active" : ""}" type="button" data-b-xtab="python">Python</button>
          <button class="builder-tab ${builderState.activeExportTab === "postman" ? "active" : ""}" type="button" data-b-xtab="postman">Para Postman</button>
        </div>
        <div id="builder-export-area" class="builder-export-area"></div>
      </div>
    </div>
  `;

  updateBuilderOutputOnly();
  bindBuilderEvents(panel);
}

function bindBuilderEvents(panel) {
  panel.querySelector("#b-flow")?.addEventListener("change", (e) => {
    applyHttpBuilderPreset(e.target.value, null, false);
  });
  panel.querySelector("#b-ep")?.addEventListener("change", (e) => {
    applyHttpBuilderPreset(builderState.flow, e.target.value, false);
  });
  panel.querySelector("#b-env")?.addEventListener("change", (e) => {
    const val = e.target.value;
    builderState.env = val === "web" ? "web" : val === "custom" ? "custom" : "local";
    saveBuilderCustomEnv();
    renderAutoTestScript(document.getElementById("auto-script-flow")?.value || "pkce", appState.centerOs || "sh");
    builderState.url = getBuilderBaseUrl(builderState.endpoint, builderState.env);
    builderState.params.forEach((p) => {
      if (p.key === "redirect_uri") p.value = getBuilderRedirectUri(builderState.env);
    });
    builderState.bodyRows.forEach((r) => {
      if (r.key === "redirect_uri") r.value = getBuilderRedirectUri(builderState.env);
    });
    renderHttpBuilder();
  });
  const onCustomEnvInput = () => {
    builderState.customAuth = panel.querySelector("#b-custom-auth")?.value || "";
    builderState.customRes = panel.querySelector("#b-custom-res")?.value || "";
    builderState.customRedir = panel.querySelector("#b-custom-redir")?.value || "";
    saveBuilderCustomEnv();
    renderAutoTestScript(document.getElementById("auto-script-flow")?.value || "pkce", appState.centerOs || "sh");
    if (builderState.env === "custom") {
      builderState.url = getBuilderBaseUrl(builderState.endpoint, "custom");
      const urlInput = panel.querySelector("#b-url");
      if (urlInput) urlInput.value = builderState.url;
      builderState.params.forEach((p) => {
        if (p.key === "redirect_uri") p.value = getBuilderRedirectUri("custom");
      });
      builderState.bodyRows.forEach((r) => {
        if (r.key === "redirect_uri") r.value = getBuilderRedirectUri("custom");
      });
      updateBuilderOutputOnly();
    }
  };
  panel.querySelector("#b-custom-auth")?.addEventListener("input", onCustomEnvInput);
  panel.querySelector("#b-custom-res")?.addEventListener("input", onCustomEnvInput);
  panel.querySelector("#b-custom-redir")?.addEventListener("input", onCustomEnvInput);
  panel.querySelector("#b-method")?.addEventListener("change", (e) => {
    builderState.method = e.target.value;
    renderHttpBuilder();
  });
  panel.querySelector("#b-url")?.addEventListener("input", (e) => {
    builderState.url = e.target.value;
    updateBuilderOutputOnly();
  });
  panel.querySelector("#b-load-tpl")?.addEventListener("click", () => {
    applyHttpBuilderPreset(builderState.flow, builderState.endpoint, true);
  });
  panel.querySelector("#b-load-student")?.addEventListener("click", () => {
    const stu = getStudent();
    if (!stu.email || !stu.passwordHash) {
      return alert("Configura primero tu correo institucional y código único en el botón Estudiante.");
    }
    let updated = false;
    builderState.bodyRows.forEach((r) => {
      if (r.key === "username") { r.value = stu.username; updated = true; }
      if (r.key === "password") { r.value = stu.passwordHash; updated = true; }
      if (r.key === "email") { r.value = stu.email; updated = true; }
    });
    if (builderState.authType === "basic") {
      builderState.basicUser = stu.username;
      builderState.basicPass = stu.passwordHash;
      updated = true;
    }
    if (!updated) {
      builderState.params.push({ enabled: true, key: "username", value: stu.username });
    }
    renderHttpBuilder();
  });

  panel.querySelectorAll("[data-b-etab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      builderState.activeEditorTab = btn.dataset.bEtab;
      renderHttpBuilder();
    });
  });
  panel.querySelectorAll("[data-b-xtab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      builderState.activeExportTab = btn.dataset.bXtab;
      renderHttpBuilder();
    });
  });

  const getKvList = (kind) => (kind === "params" ? builderState.params : kind === "headers" ? builderState.headers : builderState.bodyRows);
  panel.querySelectorAll("[data-b-kv-toggle]").forEach((el) => {
    el.addEventListener("change", () => {
      const [kind, idx] = el.dataset.bKvToggle.split(":");
      getKvList(kind)[Number(idx)].enabled = el.checked;
      updateBuilderOutputOnly();
    });
  });
  panel.querySelectorAll("[data-b-kv-key]").forEach((el) => {
    el.addEventListener("input", () => {
      const [kind, idx] = el.dataset.bKvKey.split(":");
      getKvList(kind)[Number(idx)].key = el.value;
      updateBuilderOutputOnly();
    });
  });
  panel.querySelectorAll("[data-b-kv-val]").forEach((el) => {
    el.addEventListener("input", () => {
      const [kind, idx] = el.dataset.bKvVal.split(":");
      getKvList(kind)[Number(idx)].value = el.value;
      updateBuilderOutputOnly();
    });
  });
  panel.querySelectorAll("[data-b-kv-del]").forEach((el) => {
    el.addEventListener("click", () => {
      const [kind, idx] = el.dataset.bKvDel.split(":");
      getKvList(kind).splice(Number(idx), 1);
      renderHttpBuilder();
    });
  });
  panel.querySelectorAll("[data-b-kv-add]").forEach((el) => {
    el.addEventListener("click", () => {
      getKvList(el.dataset.bKvAdd).push({ enabled: true, key: "", value: "" });
      renderHttpBuilder();
    });
  });

  panel.querySelector("#b-auth-type")?.addEventListener("change", (e) => {
    builderState.authType = e.target.value;
    renderHttpBuilder();
  });
  panel.querySelector("#b-auth-bearer")?.addEventListener("input", (e) => {
    builderState.bearerToken = e.target.value;
    updateBuilderOutputOnly();
  });
  panel.querySelector("#b-auth-bu")?.addEventListener("input", (e) => {
    builderState.basicUser = e.target.value;
    updateBuilderOutputOnly();
  });
  panel.querySelector("#b-auth-bp")?.addEventListener("input", (e) => {
    builderState.basicPass = e.target.value;
    updateBuilderOutputOnly();
  });

  panel.querySelectorAll('input[name="b-body-mode"]').forEach((r) => {
    r.addEventListener("change", () => {
      builderState.bodyMode = r.value;
      renderHttpBuilder();
    });
  });
  panel.querySelector("#b-body-json")?.addEventListener("input", (e) => {
    builderState.bodyJson = e.target.value;
    updateBuilderOutputOnly();
  });
  panel.querySelector("#b-fmt-json")?.addEventListener("click", () => {
    try {
      const parsed = JSON.parse(builderState.bodyJson || "{}");
      builderState.bodyJson = JSON.stringify(parsed, null, 2);
      renderHttpBuilder();
    } catch {
      alert("El contenido actual no es JSON válido.");
    }
  });
}
