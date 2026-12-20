"use strict";

const AUTH_URL = window.location.origin;
const RES_URL = `${window.location.protocol}//${window.location.hostname}:8001`;
const STUDENT_STORAGE_KEY = "oauth_lab_student";
const THEME_STORAGE_KEY = "oauth_lab_theme";

const appState = {
  activeTab: "labs",
  activeTool: "pkce",
  labViewMode: "grid", // "grid" | "detail"
  activeLab: "lab1",
  detailTab: "action", // "action" | "hints" | "security"
  snippetEp: "authorize",
  stepHints: {},
  student: { email: "", username: "", passwordHash: "", registered: false },
  labs: {
    lab1: {
      clientId: "lab-web-client",
      clientSecret: "lab-web-secret",
      redirectUri: `${AUTH_URL}/callback`,
      scope: "profile:read products:read",
      state: randomHex(12),
      code: "",
      lastUsedCode: "",
      accessToken: "",
      refreshToken: "",
      tokenType: "",
      expiresIn: "",
      grantedScope: "",
      apiProfile: null,
      apiProducts: null,
      selectedStep: 1,
      challengeResult: null,
    },
    lab2: {
      clientId: "lab-pkce-client",
      clientSecret: "",
      redirectUri: `${AUTH_URL}/callback`,
      scope: "profile:read products:read",
      state: randomHex(12),
      codeVerifier: "",
      codeChallenge: "",
      code: "",
      lastUsedCode: "",
      accessToken: "",
      refreshToken: "",
      tokenType: "",
      expiresIn: "",
      grantedScope: "",
      refreshResult: null,
      apiProfile: null,
      apiProducts: null,
      selectedStep: 1,
      challengeResult: null,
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
      apiProducts: null,
      selectedStep: 1,
      challengeResult: null,
    },
    lab4: {
      clientId: "lab-implicit-client",
      redirectUri: `${AUTH_URL}/callback`,
      scope: "profile:read products:read",
      state: randomHex(12),
      accessToken: "",
      refreshToken: "",
      tokenType: "",
      expiresIn: "",
      grantedScope: "",
      apiProfile: null,
      selectedStep: 1,
      challengeResult: null,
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
      apiProfile: null,
      selectedStep: 1,
      challengeResult: null,
    },
    lab6: {
      clientId: "lab-device-client",
      scope: "profile:read products:read",
      deviceCode: "",
      userCode: "",
      verificationUri: "",
      verificationUriComplete: "",
      interval: 5,
      expiresInDevice: "",
      pollResult: null,
      accessToken: "",
      refreshToken: "",
      tokenType: "",
      expiresIn: "",
      grantedScope: "",
      apiProfile: null,
      apiProducts: null,
      selectedStep: 1,
      challengeResult: null,
    },
  },
};

const LAB_DEFS = {
  lab1: {
    title: "Lab 1 — Authorization Code",
    badge: { text: "Estándar", cls: "badge-blue" },
    actors: ["Client (Backend)", "Auth Server", "User", "Resource Server"],
    securityNotes: [
      "Usar siempre HTTPS en producción para proteger codes, credenciales y tokens.",
      "Validar el parámetro state al recibir el callback para mitigar CSRF.",
      "Proteger client_secret únicamente en el backend (nunca en navegador/app móvil).",
      "Los authorization codes deben ser de vida corta (máx. 10 min) y de un solo uso.",
    ],
    debugTips: [
      "401 Unauthorized: falta Authorization: Bearer, el JWT expiró (300s) o fue alterado.",
      "400 invalid_grant en /token: el code ya fue usado (single-use) o redirect_uri no coincide.",
      "POST /token canjea el code inicial; POST /refresh renueva usando refresh_token.",
    ],
    examKeyPoints: [
      "Usa client_secret solo en el backend (cliente confidencial) al llamar a POST /token.",
      "El authorization_code es de vida corta y un solo uso; state protege contra CSRF.",
      "Emite access_token + refresh_token para renovar sesiones sin pedir login otra vez.",
    ],
  },
  lab2: {
    title: "Lab 2 — Authorization Code + PKCE",
    badge: { text: "Recomendado", cls: "badge-green" },
    actors: ["Client (Público)", "Auth Server", "User", "Resource Server"],
    securityNotes: [
      "Usar siempre code_challenge_method=S256 (nunca 'plain').",
      "Generar code_verifier aleatorio de 43–128 chars y enviarlo solo en POST /token.",
      "OAuth 2.1 recomienda PKCE incluso para clientes confidenciales.",
      "Rotar refresh_token en cada llamada a POST /refresh.",
    ],
    debugTips: [
      "400 invalid_grant: el code_verifier no coincide con el code_challenge (S256).",
      "400 en /authorize: se rechaza code_challenge_method=plain; siempre debe ser S256.",
      "POST /token usa code + code_verifier; POST /refresh usa refresh_token para rotar tokens.",
    ],
    examKeyPoints: [
      "code_challenge = Base64URL(SHA-256(code_verifier)) sin padding y con método S256.",
      "El code_verifier nunca viaja en el navegador; solo en el back-channel POST /token.",
      "OAuth 2.1 recomienda PKCE para clientes públicos y confidenciales.",
    ],
  },
  lab3: {
    title: "Lab 3 — Client Credentials",
    badge: { text: "M2M", cls: "badge-amber" },
    actors: ["Client (M2M)", "Auth Server", "Resource Server"],
    securityNotes: [
      "Uso exclusivo para clientes confidenciales (servidor a servidor); nunca en navegador.",
      "Rotar periódicamente client_secret y guardarlo en variables de entorno.",
      "NO involucra usuario final y NO emite refresh_token.",
      "Aplicar principio de menor privilegio asignando solo los scopes mínimos.",
    ],
    debugTips: [
      "403 Forbidden en /api/profile: lab-m2m-client solo tiene scope products:read.",
      "No hay refresh_token porque el cliente M2M solicita un nuevo token a POST /token cuando expira.",
      "401 invalid_client: client_id o client_secret incorrectos.",
    ],
    examKeyPoints: [
      "Flujo máquina a máquina (M2M) sin usuario final ni /authorize.",
      "Nunca emite refresh_token y solo debe usarse en clientes confidenciales.",
      "Aplicar menor privilegio asignando únicamente los scopes necesarios.",
    ],
  },
  lab4: {
    title: "Lab 4 — Implicit Flow",
    badge: { text: "DEPRECATED", cls: "badge-red" },
    actors: ["Client (SPA)", "Auth Server", "User"],
    securityNotes: [
      "Deprecado en favor de Authorization Code + PKCE y eliminado en OAuth 2.1.",
      "El access_token queda expuesto en el fragmento # de la URL (historial, Referer, open redirectors).",
      "No emite refresh_token para limitar el impacto de exposición en el navegador.",
      "Vulnerable a inyección de tokens (token substitution).",
    ],
    debugTips: [
      "No hay refresh_token: emitirlo en el fragmento # agravaría el riesgo de robo.",
      "401 Unauthorized: verifica que el access_token del fragmento # no esté truncado.",
      "Eliminado en OAuth 2.1; su reemplazo es Authorization Code + PKCE.",
    ],
    examKeyPoints: [
      "Usa response_type=token y devuelve el access_token en el fragmento # de la URL.",
      "No usa authorization_code ni emite refresh_token.",
      "Deprecado y eliminado en OAuth 2.1 por exposición del token en el navegador.",
    ],
  },
  lab5: {
    title: "Lab 5 — Resource Owner Password",
    badge: { text: "DEPRECATED", cls: "badge-red" },
    actors: ["User", "Client", "Auth Server"],
    securityNotes: [
      "Deprecado en favor de Authorization Code + PKCE y eliminado en OAuth 2.1.",
      "El cliente accede directamente a la contraseña del usuario, rompiendo la delegación.",
      "No soporta MFA interactivo ni proveedores federados (SSO/OIDC).",
      "Solo válido en migraciones legacy específicas.",
    ],
    debugTips: [
      "401 invalid_grant: el usuario no está configurado o el hash SHA-256 no coincide.",
      "401/403 en :8001: verifica el Bearer token y que el scope incluya profile:read.",
      "Si un atacante compromete al cliente, obtiene las credenciales del usuario.",
    ],
    examKeyPoints: [
      "Usa grant_type=password enviando username y password directo a POST /token.",
      "El cliente accede directamente a la contraseña del usuario (alto riesgo).",
      "Deprecado y eliminado en OAuth 2.1; solo aceptable en migraciones legacy.",
    ],
  },
  lab6: {
    title: "Lab 6 — Device Code (RFC 8628)",
    badge: { text: "RFC 8628", cls: "badge-blue" },
    actors: ["Client (TV / CLI)", "Auth Server", "User (Otro dispositivo)"],
    securityNotes: [
      "Generar user_code corto con alta entropía y sin caracteres ambiguos (0/O, 1/I).",
      "Aplicar rate limiting al polling respetando el parámetro interval (slow_down).",
      "Establecer expiración razonable (ej. 900s / 15 min).",
      "Mostrar claramente al usuario la verification_uri completa contra phishing.",
    ],
    debugTips: [
      "400 authorization_pending: normal mientras el usuario no apruebe el user_code en /device.",
      "400 slow_down: hiciste polling antes de cumplir el interval (5s).",
      "400 access_denied / expired_token: el usuario rechazó o expiró el código.",
    ],
    examKeyPoints: [
      "Diseñado para dispositivos sin navegador o entrada limitada (Smart TV, CLI, IoT).",
      "Separa el dispositivo que hace polling (device_code) del navegador donde se aprueba (user_code).",
      "Respeta interval y usa grant_type=urn:ietf:params:oauth:grant-type:device_code.",
    ],
  },
};

/* ---------- Utilidades ---------- */
function randomHex(bytes = 12) {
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
    atob(padded)
      .split("")
      .map((c) => "%" + ("00" + c.charCodeAt(0).toString(16)).slice(-2))
      .join("")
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

/* ---------- Tema Claro / Oscuro ---------- */
function applyTheme(theme) {
  const t = theme === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", t);
  localStorage.setItem(THEME_STORAGE_KEY, t);
  const icon = document.getElementById("theme-icon");
  if (icon) icon.textContent = t === "light" ? "🌙" : "☀️";
}

function initTheme() {
  const saved = localStorage.getItem(THEME_STORAGE_KEY) || "dark";
  applyTheme(saved);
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
    appState.labs.lab5.username = "";
    appState.labs.lab5.password = "";
  }
  syncSnippetsFromActiveLab();
  if (appState.labViewMode === "detail") renderLabDetail();
}

function loadStudentFromStorage() {
  try {
    const raw = localStorage.getItem(STUDENT_STORAGE_KEY);
    if (!raw) return;
    const parsed = JSON.parse(raw);
    if (parsed && parsed.email && parsed.username && parsed.passwordHash) {
      appState.student = {
        email: parsed.email,
        username: parsed.username,
        passwordHash: parsed.passwordHash,
        registered: true,
      };
      window.OAuthMockServer.registerStudent({
        email: parsed.email,
        password_hash: parsed.passwordHash,
      });
      applyStudentToUi();
    }
  } catch {
    // Ignorar storage inválido
  }
}

window.openStudentModal = function () {
  const { email, username } = appState.student;
  openOAuthModal(
    "Configurar estudiante",
    `
      <div class="modal-meta">
        Calcula localmente <code>SHA256("DEVSECGR2SW" + email + codigo_unico)</code> y lo guarda solo en tu navegador (<code>localStorage</code>).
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
};

/* ---------- Modal genérico ---------- */
function closeOAuthModal() {
  document.getElementById("oauth-modal")?.classList.add("hidden");
}

function openOAuthModal(title, htmlContent) {
  document.getElementById("modal-title").textContent = title;
  document.getElementById("modal-body").innerHTML = htmlContent;
  document.getElementById("oauth-modal").classList.remove("hidden");
}

/* ---------- Pasos y Pistas por Lab ---------- */
function getStepHints(labId, stepNum) {
  const map = {
    lab1: {
      1: ["Envía response_type=code, client_id, redirect_uri y state a GET /authorize.", "state es aleatorio para prevenir CSRF.", "Haz clic en 'Abrir /authorize'."],
      2: ["El usuario ingresa su username y hash SHA-256.", "Fórmula: SHA256('DEVSECGR2SW' + email + codigo_unico).", "Configura tu estudiante arriba y presiona Autorizar."],
      3: ["Auth Server responde 302 hacia /callback?code=...&state=....", "El code dura máximo 10 min y es de un solo uso.", "El modal captura el code automáticamente."],
      4: ["El backend envía grant_type=authorization_code, code y client_secret a POST /token.", "client_secret nunca debe exponerse en el navegador.", "Haz clic en 'Ejecutar POST /token'."],
      5: ["Recibes access_token (JWT HS256), expires_in y refresh_token.", "Inspecciona el JWT en Herramientas → Decodificador JWT.", "Verifica el scope 'profile:read products:read'."],
      6: ["Envía Authorization: Bearer <access_token> al Resource Server.", "/api/profile pide profile:read; /api/products pide products:read.", "Usa los botones GET /api/profile y GET /api/products."],
    },
    lab2: {
      1: ["Genera code_verifier (43–128 chars) y code_challenge = Base64URL(SHA256(code_verifier)).", "Evita que un atacante que intercepte el code pueda canjearlo.", "Presiona 'Generar Par PKCE'."],
      2: ["En GET /authorize viaja code_challenge con método S256 (nunca plain).", "code_verifier queda guardado solo en el cliente.", "Haz clic en 'Abrir /authorize con PKCE'."],
      3: ["Autentícate con tu estudiante y su hash SHA-256.", "El Auth Server asocia code_challenge al code emitido.", "Autoriza en el modal."],
      4: ["Recibes ?code=...&state=... en /callback.", "Valida que state coincida para evitar CSRF.", "El code queda guardado automáticamente."],
      5: ["Envía grant_type=authorization_code, code y code_verifier a POST /token.", "El servidor verifica SHA256(code_verifier) === code_challenge.", "Presiona 'Ejecutar POST /token (PKCE)'."],
      6: ["Renueva el access_token enviando refresh_token a POST /refresh (con rotación).", "Luego consulta /api/profile y /api/products.", "Prueba 'Probar POST /refresh' y los endpoints de API."],
    },
    lab3: {
      1: ["Envía grant_type=client_credentials, client_id y client_secret a POST /token.", "No hay usuario ni /authorize; es máquina a máquina.", "Haz clic en 'Ejecutar POST /token (M2M)'."],
      2: ["Recibes access_token con scope products:read.", "NO se emite refresh_token en Client Credentials.", "Confirma que refresh_token no existe."],
      3: ["Llama a GET /api/products con Bearer <access_token>.", "Llamar a /api/profile devolvería 403 Forbidden por falta de scope.", "Presiona 'GET /api/products'."],
    },
    lab4: {
      1: ["Envía response_type=token a GET /authorize.", "No solicita authorization_code intermedio.", "Haz clic en 'Abrir /authorize (Implicit)'."],
      2: ["Inicia sesión con tu estudiante y hash SHA-256.", "El Auth Server emitirá el token directamente en la URL.", "Autoriza en el modal."],
      3: ["El token llega en el fragmento #access_token=... (solo lectura en JS).", "No emite refresh_token por riesgo de exposición en URL.", "Prueba 'GET /api/profile'."],
    },
    lab5: {
      1: ["El usuario entrega username y password directamente al cliente.", "Rompe la delegación de OAuth y expone credenciales.", "Configura tu estudiante arriba para pre-rellenar."],
      2: ["El cliente envía grant_type=password, username y password a POST /token.", "Si el hash es incorrecto devuelve 401 invalid_grant.", "Presiona 'Ejecutar POST /token (ROPC)'."],
      3: ["Recibes access_token y refresh_token en JSON.", "Usa el access_token para consultar GET /api/profile.", "Presiona 'GET /api/profile'."],
    },
    lab6: {
      1: ["El dispositivo solicita códigos en POST /device/code.", "Envía client_id y scope sin intervención del usuario aún.", "Haz clic en 'Solicitar POST /device/code'."],
      2: ["Recibes device_code, user_code, verification_uri e interval (5s).", "device_code es secreto; user_code se muestra al usuario.", "Revisa el user_code generado."],
      3: ["Muestra en pantalla el user_code y la verification_uri.", "El usuario aprobará desde otro dispositivo con navegador.", "Continúa al paso 4."],
      4: ["Abre /device, ingresa user_code, autentícate y pulsa Autorizar.", "Si rechazas, el polling devolverá access_denied.", "Haz clic en 'Abrir /device para autorizar'."],
      5: ["Haz polling a POST /token con grant_type=urn:ietf:params:oauth:grant-type:device_code.", "Antes de aprobar devuelve 400 authorization_pending (o slow_down si <5s).", "Prueba polling antes y después de aprobar."],
      6: ["Una vez aprobado devuelve access_token y refresh_token.", "Usa el access_token en /api/profile y /api/products.", "Prueba ambos endpoints."],
    },
  };
  return (map[labId] && map[labId][stepNum]) || ["Revisa los parámetros.", "Verifica tu estudiante.", "Ejecuta la acción."];
}

function getLabSteps(labId) {
  const st = appState.labs[labId];
  const u = appState.student.username || "<tu.usuario>";
  const p = appState.student.passwordHash || "SHA256('DEVSECGR2SW' + email + codigo_unico)";

  if (labId === "lab1") {
    return [
      {
        num: 1, title: "Authorization Request", dir: "req", arrow: "Client → Auth Server",
        method: "GET", endpoint: `${AUTH_URL}/authorize`,
        payload: { response_type: "code", client_id: st.clientId, redirect_uri: st.redirectUri, scope: st.scope, state: st.state },
        done: Boolean(st.code),
        actionHtml: `<button class="btn btn-primary btn-sm" onclick="openAuthorizePopup('lab1')">Abrir /authorize</button>`,
      },
      {
        num: 2, title: "User Authentication", dir: "req", arrow: "User → Auth Server",
        method: "POST", endpoint: `${AUTH_URL}/authorize`,
        payload: { username: u, password: p, client_id: st.clientId, state: st.state },
        done: Boolean(st.code),
      },
      {
        num: 3, title: "Authorization Code", dir: "res", arrow: "Auth Server → Client",
        method: "302 Found", endpoint: `${st.redirectUri}?code=...&state=${st.state}`,
        payload: { code: st.code || "(pendiente de login)", state: st.state },
        done: Boolean(st.code),
      },
      {
        num: 4, title: "Token Exchange", dir: "req", arrow: "Client → Auth Server",
        method: "POST", endpoint: `${AUTH_URL}/token`,
        payload: { grant_type: "authorization_code", code: st.code || "<CODE>", redirect_uri: st.redirectUri, client_id: st.clientId, client_secret: st.clientSecret },
        done: Boolean(st.accessToken),
        actionHtml: `<button class="btn btn-primary btn-sm" onclick="exchangeToken('lab1')">Ejecutar POST /token</button>`,
      },
      {
        num: 5, title: "Access Token + Refresh", dir: "res", arrow: "Auth Server → Client",
        method: "200 OK", endpoint: `${AUTH_URL}/token`,
        payload: st.accessToken ? { access_token: st.accessToken, token_type: st.tokenType, expires_in: st.expiresIn, scope: st.grantedScope, refresh_token: st.refreshToken } : { info: "Ejecuta el paso 4." },
        done: Boolean(st.accessToken),
      },
      {
        num: 6, title: "API Request", dir: "req", arrow: "Client → Resource Server",
        method: "GET", endpoint: `${RES_URL}/api/profile | /api/products`,
        payload: { profile: st.apiProfile || "(sin consultar)", products: st.apiProducts || "(sin consultar)" },
        done: Boolean(st.apiProfile || st.apiProducts),
        actionHtml: `
          <button class="btn btn-green btn-sm" onclick="callResourceApi('lab1', '/api/profile')">GET /api/profile</button>
          <button class="btn btn-green btn-sm" onclick="callResourceApi('lab1', '/api/products')">GET /api/products</button>`,
      },
    ];
  }

  if (labId === "lab2") {
    return [
      {
        num: 1, title: "Generate PKCE Pair", dir: "req", arrow: "Client (Local)",
        method: "LOCAL", endpoint: "Web Crypto SHA-256 + Base64URL",
        payload: { code_verifier: st.codeVerifier || "(no generado)", code_challenge: st.codeChallenge || "(no generado)", code_challenge_method: "S256" },
        done: Boolean(st.codeChallenge),
        actionHtml: `<button class="btn btn-primary btn-sm" onclick="generateLab2Pkce()">Generar Par PKCE</button>`,
      },
      {
        num: 2, title: "Authorization Request", dir: "req", arrow: "Client → Auth Server",
        method: "GET", endpoint: `${AUTH_URL}/authorize`,
        payload: { response_type: "code", client_id: st.clientId, redirect_uri: st.redirectUri, scope: st.scope, state: st.state, code_challenge: st.codeChallenge || "<CODE_CHALLENGE>", code_challenge_method: "S256" },
        done: Boolean(st.code),
        actionHtml: `<button class="btn btn-primary btn-sm" onclick="openAuthorizePopup('lab2')">Abrir /authorize con PKCE</button>`,
      },
      {
        num: 3, title: "User Authentication", dir: "req", arrow: "User → Auth Server",
        method: "POST", endpoint: `${AUTH_URL}/authorize`,
        payload: { username: u, password: p, code_challenge: st.codeChallenge || "<CODE_CHALLENGE>", code_challenge_method: "S256" },
        done: Boolean(st.code),
      },
      {
        num: 4, title: "Authorization Code", dir: "res", arrow: "Auth Server → Client",
        method: "302 Found", endpoint: `${st.redirectUri}?code=...&state=${st.state}`,
        payload: { code: st.code || "(pendiente de login)", state: st.state },
        done: Boolean(st.code),
      },
      {
        num: 5, title: "Token Exchange (Verifier)", dir: "req", arrow: "Client → Auth Server",
        method: "POST", endpoint: `${AUTH_URL}/token`,
        payload: { grant_type: "authorization_code", client_id: st.clientId, code: st.code || "<CODE>", redirect_uri: st.redirectUri, code_verifier: st.codeVerifier || "<CODE_VERIFIER>" },
        done: Boolean(st.accessToken),
        actionHtml: `<button class="btn btn-primary btn-sm" onclick="exchangeToken('lab2')">Ejecutar POST /token (PKCE)</button>`,
      },
      {
        num: 6, title: "Tokens, Refresh & API", dir: "res", arrow: "Auth ↔ Resource Server",
        method: "200 OK", endpoint: `${AUTH_URL}/refresh · ${RES_URL}/api/*`,
        payload: {
          tokens: st.accessToken ? { access_token: st.accessToken, token_type: st.tokenType, expires_in: st.expiresIn, scope: st.grantedScope, refresh_token: st.refreshToken } : "(ejecuta paso 5)",
          refresh_response: st.refreshResult || "(sin probar /refresh)",
          api_profile: st.apiProfile || "(sin consultar)",
          api_products: st.apiProducts || "(sin consultar)",
        },
        done: Boolean(st.accessToken),
        actionHtml: `
          <button class="btn btn-primary btn-sm" onclick="refreshLab2Token()">Probar POST /refresh</button>
          <button class="btn btn-green btn-sm" onclick="callResourceApi('lab2', '/api/profile')">GET /api/profile</button>
          <button class="btn btn-green btn-sm" onclick="callResourceApi('lab2', '/api/products')">GET /api/products</button>`,
      },
    ];
  }

  if (labId === "lab3") {
    return [
      {
        num: 1, title: "Token Request (M2M)", dir: "req", arrow: "Client → Auth Server",
        method: "POST", endpoint: `${AUTH_URL}/token`,
        payload: { grant_type: "client_credentials", client_id: st.clientId, client_secret: st.clientSecret, scope: st.scope },
        done: Boolean(st.accessToken),
        actionHtml: `<button class="btn btn-primary btn-sm" onclick="executeClientCredentials()">Ejecutar POST /token (M2M)</button>`,
      },
      {
        num: 2, title: "Access Token (sin refresh)", dir: "res", arrow: "Auth Server → Client",
        method: "200 OK", endpoint: `${AUTH_URL}/token`,
        payload: st.accessToken ? { access_token: st.accessToken, token_type: st.tokenType, expires_in: st.expiresIn, scope: st.grantedScope } : { info: "Ejecuta el paso 1." },
        done: Boolean(st.accessToken),
      },
      {
        num: 3, title: "API Request (/api/products)", dir: "req", arrow: "Client → Resource Server",
        method: "GET", endpoint: `${RES_URL}/api/products`,
        payload: st.apiProducts || { info: "Consulta /api/products con el Bearer token." },
        done: Boolean(st.apiProducts),
        actionHtml: `<button class="btn btn-green btn-sm" onclick="callResourceApi('lab3', '/api/products')">GET /api/products</button>`,
      },
    ];
  }

  if (labId === "lab4") {
    return [
      {
        num: 1, title: "Authorization Request", dir: "req", arrow: "Client → Auth Server",
        method: "GET", endpoint: `${AUTH_URL}/authorize`,
        payload: { response_type: "token", client_id: st.clientId, redirect_uri: st.redirectUri, scope: st.scope, state: st.state },
        done: Boolean(st.accessToken),
        actionHtml: `<button class="btn btn-danger btn-sm" onclick="openAuthorizePopup('lab4')">Abrir /authorize (Implicit)</button>`,
      },
      {
        num: 2, title: "User Authentication", dir: "req", arrow: "User → Auth Server",
        method: "POST", endpoint: `${AUTH_URL}/authorize`,
        payload: { response_type: "token", username: u, password: p, client_id: st.clientId },
        done: Boolean(st.accessToken),
      },
      {
        num: 3, title: "Token en Fragmento (#)", dir: "res", arrow: "Auth Server → Browser",
        method: "302 Found", endpoint: `${st.redirectUri}#access_token=...`,
        payload: { access_token: st.accessToken || "(pendiente)", token_type: "Bearer", expires_in: st.expiresIn || 300, refresh_token: "NO EMITIDO", api_profile: st.apiProfile || "(sin consultar)" },
        done: Boolean(st.accessToken),
        actionHtml: `<button class="btn btn-green btn-sm" onclick="callResourceApi('lab4', '/api/profile')">GET /api/profile</button>`,
      },
    ];
  }

  if (labId === "lab5") {
    return [
      {
        num: 1, title: "User Credentials", dir: "req", arrow: "User → Client",
        method: "INPUT", endpoint: "Formulario local del Cliente",
        payload: { username: st.username || u, password: st.password ? `${st.password.slice(0, 16)}...` : "(sin hash)" },
        done: Boolean(st.password),
        actionHtml: `
          <input type="text" id="ropc-user" value="${escapeHtml(st.username)}" placeholder="Usuario" style="max-width:170px" />
          <input type="password" id="ropc-pass" value="${escapeHtml(st.password)}" placeholder="Hash SHA-256" style="max-width:220px" />`,
      },
      {
        num: 2, title: "Token Request (password)", dir: "req", arrow: "Client → Auth Server",
        method: "POST", endpoint: `${AUTH_URL}/token`,
        payload: { grant_type: "password", client_id: st.clientId, username: st.username || u, password: st.password ? `${st.password.slice(0, 16)}...` : "<HASH>", scope: st.scope },
        done: Boolean(st.accessToken),
        actionHtml: `<button class="btn btn-danger btn-sm" onclick="executeRopc()">Ejecutar POST /token (ROPC)</button>`,
      },
      {
        num: 3, title: "Access Token (JSON)", dir: "res", arrow: "Auth Server → Client",
        method: "200 OK", endpoint: `${AUTH_URL}/token · ${RES_URL}/api/profile`,
        payload: st.accessToken ? { access_token: st.accessToken, token_type: st.tokenType, expires_in: st.expiresIn, scope: st.grantedScope, refresh_token: st.refreshToken, api_profile: st.apiProfile || "(sin consultar)" } : { info: "Ejecuta el paso 2." },
        done: Boolean(st.accessToken),
        actionHtml: `<button class="btn btn-green btn-sm" onclick="callResourceApi('lab5', '/api/profile')">GET /api/profile</button>`,
      },
    ];
  }

  return [
    {
      num: 1, title: "Device Auth Request", dir: "req", arrow: "Client → Auth Server",
      method: "POST", endpoint: `${AUTH_URL}/device/code`,
      payload: { client_id: st.clientId, scope: st.scope },
      done: Boolean(st.deviceCode),
      actionHtml: `<button class="btn btn-primary btn-sm" onclick="requestDeviceCode()">Solicitar POST /device/code</button>`,
    },
    {
      num: 2, title: "Device Code Response", dir: "res", arrow: "Auth Server → Client",
      method: "200 OK", endpoint: `${AUTH_URL}/device/code`,
      payload: st.deviceCode ? { device_code: st.deviceCode, user_code: st.userCode, verification_uri: st.verificationUri, interval: st.interval, expires_in: st.expiresInDevice } : { info: "Ejecuta el paso 1." },
      done: Boolean(st.deviceCode),
    },
    {
      num: 3, title: "Display Code to User", dir: "res", arrow: "Client → User",
      method: "UI", endpoint: st.verificationUri || `${AUTH_URL}/#/device`,
      payload: { mensaje: st.userCode ? `Ingresa el código: ${st.userCode}` : "Esperando user_code" },
      done: Boolean(st.userCode),
    },
    {
      num: 4, title: "User Authorizes (/device)", dir: "req", arrow: "User → Auth Server",
      method: "POST", endpoint: `${AUTH_URL}/device`,
      payload: { user_code: st.userCode || "<USER_CODE>", action: "approve" },
      done: Boolean(st.accessToken),
      actionHtml: `<button class="btn btn-primary btn-sm" onclick="openDeviceVerification()">Abrir /device para autorizar</button>`,
    },
    {
      num: 5, title: "Poll for Token", dir: "req", arrow: "Client → Auth Server",
      method: "POST", endpoint: `${AUTH_URL}/token`,
      payload: { grant_type: "urn:ietf:params:oauth:grant-type:device_code", client_id: st.clientId, device_code: st.deviceCode || "<DEVICE_CODE>" },
      done: Boolean(st.accessToken),
      actionHtml: `
        <button class="btn btn-primary btn-sm" onclick="pollDeviceToken()">Hacer Polling (POST /token)</button>
        ${st.pollResult ? `<span class="badge badge-amber">${escapeHtml(st.pollResult)}</span>` : ""}`,
    },
    {
      num: 6, title: "Access Token & API", dir: "res", arrow: "Auth ↔ Resource Server",
      method: "200 OK", endpoint: `${AUTH_URL}/token · ${RES_URL}/api/*`,
      payload: st.accessToken ? { access_token: st.accessToken, token_type: st.tokenType, expires_in: st.expiresIn, scope: st.grantedScope, refresh_token: st.refreshToken, api_profile: st.apiProfile || "(sin consultar)", api_products: st.apiProducts || "(sin consultar)" } : { info: "Completa el polling tras aprobar." },
      done: Boolean(st.accessToken),
      actionHtml: `
        <button class="btn btn-green btn-sm" onclick="callResourceApi('lab6', '/api/profile')">GET /api/profile</button>
        <button class="btn btn-green btn-sm" onclick="callResourceApi('lab6', '/api/products')">GET /api/products</button>`,
    },
  ];
}

/* ---------- Acciones de Labs (100% Mock Server) ---------- */
window.openLab = function (labId) {
  appState.activeLab = labId;
  appState.labViewMode = "detail";
  appState.detailTab = "action";
  document.getElementById("labs-grid-view").classList.add("hidden");
  document.getElementById("lab-detail-view").classList.remove("hidden");
  renderLabDetail();
};

window.backToLabsGrid = function () {
  appState.labViewMode = "grid";
  document.getElementById("lab-detail-view").classList.add("hidden");
  document.getElementById("labs-grid-view").classList.remove("hidden");
};

window.selectLabStep = function (stepNum) {
  appState.labs[appState.activeLab].selectedStep = stepNum;
  renderLabDetail();
};

window.setDetailTab = function (tab) {
  appState.detailTab = tab;
  renderLabDetail();
};

window.advanceStepHint = function (labId, stepNum) {
  const key = `${labId}-${stepNum}`;
  appState.stepHints[key] = ((appState.stepHints[key] || 0) + 1) % 4;
  renderLabDetail();
};

window.resetLab = function (labId) {
  const st = appState.labs[labId];
  st.state = randomHex(12);
  st.code = "";
  st.lastUsedCode = "";
  st.accessToken = "";
  st.refreshToken = "";
  st.tokenType = "";
  st.expiresIn = "";
  st.grantedScope = "";
  st.apiProfile = null;
  st.apiProducts = null;
  st.challengeResult = null;
  st.selectedStep = 1;
  if (labId === "lab2") {
    st.codeVerifier = "";
    st.codeChallenge = "";
    st.refreshResult = null;
  }
  if (labId === "lab5") st.password = appState.student.passwordHash || "";
  if (labId === "lab6") {
    st.deviceCode = "";
    st.userCode = "";
    st.verificationUri = "";
    st.verificationUriComplete = "";
    st.pollResult = null;
  }
  renderLabDetail();
};

window.generateLab2Pkce = async function () {
  const st = appState.labs.lab2;
  st.codeVerifier = generateCodeVerifier(64);
  st.codeChallenge = await computeS256Challenge(st.codeVerifier);
  st.selectedStep = 2;
  renderLabDetail();
};

window.openAuthorizePopup = function (labId) {
  const st = appState.labs[labId];
  if (labId === "lab2" && !st.codeChallenge) {
    alert("Primero genera el par PKCE en el Paso 1.");
    return;
  }
  if (!appState.student.email) {
    openStudentModal();
    return;
  }
  const badge = labId === "lab4" ? "Implicit (DEPRECATED)" : labId === "lab2" ? "PKCE S256" : "Authorization Code";
  openOAuthModal(
    "Authorization Server — /authorize",
    `
      <div class="modal-meta">
        <div><strong>Flujo:</strong> <code>${badge}</code> · <strong>Cliente:</strong> <code>${escapeHtml(st.clientId)}</code></div>
        <div><strong>Scopes:</strong> <code>${escapeHtml(st.scope)}</code></div>
      </div>
      <div id="auth-modal-fb"></div>
      <label for="auth-user">Usuario o Email</label>
      <input id="auth-user" type="text" value="${escapeHtml(appState.student.username)}" style="margin-bottom:0.65rem" />
      <label for="auth-pass">Contraseña (SHA-256 hex minúsculas)</label>
      <input id="auth-pass" type="password" value="${escapeHtml(appState.student.passwordHash)}" style="margin-bottom:0.9rem" />
      <button type="button" class="btn btn-primary" style="width:100%" onclick="submitAuthorizeModal('${labId}')">
        ${labId === "lab4" ? "Autorizar y Emitir Token (#)" : "Autorizar y Generar Code"}
      </button>
    `
  );
};

window.submitAuthorizeModal = async function (labId) {
  const st = appState.labs[labId];
  const res = await window.OAuthMockServer.authorizePost({
    response_type: labId === "lab4" ? "token" : "code",
    client_id: st.clientId,
    redirect_uri: st.redirectUri,
    scope: st.scope,
    state: st.state,
    code_challenge: labId === "lab2" ? st.codeChallenge : "",
    code_challenge_method: labId === "lab2" ? "S256" : "",
    username: document.getElementById("auth-user")?.value || "",
    password: document.getElementById("auth-pass")?.value || "",
  });
  if (!res.ok) {
    document.getElementById("auth-modal-fb").innerHTML = `<div class="modal-alert modal-alert-err">${escapeHtml(res.body.error_description || res.body.error)}</div>`;
    return;
  }
  closeOAuthModal();
  if (labId === "lab4" && res.body.fragment) {
    const f = res.body.fragment;
    st.accessToken = f.access_token;
    st.tokenType = f.token_type || "Bearer";
    st.expiresIn = f.expires_in;
    st.grantedScope = f.scope;
    st.selectedStep = 3;
    renderLabDetail();
    return;
  }
  st.code = res.body.code;
  st.selectedStep = labId === "lab1" ? 4 : 5;
  renderLabDetail();
};

window.exchangeToken = async function (labId) {
  const st = appState.labs[labId];
  if (!st.code) return alert("Primero obtén el authorization code en /authorize.");
  const payload = {
    grant_type: "authorization_code",
    code: st.code,
    redirect_uri: st.redirectUri,
    client_id: st.clientId,
  };
  if (labId === "lab1") payload.client_secret = st.clientSecret;
  else payload.code_verifier = st.codeVerifier;

  const resp = await window.OAuthMockServer.tokenPost(payload);
  if (!resp.ok) return alert(`Error ${resp.status}: ${resp.body.error_description || resp.body.error}`);
  st.lastUsedCode = st.code;
  st.accessToken = resp.body.access_token || "";
  st.refreshToken = resp.body.refresh_token || "";
  st.tokenType = resp.body.token_type || "Bearer";
  st.expiresIn = resp.body.expires_in ?? "";
  st.grantedScope = resp.body.scope || "";
  st.selectedStep = 6;
  renderLabDetail();
};

window.refreshLab2Token = async function () {
  const st = appState.labs.lab2;
  if (!st.refreshToken) return alert("No hay refresh_token disponible.");
  const resp = await window.OAuthMockServer.refreshPost({ refresh_token: st.refreshToken });
  st.refreshResult = { status: resp.status, body: resp.body };
  if (resp.ok) {
    st.accessToken = resp.body.access_token;
    st.refreshToken = resp.body.refresh_token;
    st.expiresIn = resp.body.expires_in;
    st.grantedScope = resp.body.scope;
  }
  renderLabDetail();
};

window.executeClientCredentials = async function () {
  const st = appState.labs.lab3;
  const resp = await window.OAuthMockServer.tokenPost({
    grant_type: "client_credentials",
    client_id: st.clientId,
    client_secret: st.clientSecret,
    scope: st.scope,
  });
  if (!resp.ok) return alert(`Error ${resp.status}: ${resp.body.error_description || resp.body.error}`);
  st.accessToken = resp.body.access_token || "";
  st.tokenType = resp.body.token_type || "Bearer";
  st.expiresIn = resp.body.expires_in ?? "";
  st.grantedScope = resp.body.scope || "";
  st.selectedStep = 3;
  renderLabDetail();
};

window.executeRopc = async function () {
  const st = appState.labs.lab5;
  const uEl = document.getElementById("ropc-user");
  const pEl = document.getElementById("ropc-pass");
  if (uEl) st.username = uEl.value.trim();
  if (pEl) st.password = pEl.value.trim();
  if (!st.password) return alert("Configura tu estudiante o ingresa el hash SHA-256.");

  const resp = await window.OAuthMockServer.tokenPost({
    grant_type: "password",
    client_id: st.clientId,
    username: st.username,
    password: st.password,
    scope: st.scope,
  });
  if (!resp.ok) return alert(`Error ${resp.status}: ${resp.body.error_description || resp.body.error}`);
  st.accessToken = resp.body.access_token || "";
  st.refreshToken = resp.body.refresh_token || "";
  st.tokenType = resp.body.token_type || "Bearer";
  st.expiresIn = resp.body.expires_in ?? "";
  st.grantedScope = resp.body.scope || "";
  st.selectedStep = 3;
  renderLabDetail();
};

window.requestDeviceCode = async function () {
  const st = appState.labs.lab6;
  const resp = window.OAuthMockServer.deviceCodePost({ client_id: st.clientId, scope: st.scope });
  if (!resp.ok) return alert(`Error ${resp.status}: ${resp.body.error_description || resp.body.error}`);
  st.deviceCode = resp.body.device_code;
  st.userCode = resp.body.user_code;
  st.verificationUri = resp.body.verification_uri;
  st.verificationUriComplete = resp.body.verification_uri_complete;
  st.interval = resp.body.interval;
  st.expiresInDevice = resp.body.expires_in;
  st.pollResult = null;
  st.selectedStep = 4;
  renderLabDetail();
};

window.openDeviceVerification = function () {
  const st = appState.labs.lab6;
  if (!appState.student.email) {
    openStudentModal();
    return;
  }
  openOAuthModal(
    "Autorizar Dispositivo — /device",
    `
      <div class="modal-meta">Ingresa el <code>user_code</code> y autentícate.</div>
      <div id="dev-modal-fb"></div>
      <label for="dev-code">user_code</label>
      <input id="dev-code" type="text" value="${escapeHtml(st.userCode)}" placeholder="XXXX-XXXX" style="margin-bottom:0.65rem;text-transform:uppercase" />
      <label for="dev-user">Usuario o Email</label>
      <input id="dev-user" type="text" value="${escapeHtml(appState.student.username)}" style="margin-bottom:0.65rem" />
      <label for="dev-pass">Contraseña (SHA-256)</label>
      <input id="dev-pass" type="password" value="${escapeHtml(appState.student.passwordHash)}" style="margin-bottom:0.9rem" />
      <div class="inline-row" style="margin-bottom:0">
        <button type="button" class="btn btn-green" onclick="submitDeviceModal('approve')">Autorizar</button>
        <button type="button" class="btn btn-danger" onclick="submitDeviceModal('deny')">Rechazar</button>
      </div>
    `
  );
};

window.submitDeviceModal = function (action) {
  const res = window.OAuthMockServer.deviceVerifyPost({
    user_code: document.getElementById("dev-code")?.value || "",
    username: document.getElementById("dev-user")?.value || "",
    password: document.getElementById("dev-pass")?.value || "",
    action,
  });
  const fb = document.getElementById("dev-modal-fb");
  if (!res.ok) {
    fb.innerHTML = `<div class="modal-alert modal-alert-err">${escapeHtml(res.body.detail)}</div>`;
    return;
  }
  fb.innerHTML = `<div class="modal-alert ${action === "approve" ? "modal-alert-ok" : "modal-alert-err"}">${escapeHtml(res.body.message)}</div>`;
};

window.pollDeviceToken = async function () {
  const st = appState.labs.lab6;
  if (!st.deviceCode) return alert("Primero ejecuta el Paso 1.");
  const resp = await window.OAuthMockServer.tokenPost({
    grant_type: "urn:ietf:params:oauth:grant-type:device_code",
    client_id: st.clientId,
    device_code: st.deviceCode,
  });
  if (!resp.ok) {
    st.pollResult = `HTTP ${resp.status}: ${resp.body.error}`;
    renderLabDetail();
    return;
  }
  st.pollResult = "HTTP 200: Autorizado";
  st.accessToken = resp.body.access_token || "";
  st.refreshToken = resp.body.refresh_token || "";
  st.tokenType = resp.body.token_type || "Bearer";
  st.expiresIn = resp.body.expires_in ?? "";
  st.grantedScope = resp.body.scope || "";
  st.selectedStep = 6;
  renderLabDetail();
};

window.callResourceApi = async function (labId, path) {
  const st = appState.labs[labId];
  if (!st.accessToken) return alert("Primero obtén un access_token.");
  const resp = await window.OAuthMockServer.resourceApiGet(path, {
    Authorization: `Bearer ${st.accessToken}`,
  });
  const wrapped = { status: resp.status, body: resp.body };
  if (path.includes("profile")) st.apiProfile = wrapped;
  else st.apiProducts = wrapped;
  renderLabDetail();
};

window.runErrorChallenge = async function (labId, type) {
  const st = appState.labs[labId];
  let result = null;
  if (type === "reuse_code") {
    const payload = {
      grant_type: "authorization_code",
      code: st.lastUsedCode || st.code || "codigo_ya_usado",
      redirect_uri: `${AUTH_URL}/callback`,
      client_id: st.clientId,
    };
    if (labId === "lab1") payload.client_secret = st.clientSecret;
    else payload.code_verifier = st.codeVerifier || "verifier";
    const r = await window.OAuthMockServer.tokenPost(payload);
    result = { reto: "Reutilizar authorization_code", status: r.status, body: r.body };
  } else if (type === "bad_verifier") {
    const r = await window.OAuthMockServer.tokenPost({
      grant_type: "authorization_code",
      code: st.code || st.lastUsedCode || "code_invalido",
      redirect_uri: `${AUTH_URL}/callback`,
      client_id: "lab-pkce-client",
      code_verifier: "VERIFIER_INCORRECTO_PARA_PRUEBA_1234567890",
    });
    result = { reto: "code_verifier incorrecto", status: r.status, body: r.body };
  } else if (type === "bad_refresh") {
    const r = await window.OAuthMockServer.refreshPost({
      refresh_token: "eyJhbGciOiJIUzI1NiJ9.eyJmYWtlIjoxfQ.invalido",
    });
    result = { reto: "refresh_token inválido", status: r.status, body: r.body };
  } else if (type === "bad_scope") {
    const endpoint = labId === "lab3" ? "/api/profile" : "/api/products";
    const headers = labId === "lab3" && st.accessToken ? { Authorization: `Bearer ${st.accessToken}` } : {};
    const r = await window.OAuthMockServer.resourceApiGet(endpoint, headers);
    result = {
      reto: labId === "lab3" ? "GET /api/profile sin scope (403)" : "GET /api/products sin token (401)",
      status: r.status,
      body: r.body,
    };
  }
  st.challengeResult = result;
  renderLabDetail();
};

/* ---------- Renderizado de la vista 2 columnas ---------- */
function renderLabDetail() {
  const labId = appState.activeLab;
  const def = LAB_DEFS[labId];
  const st = appState.labs[labId];
  const steps = getLabSteps(labId);
  const currentStep = steps.find((s) => s.num === st.selectedStep) || steps[0];
  const container = document.getElementById("lab-detail-view");

  const stepsListHtml = steps
    .map((s) => {
      const active = s.num === currentStep.num ? "active" : "";
      const done = s.done ? "done" : "";
      const dirCls = s.dir === "req" ? "dir-req" : "dir-res";
      return `
      <button class="step-item ${active} ${done}" type="button" onclick="selectLabStep(${s.num})">
        <div class="step-item-left">
          <span class="step-num">${s.done ? "✓" : s.num}</span>
          <div>
            <span class="step-label">${escapeHtml(s.title)}</span>
            <span class="step-arrow">${escapeHtml(s.arrow)}</span>
          </div>
        </div>
        <span class="dir-pill ${dirCls}">${escapeHtml(s.method)}</span>
      </button>`;
    })
    .join("");

  const jsonPreview = JSON.stringify(
    { method: currentStep.method, endpoint: currentStep.endpoint, payload: currentStep.payload },
    null,
    2
  );
  const stepHints = getStepHints(labId, currentStep.num);
  const sHintLvl = appState.stepHints[`${labId}-${currentStep.num}`] || 0;
  const sHintLabel = sHintLvl === 0 ? "Pista 1" : sHintLvl === 1 ? "Pista 2" : sHintLvl === 2 ? "Ver solución" : "Ocultar pista";

  let rightPanelBody = "";
  if (appState.detailTab === "action") {
    rightPanelBody = `
      ${currentStep.actionHtml ? `<div class="action-box">${currentStep.actionHtml}</div>` : ""}
      <div class="field-head">
        <span class="muted text-xs">${escapeHtml(currentStep.method)} · ${escapeHtml(currentStep.endpoint)}</span>
        <button class="btn-copy" type="button" onclick='copyText(${JSON.stringify(jsonPreview)}, this)'>Copiar</button>
      </div>
      <pre>${escapeHtml(jsonPreview)}</pre>`;
  } else if (appState.detailTab === "hints") {
    rightPanelBody = `
      <div class="inline-row">
        <button class="btn btn-secondary btn-sm" type="button" onclick="advanceStepHint('${labId}', ${currentStep.num})">${sHintLabel}</button>
        <span class="muted text-xs">Paso ${currentStep.num}: ${escapeHtml(currentStep.title)}</span>
      </div>
      ${sHintLvl > 0 ? `<div class="hint-panel">${escapeHtml(stepHints[sHintLvl - 1])}</div>` : `<p class="muted text-xs">Pulsa el botón para desplegar pistas progresivas de este paso.</p>`}
      <div style="margin-top:1.1rem">
        <h4 class="sub-label">Pistas de depuración / examen</h4>
        <ul class="clean-list">${def.debugTips.map((t) => `<li>${escapeHtml(t)}</li>`).join("")}</ul>
      </div>`;
  } else {
    rightPanelBody = `
      <h4 class="sub-label">Notas de seguridad del flujo</h4>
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
      <!-- Izquierda: Diagrama de secuencia y pasos -->
      <section class="card">
        <div class="actors-strip">
          ${def.actors.map((a) => `<span class="badge">${escapeHtml(a)}</span>`).join("")}
        </div>
        <div class="step-list">${stepsListHtml}</div>
      </section>

      <!-- Derecha: Panel del paso seleccionado -->
      <section class="card">
        <div class="detail-tabs">
          <button class="detail-tab ${appState.detailTab === "action" ? "active" : ""}" type="button" onclick="setDetailTab('action')">Acción / Petición</button>
          <button class="detail-tab ${appState.detailTab === "hints" ? "active" : ""}" type="button" onclick="setDetailTab('hints')">Pistas</button>
          <button class="detail-tab ${appState.detailTab === "security" ? "active" : ""}" type="button" onclick="setDetailTab('security')">Seguridad</button>
        </div>
        ${rightPanelBody}
      </section>
    </div>

    <!-- Acordeón colapsable: Qué no olvidar, tokens y retos -->
    <details class="lab-accordion">
      <summary>Qué no olvidar en la prueba, tokens y retos de error</summary>
      <div class="accordion-body two-col-equal">
        <div>
          <h4 class="sub-label">Qué no olvidar en la prueba</h4>
          <ol class="clean-list">${def.examKeyPoints.map((k) => `<li>${escapeHtml(k)}</li>`).join("")}</ol>

          <h4 class="sub-label" style="margin-top:1rem">Resumen de tokens</h4>
          <table class="data-table">
            <tbody>
              <tr><td><code>access_token</code></td><td class="val-cell">${escapeHtml(st.accessToken || "—")}</td></tr>
              <tr><td><code>expires_in</code></td><td class="val-cell">${escapeHtml(st.expiresIn !== "" ? `${st.expiresIn} s` : "—")}</td></tr>
              <tr><td><code>refresh_token</code></td><td class="val-cell">${labId === "lab3" || labId === "lab4" ? "No aplica" : escapeHtml(st.refreshToken || "—")}</td></tr>
              <tr><td><code>scope</code></td><td class="val-cell">${escapeHtml(st.grantedScope || "—")}</td></tr>
            </tbody>
          </table>
        </div>

        <div>
          <h4 class="sub-label">Retos de error</h4>
          ${labId === "lab1" || labId === "lab2" ? `<div class="challenge-row"><span>Reutilizar <code>code</code> (single-use)</span><button class="btn btn-danger btn-sm" type="button" onclick="runErrorChallenge('${labId}', 'reuse_code')">Probar</button></div>` : ""}
          ${labId === "lab2" ? `<div class="challenge-row"><span><code>code_verifier</code> incorrecto</span><button class="btn btn-danger btn-sm" type="button" onclick="runErrorChallenge('${labId}', 'bad_verifier')">Probar</button></div>` : ""}
          <div class="challenge-row"><span><code>refresh_token</code> inválido</span><button class="btn btn-danger btn-sm" type="button" onclick="runErrorChallenge('${labId}', 'bad_refresh')">Probar</button></div>
          <div class="challenge-row"><span>Acceso API sin scope/token (<code>401</code>/<code>403</code>)</span><button class="btn btn-danger btn-sm" type="button" onclick="runErrorChallenge('${labId}', 'bad_scope')">Probar</button></div>
          ${st.challengeResult ? `<pre style="margin-top:0.65rem">HTTP ${escapeHtml(st.challengeResult.status)} — ${escapeHtml(st.challengeResult.reto)}\n${escapeHtml(JSON.stringify(st.challengeResult.body, null, 2))}</pre>` : ""}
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
      const iatStr = payload.iat ? new Date(payload.iat * 1000).toLocaleString("es-EC") : "—";
      const expStr = new Date(payload.exp * 1000).toLocaleString("es-EC");
      timesEl.textContent = `iat: ${iatStr} | exp: ${expStr}`;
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
    if (ep === "authorize") {
      out = `curl -i -G "http://127.0.0.1:8000/authorize" \\\n  --data-urlencode "response_type=code" \\\n  --data-urlencode "client_id=${cid}" \\\n  --data-urlencode "redirect_uri=http://127.0.0.1:8000/callback" \\\n  --data-urlencode "scope=profile:read products:read" \\\n  --data-urlencode "state=demo123"`;
    } else if (ep === "implicit") {
      out = `curl -i -G "http://127.0.0.1:8000/authorize" \\\n  --data-urlencode "response_type=token" \\\n  --data-urlencode "client_id=lab-implicit-client" \\\n  --data-urlencode "redirect_uri=http://127.0.0.1:8000/callback" \\\n  --data-urlencode "scope=profile:read products:read"`;
    } else if (ep === "ropc") {
      out = `curl -s -X POST "http://127.0.0.1:8000/token" \\\n  -d "grant_type=password" -d "client_id=lab-ropc-client" \\\n  -d "username=${u}" -d "password=${passSha}" -d "scope=profile:read products:read"`;
    } else if (ep === "device_code") {
      out = `curl -s -X POST "http://127.0.0.1:8000/device/code" \\\n  -d "client_id=lab-device-client" -d "scope=profile:read products:read"`;
    } else if (ep === "device_verify") {
      out = `curl -s -X POST "http://127.0.0.1:8000/device" \\\n  -d "user_code=ABCD-1234" -d "username=${u}" -d "password=${passSha}" -d "action=approve"`;
    } else if (ep === "device_poll") {
      out = `curl -s -X POST "http://127.0.0.1:8000/token" \\\n  -d "grant_type=urn:ietf:params:oauth:grant-type:device_code" \\\n  -d "client_id=lab-device-client" -d "device_code=${devCode}"`;
    } else if (ep === "token") {
      const extra = csec ? ` \\\n  -d "client_secret=${csec}"` : ` \\\n  -d "code_verifier=${verifier}"`;
      out = `curl -s -X POST "http://127.0.0.1:8000/token" \\\n  -d "grant_type=authorization_code" -d "client_id=${cid}" \\\n  -d "code=${code}" -d "redirect_uri=http://127.0.0.1:8000/callback"${extra}`;
    } else if (ep === "refresh") {
      out = `curl -s -X POST "http://127.0.0.1:8000/refresh" \\\n  -H "Content-Type: application/json" \\\n  -d '{"refresh_token": "${refresh}"}'`;
    } else {
      const path = ep === "profile" ? "/api/profile" : "/api/products";
      out = `curl -s "http://127.0.0.1:8001${path}" \\\n  -H "Authorization: Bearer ${access}"`;
    }
  } else {
    if (ep === "authorize" || ep === "implicit") {
      const rt = ep === "implicit" ? "token" : "code";
      out = `import requests\n\nr = requests.get("http://127.0.0.1:8000/authorize", params={\n    "response_type": "${rt}",\n    "client_id": "${cid}",\n    "redirect_uri": "http://127.0.0.1:8000/callback",\n    "scope": "profile:read products:read",\n    "state": "demo123",\n})\nprint(r.status_code)`;
    } else if (ep === "ropc") {
      out = `import requests\n\nr = requests.post("http://127.0.0.1:8000/token", data={\n    "grant_type": "password",\n    "client_id": "lab-ropc-client",\n    "username": "${u}",\n    "password": "${passSha}",\n    "scope": "profile:read products:read",\n})\nprint(r.status_code, r.json())`;
    } else if (ep === "device_code") {
      out = `import requests\n\nr = requests.post("http://127.0.0.1:8000/device/code", data={"client_id": "lab-device-client", "scope": "profile:read products:read"})\nprint(r.status_code, r.json())`;
    } else if (ep === "device_verify") {
      out = `import requests\n\nr = requests.post("http://127.0.0.1:8000/device", data={"user_code": "ABCD-1234", "username": "${u}", "password": "${passSha}", "action": "approve"})\nprint(r.status_code)`;
    } else if (ep === "device_poll") {
      out = `import requests\n\nr = requests.post("http://127.0.0.1:8000/token", data={"grant_type": "urn:ietf:params:oauth:grant-type:device_code", "client_id": "lab-device-client", "device_code": "${devCode}"})\nprint(r.status_code, r.json())`;
    } else if (ep === "token") {
      const extra = csec ? `    "client_secret": "${csec}",\n` : `    "code_verifier": "${verifier}",\n`;
      out = `import requests\n\nr = requests.post("http://127.0.0.1:8000/token", data={\n    "grant_type": "authorization_code",\n    "client_id": "${cid}",\n    "code": "${code}",\n    "redirect_uri": "http://127.0.0.1:8000/callback",\n${extra}})\nprint(r.status_code, r.json())`;
    } else if (ep === "refresh") {
      out = `import requests\n\nr = requests.post("http://127.0.0.1:8000/refresh", json={"refresh_token": "${refresh}"})\nprint(r.status_code, r.json())`;
    } else {
      const path = ep === "profile" ? "/api/profile" : "/api/products";
      out = `import requests\n\nr = requests.get("http://127.0.0.1:8001${path}", headers={"Authorization": "Bearer ${access}"})\nprint(r.status_code, r.json())`;
    }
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

  document.getElementById("btn-theme-toggle").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme");
    applyTheme(cur === "light" ? "dark" : "light");
  });

  // Navegación principal (Labs / Herramientas)
  document.querySelectorAll(".nav-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".nav-tab").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      appState.activeTab = btn.dataset.tab;
      document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
    });
  });

  // Sub-pestañas de Herramientas (una a la vez)
  document.querySelectorAll(".tool-pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      document.querySelectorAll(".tool-pill").forEach((p) => p.classList.remove("active"));
      document.querySelectorAll(".tool-panel").forEach((p) => p.classList.remove("active"));
      pill.classList.add("active");
      appState.activeTool = pill.dataset.tool;
      document.getElementById(`tool-panel-${pill.dataset.tool}`).classList.add("active");
    });
  });

  // Abrir Lab desde las 6 tarjetas
  document.querySelectorAll(".open-lab-btn").forEach((btn) => {
    btn.addEventListener("click", () => openLab(btn.dataset.lab));
  });

  // Botón estudiante + Modal
  document.getElementById("btn-open-student").addEventListener("click", openStudentModal);
  document.getElementById("modal-close").addEventListener("click", closeOAuthModal);
  document.getElementById("oauth-modal").addEventListener("click", (e) => {
    if (e.target.id === "oauth-modal") closeOAuthModal();
  });

  // Copiar genérico
  document.querySelectorAll(".btn-copy[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = document.getElementById(btn.dataset.copyTarget);
      if (!target) return;
      copyText(target.value !== undefined ? target.value : target.textContent, btn);
    });
  });

  // Herramienta PKCE
  document.getElementById("btn-gen-pkce").addEventListener("click", async () => {
    const v = generateCodeVerifier(document.getElementById("tool-pkce-len").value);
    const c = await computeS256Challenge(v);
    document.getElementById("tool-pkce-verifier").value = v;
    document.getElementById("tool-pkce-challenge").value = c;
  });

  // Herramienta SHA-256
  document.getElementById("tool-sha-email").addEventListener("input", updateShaTool);
  document.getElementById("tool-sha-codigo").addEventListener("input", updateShaTool);

  // Herramienta JWT
  document.getElementById("tool-jwt-input").addEventListener("input", updateJwtTool);
  document.getElementById("btn-load-access-jwt").addEventListener("click", () => {
    const tok = appState.labs[appState.activeLab].accessToken;
    if (!tok) return alert("El Lab actual aún no tiene un access_token.");
    document.getElementById("tool-jwt-input").value = tok;
    updateJwtTool();
  });
  document.getElementById("btn-load-refresh-jwt").addEventListener("click", () => {
    const tok = appState.labs[appState.activeLab].refreshToken;
    if (!tok) return alert("El Lab actual no tiene refresh_token.");
    document.getElementById("tool-jwt-input").value = tok;
    updateJwtTool();
  });

  // Herramienta Snippets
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

  // Estado inicial
  document.getElementById("btn-gen-pkce").click();
  updateShaTool();
  renderSnippet();
  loadStudentFromStorage();
});
