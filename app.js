"use strict";

const AUTH_URL = window.location.origin;
let RES_URL = `${window.location.protocol}//${window.location.hostname}:8001`;
const STUDENT_STORAGE_KEY = "oauth_lab_student";

const appState = {
  activeTab: "labs",
  activeLab: "lab1",
  labConfig: null,
  snippetEp: "authorize",
  stepHints: {},
  student: {
    email: "",
    username: "",
    passwordHash: "",
    registered: false,
  },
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
      expandedStep: 1,
      hintLevel: 0,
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
      expandedStep: 1,
      hintLevel: 0,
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
      expandedStep: 1,
      hintLevel: 0,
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
      expandedStep: 1,
      hintLevel: 0,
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
      expandedStep: 1,
      hintLevel: 0,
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
      expandedStep: 1,
      hintLevel: 0,
      challengeResult: null,
    },
  },
};

const LAB_DEFS = {
  lab1: {
    title: "Lab 1 — Authorization Code (Cliente Confidencial)",
    actors: ["Client (Web Backend)", "Auth Server (:8000)", "User (Browser)", "Resource Server (:8001)"],
    securityNotes: [
      "Usar siempre HTTPS en producción para proteger codes, credenciales y tokens en tránsito.",
      "Validar el parámetro state al recibir el callback para mitigar ataques CSRF.",
      "Proteger client_secret únicamente en el backend (nunca exponerlo en JavaScript o apps móviles).",
      "Los authorization codes deben ser de vida corta (máx. 10 min) y de un solo uso.",
    ],
    hints: [
      "Pista 1: Inicia generando o revisando la URL de /authorize con response_type=code, client_id=lab-web-client y un state aleatorio.",
      "Pista 2: Tras autenticarte en :8000/authorize, el servidor redirige a /callback?code=...&state=.... Usa ese code junto con client_secret en POST /token.",
      "Solución: 1) Configura tu estudiante arriba, 2) Ejecuta 'Abrir /authorize', 3) Inicia sesión con tu hash SHA-256, 4) Ejecuta POST /token y consulta :8001.",
    ],
    debugTips: [
      "401 Unauthorized en :8001: falta el header Authorization: Bearer, el JWT expiró (300s) o fue alterado.",
      "400 invalid_grant en /token: el authorization_code ya fue usado (single-use), expiró o redirect_uri no coincide.",
      "Diferencia clave: POST /token canjea el code inicial (con client_secret); POST /refresh renueva un access_token usando refresh_token.",
    ],
    examKeyPoints: [
      "Usa client_secret solo en el backend (cliente confidencial) al llamar a POST /token.",
      "El authorization_code es de vida corta (máx. 10 min) y de un solo uso; state protege contra CSRF.",
      "Emite access_token + refresh_token para renovar sesiones sin pedir login otra vez.",
    ],
  },
  lab2: {
    title: "Lab 2 — Authorization Code + PKCE (Mi escenario de clase)",
    actors: ["Client (Público + PKCE)", "Auth Server (:8000)", "User (Estudiante)", "Resource Server (:8001)"],
    securityNotes: [
      "Usar siempre code_challenge_method=S256 (nunca 'plain', ya que no protege si se intercepta el request).",
      "Generar un code_verifier aleatorio de 43–128 caracteres y enviarlo solo en el back-channel (POST /token).",
      "OAuth 2.1 recomienda PKCE incluso para clientes confidenciales para prevenir ataques de inyección de authorization code.",
      "Usar HTTPS y validar state contra CSRF; rotar refresh_token en cada uso.",
    ],
    hints: [
      "Pista 1: Primero genera el par PKCE (code_verifier y code_challenge S256). Solo code_challenge viaja en GET /authorize.",
      "Pista 2: Autentícate con tu usuario y el hash SHA-256 de 'DEVSECGR2SW' + email + codigo_unico. Luego envía el code_verifier original a POST /token.",
      "Solución: 1) Genera PKCE, 2) Abre /authorize y autentícate, 3) Canjea el code con code_verifier en POST /token, 4) Prueba POST /refresh y consulta :8001.",
    ],
    debugTips: [
      "400 invalid_grant en /token: el code_verifier no corresponde al code_challenge (S256) o el code ya se usó.",
      "400 en /authorize: se rechazará code_challenge_method=plain; en examen siempre debe ser S256.",
      "POST /token vs POST /refresh: /token usa code + code_verifier una vez; /refresh usa refresh_token para rotar y obtener un nuevo access_token.",
    ],
    examKeyPoints: [
      "code_challenge = Base64URL(SHA-256(code_verifier)) sin padding y con método S256.",
      "El code_verifier (43–128 chars) nunca sale en el navegador; solo viaja en el back-channel POST /token.",
      "OAuth 2.1 recomienda PKCE para clientes públicos y confidenciales.",
    ],
  },
  lab3: {
    title: "Lab 3 — Client Credentials (M2M)",
    actors: ["Client (Servicio Backend)", "Auth Server (:8000)", "Resource Server (:8001)"],
    securityNotes: [
      "Uso exclusivo para clientes confidenciales (backend a backend); nunca usar en navegadores ni apps móviles.",
      "Rotar periódicamente client_secret y almacenarlo en variables de entorno o gestores de secretos.",
      "Este flujo NO involucra usuario final y NO emite refresh_token (el cliente solicita un nuevo token cuando expira).",
      "Aplicar principio de menor privilegio: asignar solo los scopes mínimos necesarios (ej. products:read).",
    ],
    hints: [
      "Pista 1: En Client Credentials no existe GET /authorize ni login de usuario.",
      "Pista 2: Envía POST /token con grant_type=client_credentials, client_id=lab-m2m-client y client_secret=lab-m2m-secret.",
      "Solución: 1) Ejecuta POST /token para obtener el access_token (sin refresh_token), 2) Llama a GET /api/products en :8001.",
    ],
    debugTips: [
      "403 Forbidden en GET /api/profile: lab-m2m-client solo tiene scope products:read, no profile:read.",
      "¿Por qué no hay refresh_token? En M2M el cliente ya guarda sus credenciales y puede pedir un nuevo access_token a POST /token directamente.",
      "401 invalid_client: client_id o client_secret incorrectos en el body o en Basic Auth.",
    ],
    examKeyPoints: [
      "Flujo máquina a máquina (M2M) sin usuario final ni redirecciones /authorize.",
      "Nunca emite refresh_token y solo debe usarse en clientes confidenciales (backend).",
      "Aplicar principio de menor privilegio asignando únicamente los scopes necesarios.",
    ],
  },
  lab4: {
    title: "Lab 4 — Implicit Flow (DEPRECATED)",
    actors: ["Client (SPA)", "Auth Server (:8000)", "User (Browser)"],
    securityNotes: [
      "Deprecado en favor de Authorization Code + PKCE y eliminado en OAuth 2.1.",
      "El access_token queda expuesto en el fragmento de la URL (#access_token=...), visible en historial del navegador, logs locales, Referer o mediante open redirectors.",
      "No emite refresh_token para limitar el impacto de la exposición en el navegador.",
      "Vulnerable a inyección de tokens (token substitution) si no se valida cuidadosamente.",
    ],
    hints: [
      "Pista 1: Usa response_type=token en GET /authorize. El navegador recibe el token en #access_token=... (el fragmento # nunca se envía al servidor HTTP).",
      "Pista 2: En /callback, JavaScript lee window.location.hash con URLSearchParams y comprueba que NO existe refresh_token.",
      "Solución: 1) Abre /authorize con response_type=token, 2) Autentícate con tu estudiante, 3) Usa el access_token recibido en el fragmento para llamar a GET /api/profile.",
    ],
    debugTips: [
      "¿Por qué no hay refresh_token? Por seguridad, los tokens en el fragmento de URL son fáciles de filtrar (historial, Referer); emitir refresh_token agravaría el riesgo.",
      "401 Unauthorized en :8001: verifica que copiaste completo el access_token desde el fragmento # sin espacios.",
      "En examen: Implicit está DEPRECATED y eliminado en OAuth 2.1; su reemplazo es Authorization Code + PKCE.",
    ],
    examKeyPoints: [
      "Usa response_type=token y devuelve el access_token directamente en el fragmento # de la URL.",
      "No usa authorization_code ni emite refresh_token.",
      "Deprecado y eliminado en OAuth 2.1 por exposición del token en el navegador/URL.",
    ],
  },
  lab5: {
    title: "Lab 5 — Resource Owner Password Credentials (DEPRECATED)",
    actors: ["User", "Client", "Auth Server (:8000)"],
    securityNotes: [
      "Deprecado en favor de Authorization Code + PKCE y eliminado en OAuth 2.1.",
      "El cliente accede directamente a la contraseña del usuario en claro (o al hash), rompiendo el principio de delegación de OAuth.",
      "No soporta MFA interactivo ni proveedores de identidad federados (SSO/OIDC).",
      "Solo aceptable en migraciones legacy muy específicas; si el cliente es comprometido, el atacante roba contraseñas.",
    ],
    hints: [
      "Pista 1: No hay /authorize ni redirecciones. El usuario entrega username y password directamente al cliente.",
      "Pista 2: El cliente envía POST /token con grant_type=password, client_id=lab-ropc-client, username y password (hash SHA-256 de clase).",
      "Solución: 1) Configura tu estudiante arriba, 2) Ejecuta POST /token con credenciales correctas e incorrectas para comparar 200 vs 401, 3) Llama a /api/profile.",
    ],
    debugTips: [
      "401 invalid_grant en /token: el usuario no está registrado en sesión o el hash SHA-256 no coincide con DEVSECGR2SW + email + codigo_unico.",
      "401/403 en :8001: verifica el Bearer token y que el scope incluya profile:read.",
      "En examen: ROPC rompe la delegación porque el cliente ve la contraseña del usuario y no soporta MFA ni SSO.",
    ],
    examKeyPoints: [
      "Usa grant_type=password enviando username y password directo a POST /token.",
      "El cliente tiene acceso directo a las credenciales del usuario (alto riesgo si se compromete).",
      "Deprecado y eliminado en OAuth 2.1; solo aceptable en migraciones legacy.",
    ],
  },
  lab6: {
    title: "Lab 6 — Device Code (RFC 8628)",
    actors: ["Client (Smart TV / CLI)", "Auth Server (:8000)", "User (Otro dispositivo)"],
    securityNotes: [
      "Generar user_code corto pero con alta entropía y caracteres sin ambigüedad (sin 0/O o 1/I).",
      "Aplicar rate limiting al polling en POST /token respetando el parámetro interval (devolver slow_down si excede).",
      "Establecer una expiración razonable (ej. 900 s / 15 min) para device_code.",
      "Mostrar claramente al usuario la verification_uri completa para evitar ataques de phishing.",
    ],
    hints: [
      "Pista 1: Inicia con POST /device/code para obtener device_code, user_code y verification_uri.",
      "Pista 2: Antes de autorizar en /device, ejecuta polling en POST /token para observar {\"error\": \"authorization_pending\"}.",
      "Solución: 1) Solicita /device/code, 2) Prueba polling (verás authorization_pending), 3) Abre /device e ingresa user_code para aprobar, 4) Repite polling en POST /token y consume :8001.",
    ],
    debugTips: [
      "400 authorization_pending: comportamiento normal mientras el usuario no haya aprobado el user_code en /device.",
      "400 slow_down: hiciste polling antes de cumplir el interval (5s) devuelto por /device/code.",
      "400 access_denied / expired_token: el usuario rechazó el código o pasaron los 900s de vigencia.",
    ],
    examKeyPoints: [
      "Diseñado para dispositivos sin navegador o con entrada limitada (Smart TV, CLI, IoT).",
      "Separa el dispositivo que hace polling (device_code) del navegador donde el usuario aprueba (user_code en /device).",
      "Requiere respetar interval (rate limiting) y usar grant_type=urn:ietf:params:oauth:grant-type:device_code.",
    ],
  },
};

/* ---------- Utilidades criptográficas locales ---------- */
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
  const data = new TextEncoder().encode(verifier);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return base64UrlEncode(digest);
}

async function computeSha256Hex(text) {
  const data = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", data);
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

/* ---------- Inicialización y Health Check (Modo Estático) ---------- */
async function checkServers() {
  const authEl = document.getElementById("status-auth");
  const resEl = document.getElementById("status-res");
  authEl.className = "status-pill status-ok";
  authEl.textContent = "Auth Server (Simulado OK)";
  resEl.className = "status-pill status-ok";
  resEl.textContent = "Resource Server (Simulado OK)";
}

async function registerStudentInBackend(email, passwordHash) {
  const res = window.OAuthMockServer.registerStudent({ email, password_hash: passwordHash });
  if (!res.ok) return false;
  appState.student.registered = true;
  return true;
}

function applyStudentToUi() {
  const badge = document.getElementById("student-status-badge");
  const { email, username, passwordHash } = appState.student;
  if (email && username) {
    badge.className = "status-pill status-ok";
    badge.textContent = `Estudiante: ${username} (${email})`;
    appState.labs.lab5.username = username;
    appState.labs.lab5.password = passwordHash;
    const shaEmail = document.getElementById("tool-sha-email");
    const shaOut = document.getElementById("tool-sha-output");
    if (shaEmail) shaEmail.value = email;
    if (shaOut && passwordHash) shaOut.value = passwordHash;
  } else {
    badge.className = "status-pill status-checking";
    badge.textContent = "Sin estudiante configurado";
    appState.labs.lab5.username = "";
    appState.labs.lab5.password = "";
  }
  syncSnippetsFromActiveLab();
  renderLabWorkspace();
}

async function loadStudentFromStorage() {
  try {
    const raw = localStorage.getItem(STUDENT_STORAGE_KEY);
    if (!raw) return;
    const parsed = JSON.parse(raw);
    if (parsed && parsed.email && parsed.username && parsed.passwordHash) {
      appState.student = {
        email: parsed.email,
        username: parsed.username,
        passwordHash: parsed.passwordHash,
        registered: false,
      };
      const emailEl = document.getElementById("student-email-input");
      if (emailEl) emailEl.value = parsed.email;
      await registerStudentInBackend(parsed.email, parsed.passwordHash);
      applyStudentToUi();
    }
  } catch {
    // Ignorar storage corrupto
  }
}

async function saveStudent() {
  const emailEl = document.getElementById("student-email-input");
  const codEl = document.getElementById("student-codigo-input");
  const email = (emailEl?.value || "").trim().toLowerCase();
  const codigo = (codEl?.value || "").trim();

  if (!email.includes("@") || !email.split("@")[0]) {
    alert("Ingresa un correo institucional válido (ej. nombre.apellido@epn.edu.ec).");
    return;
  }
  if (!codigo) {
    alert("Ingresa tu código único para calcular el hash SHA-256.");
    return;
  }

  const username = email.split("@")[0];
  const passwordHash = await computeSha256Hex(`DEVSECGR2SW${email}${codigo}`);
  appState.student = { email, username, passwordHash, registered: false };

  localStorage.setItem(
    STUDENT_STORAGE_KEY,
    JSON.stringify({ email, username, passwordHash })
  );
  if (codEl) codEl.value = "";

  const ok = await registerStudentInBackend(email, passwordHash);
  if (!ok) {
    alert("No se pudo registrar en Auth Server (:8000). Verifica que el servidor esté corriendo.");
  }
  applyStudentToUi();
}

function clearStudent() {
  localStorage.removeItem(STUDENT_STORAGE_KEY);
  appState.student = { email: "", username: "", passwordHash: "", registered: false };
  const emailEl = document.getElementById("student-email-input");
  const codEl = document.getElementById("student-codigo-input");
  const shaEmail = document.getElementById("tool-sha-email");
  const shaCod = document.getElementById("tool-sha-codigo");
  const shaOut = document.getElementById("tool-sha-output");
  if (emailEl) emailEl.value = "";
  if (codEl) codEl.value = "";
  if (shaEmail) shaEmail.value = "";
  if (shaCod) shaCod.value = "";
  if (shaOut) shaOut.value = "";
  applyStudentToUi();
}

async function loadLabConfig() {
  // En modo 100% estático no se requiere petición al backend.
}

/* ---------- Escucha de Callback OAuth vía postMessage ---------- */
window.addEventListener("message", (event) => {
  if (event.origin !== window.location.origin && event.origin !== AUTH_URL) return;
  const data = event.data;
  if (!data || data.type !== "oauth_callback") return;

  const labId = appState.activeLab === "lab2" ? "lab2" : appState.activeLab === "lab4" ? "lab4" : "lab1";
  const st = appState.labs[labId];
  if (data.error) {
    alert(`Error OAuth en callback: ${data.error_description || data.error}`);
    return;
  }
  if (data.state && data.state !== st.state) {
    alert(`⚠️ Posible CSRF: state recibido (${data.state}) no coincide con el enviado (${st.state}).`);
    return;
  }
  if (labId === "lab4" && data.access_token) {
    st.accessToken = data.access_token;
    st.tokenType = data.token_type || "Bearer";
    st.expiresIn = data.expires_in || "300";
    st.grantedScope = data.scope || st.scope;
    st.refreshToken = "";
    st.expandedStep = 3;
    renderLabWorkspace();
    return;
  }
  st.code = data.code || "";
  st.expandedStep = labId === "lab1" ? 4 : 5;
  renderLabWorkspace();
});

/* ---------- Construcción de pasos por Lab ---------- */
function getLabSteps(labId) {
  const st = appState.labs[labId];

  if (labId === "lab1") {
    const authParams = new URLSearchParams({
      response_type: "code",
      client_id: st.clientId,
      redirect_uri: st.redirectUri,
      scope: st.scope,
      state: st.state,
    });
    const tokenBody = {
      grant_type: "authorization_code",
      code: st.code || "<AUTHORIZATION_CODE>",
      redirect_uri: st.redirectUri,
      client_id: st.clientId,
      client_secret: st.clientSecret,
    };

    return [
      {
        num: 1,
        title: "Authorization Request",
        dir: "req",
        arrow: "Client → Auth Server",
        method: "GET",
        endpoint: `${AUTH_URL}/authorize?${authParams.toString()}`,
        headers: { Accept: "text/html" },
        payload: Object.fromEntries(authParams.entries()),
        done: Boolean(st.code),
        actionHtml: `<button class="btn btn-primary btn-sm" onclick="openAuthorizePopup('lab1')">Abrir /authorize en navegador</button>`,
      },
      {
        num: 2,
        title: "User Authentication",
        dir: "req",
        arrow: "User → Auth Server",
        method: "POST",
        endpoint: `${AUTH_URL}/authorize`,
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        payload: {
          username: appState.student.username || "<tu.usuario>",
          password: appState.student.passwordHash || "SHA256('DEVSECGR2SW' + email + codigo_unico)",
          client_id: st.clientId,
          state: st.state,
        },
        done: Boolean(st.code),
      },
      {
        num: 3,
        title: "Authorization Code",
        dir: "res",
        arrow: "Auth Server → Client (Callback)",
        method: "302 Found",
        endpoint: `${st.redirectUri}?code=${st.code || "..."}&state=${st.state}`,
        headers: { Location: `${st.redirectUri}?code=...&state=${st.state}` },
        payload: { code: st.code || "(pendiente de login)", state: st.state },
        done: Boolean(st.code),
        actionHtml: `
          <div class="form-row" style="margin-top:0.5rem">
            <input type="text" id="manual-code-lab1" placeholder="O pega aquí el code manualmente" value="${escapeHtml(st.code)}" />
            <button class="btn btn-sm" onclick="setManualCode('lab1')">Guardar code</button>
          </div>`,
      },
      {
        num: 4,
        title: "Token Exchange (con client_secret)",
        dir: "req",
        arrow: "Client → Auth Server",
        method: "POST",
        endpoint: `${AUTH_URL}/token`,
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        payload: tokenBody,
        done: Boolean(st.accessToken),
        actionHtml: `<button class="btn btn-primary btn-sm" onclick="exchangeToken('lab1')">Ejecutar POST /token</button>`,
      },
      {
        num: 5,
        title: "Access Token (+ refresh_token)",
        dir: "res",
        arrow: "Auth Server → Client",
        method: "200 OK",
        endpoint: `${AUTH_URL}/token`,
        headers: { "Content-Type": "application/json" },
        payload: st.accessToken
          ? {
              access_token: st.accessToken,
              token_type: st.tokenType,
              expires_in: st.expiresIn,
              scope: st.grantedScope,
              refresh_token: st.refreshToken,
            }
          : { info: "Ejecuta el paso 4 para obtener los tokens reales." },
        done: Boolean(st.accessToken),
      },
      {
        num: 6,
        title: "API Request (/api/profile y /api/products)",
        dir: "req",
        arrow: "Client → Resource Server (:8001)",
        method: "GET",
        endpoint: `${RES_URL}/api/profile | ${RES_URL}/api/products`,
        headers: { Authorization: `Bearer ${st.accessToken ? st.accessToken.slice(0, 28) + "..." : "<ACCESS_TOKEN>"}` },
        payload: {
          profile: st.apiProfile || "(sin consultar aún)",
          products: st.apiProducts || "(sin consultar aún)",
        },
        done: Boolean(st.apiProfile || st.apiProducts),
        actionHtml: `
          <div class="form-row">
            <button class="btn btn-green btn-sm" onclick="callResourceApi('lab1', '/api/profile')">GET /api/profile</button>
            <button class="btn btn-green btn-sm" onclick="callResourceApi('lab1', '/api/products')">GET /api/products</button>
          </div>`,
      },
    ];
  }

  if (labId === "lab2") {
    const authParams = new URLSearchParams({
      response_type: "code",
      client_id: st.clientId,
      redirect_uri: st.redirectUri,
      scope: st.scope,
      state: st.state,
      code_challenge: st.codeChallenge || "<CODE_CHALLENGE_S256>",
      code_challenge_method: "S256",
    });

    return [
      {
        num: 1,
        title: "Generate PKCE Pair",
        dir: "req",
        arrow: "Client (Local Browser)",
        method: "LOCAL",
        endpoint: "Web Crypto SHA-256 + Base64URL",
        headers: {},
        payload: {
          code_verifier: st.codeVerifier || "(no generado)",
          code_challenge: st.codeChallenge || "(no generado)",
          code_challenge_method: "S256",
        },
        done: Boolean(st.codeChallenge),
        actionHtml: `<button class="btn btn-primary btn-sm" onclick="generateLab2Pkce()">Generar Par PKCE</button>`,
      },
      {
        num: 2,
        title: "Authorization Request (con code_challenge)",
        dir: "req",
        arrow: "Client → Auth Server",
        method: "GET",
        endpoint: `${AUTH_URL}/authorize?${authParams.toString()}`,
        headers: { Accept: "text/html" },
        payload: Object.fromEntries(authParams.entries()),
        done: Boolean(st.code),
        actionHtml: `<button class="btn btn-primary btn-sm" onclick="openAuthorizePopup('lab2')">Abrir /authorize con PKCE</button>`,
      },
      {
        num: 3,
        title: "User Authentication (Estudiante + SHA-256)",
        dir: "req",
        arrow: "User → Auth Server",
        method: "POST",
        endpoint: `${AUTH_URL}/authorize`,
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        payload: {
          username: appState.student.username || "<tu.usuario>",
          password: appState.student.passwordHash || "SHA256('DEVSECGR2SW' + email + codigo_unico)",
          code_challenge: st.codeChallenge || "<CODE_CHALLENGE>",
          code_challenge_method: "S256",
        },
        done: Boolean(st.code),
      },
      {
        num: 4,
        title: "Authorization Code",
        dir: "res",
        arrow: "Auth Server → Client (Callback)",
        method: "302 Found",
        endpoint: `${st.redirectUri}?code=${st.code || "..."}&state=${st.state}`,
        headers: { Location: `${st.redirectUri}?code=...&state=${st.state}` },
        payload: { code: st.code || "(pendiente de login)", state: st.state },
        done: Boolean(st.code),
        actionHtml: `
          <div class="form-row" style="margin-top:0.5rem">
            <input type="text" id="manual-code-lab2" placeholder="O pega aquí el code manualmente" value="${escapeHtml(st.code)}" />
            <button class="btn btn-sm" onclick="setManualCode('lab2')">Guardar code</button>
          </div>`,
      },
      {
        num: 5,
        title: "Token Exchange with Verifier",
        dir: "req",
        arrow: "Client → Auth Server",
        method: "POST",
        endpoint: `${AUTH_URL}/token`,
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        payload: {
          grant_type: "authorization_code",
          client_id: st.clientId,
          code: st.code || "<AUTHORIZATION_CODE>",
          redirect_uri: st.redirectUri,
          code_verifier: st.codeVerifier || "<CODE_VERIFIER>",
        },
        done: Boolean(st.accessToken),
        actionHtml: `<button class="btn btn-primary btn-sm" onclick="exchangeToken('lab2')">Ejecutar POST /token (PKCE)</button>`,
      },
      {
        num: 6,
        title: "Access Token (+ refresh_token) + Refresh & API",
        dir: "res",
        arrow: "Auth Server ↔ Resource Server (:8001)",
        method: "200 OK",
        endpoint: `${AUTH_URL}/refresh · ${RES_URL}/api/*`,
        headers: { Authorization: `Bearer ${st.accessToken ? st.accessToken.slice(0, 24) + "..." : "<ACCESS_TOKEN>"}` },
        payload: {
          tokens: st.accessToken
            ? {
                access_token: st.accessToken,
                token_type: st.tokenType,
                expires_in: st.expiresIn,
                scope: st.grantedScope,
                refresh_token: st.refreshToken,
              }
            : "(ejecuta el paso 5)",
          refresh_response: st.refreshResult || "(sin probar POST /refresh aún)",
          api_profile: st.apiProfile || "(sin consultar)",
          api_products: st.apiProducts || "(sin consultar)",
        },
        done: Boolean(st.accessToken),
        actionHtml: `
          <div class="form-row">
            <button class="btn btn-primary btn-sm" onclick="refreshLab2Token()">Probar POST /refresh</button>
            <button class="btn btn-green btn-sm" onclick="callResourceApi('lab2', '/api/profile')">GET /api/profile</button>
            <button class="btn btn-green btn-sm" onclick="callResourceApi('lab2', '/api/products')">GET /api/products</button>
          </div>`,
      },
    ];
  }

  if (labId === "lab3") {
    return [
    {
      num: 1,
      title: "Token Request (Client Credentials)",
      dir: "req",
      arrow: "Client → Auth Server",
      method: "POST",
      endpoint: `${AUTH_URL}/token`,
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      payload: {
        grant_type: "client_credentials",
        client_id: st.clientId,
        client_secret: st.clientSecret,
        scope: st.scope,
      },
      done: Boolean(st.accessToken),
      actionHtml: `<button class="btn btn-primary btn-sm" onclick="executeClientCredentials()">Ejecutar POST /token (M2M)</button>`,
    },
    {
      num: 2,
      title: "Access Token (sin refresh_token)",
      dir: "res",
      arrow: "Auth Server → Client",
      method: "200 OK",
      endpoint: `${AUTH_URL}/token`,
      headers: { "Content-Type": "application/json" },
      payload: st.accessToken
        ? {
            access_token: st.accessToken,
            token_type: st.tokenType,
            expires_in: st.expiresIn,
            scope: st.grantedScope,
          }
        : { info: "Ejecuta el paso 1 para emitir el token M2M." },
      done: Boolean(st.accessToken),
    },
    {
      num: 3,
      title: "API Request (/api/products)",
      dir: "req",
      arrow: "Client → Resource Server (:8001)",
      method: "GET",
      endpoint: `${RES_URL}/api/products`,
      headers: { Authorization: `Bearer ${st.accessToken ? st.accessToken.slice(0, 28) + "..." : "<ACCESS_TOKEN>"}` },
      payload: st.apiProducts || { info: "Haz clic en el botón para consultar /api/products" },
      done: Boolean(st.apiProducts),
      actionHtml: `<button class="btn btn-green btn-sm" onclick="callResourceApi('lab3', '/api/products')">GET /api/products</button>`,
    },
  ];
  }

  if (labId === "lab4") {
    const authParams = new URLSearchParams({
      response_type: "token",
      client_id: st.clientId,
      redirect_uri: st.redirectUri,
      scope: st.scope,
      state: st.state,
    });
    return [
      {
        num: 1,
        title: "Authorization Request (response_type=token)",
        dir: "req",
        arrow: "Client → Auth Server",
        method: "GET",
        endpoint: `${AUTH_URL}/authorize?${authParams.toString()}`,
        headers: { Accept: "text/html" },
        payload: Object.fromEntries(authParams.entries()),
        done: Boolean(st.accessToken),
        actionHtml: `<button class="btn btn-primary btn-sm" onclick="openAuthorizePopup('lab4')">Abrir /authorize (Implicit)</button>`,
      },
      {
        num: 2,
        title: "User Authentication (Estudiante)",
        dir: "req",
        arrow: "User → Auth Server",
        method: "POST",
        endpoint: `${AUTH_URL}/authorize`,
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        payload: {
          response_type: "token",
          username: appState.student.username || "<tu.usuario>",
          password: appState.student.passwordHash || "SHA256('DEVSECGR2SW' + email + codigo_unico)",
          client_id: st.clientId,
        },
        done: Boolean(st.accessToken),
      },
      {
        num: 3,
        title: "Access Token in Fragment (#access_token=...)",
        dir: "res",
        arrow: "Auth Server → Client (Fragmento URL)",
        method: "302 Found",
        endpoint: `${st.redirectUri}#access_token=${st.accessToken ? st.accessToken.slice(0, 20) + "..." : "..."}&token_type=Bearer&expires_in=300`,
        headers: { Nota: "El fragmento # se lee solo en JS del navegador; nunca viaja al backend." },
        payload: {
          access_token: st.accessToken || "(pendiente de login)",
          token_type: st.tokenType || "Bearer",
          expires_in: st.expiresIn || 300,
          refresh_token: "NO EMITIDO en flujo Implicit",
          api_profile: st.apiProfile || "(sin consultar aún)",
        },
        done: Boolean(st.accessToken),
        actionHtml: `<button class="btn btn-green btn-sm" onclick="callResourceApi('lab4', '/api/profile')">Probar GET /api/profile (:8001)</button>`,
      },
    ];
  }

  if (labId === "lab5") {
    return [
      {
        num: 1,
        title: "User Credentials (directo al Cliente)",
        dir: "req",
        arrow: "User → Client",
        method: "INPUT",
        endpoint: "Formulario local del Cliente",
        headers: {},
        payload: {
          username: st.username,
          password: st.password ? `${st.password.slice(0, 16)}...` : "(ingresa el hash SHA-256)",
        },
        done: Boolean(st.password),
        actionHtml: `
          <div class="form-row">
            <input type="text" id="ropc-user" value="${escapeHtml(st.username)}" placeholder="Usuario" style="max-width:180px" />
            <input type="password" id="ropc-pass" value="${escapeHtml(st.password)}" placeholder="Hash SHA-256 de la fórmula de clase" />
            <button class="btn btn-sm" onclick="fillRopcFromSha()">Usar hash de Calculadora</button>
          </div>`,
      },
      {
        num: 2,
        title: "Token Request (grant_type=password)",
        dir: "req",
        arrow: "Client → Auth Server",
        method: "POST",
        endpoint: `${AUTH_URL}/token`,
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        payload: {
          grant_type: "password",
          client_id: st.clientId,
          username: st.username,
          password: st.password ? `${st.password.slice(0, 16)}...` : "<PASSWORD_SHA256>",
          scope: st.scope,
        },
        done: Boolean(st.accessToken),
        actionHtml: `<button class="btn btn-primary btn-sm" onclick="executeRopc()">Ejecutar POST /token (ROPC)</button>`,
      },
      {
        num: 3,
        title: "Access Token (JSON)",
        dir: "res",
        arrow: "Auth Server → Client",
        method: "200 OK",
        endpoint: `${AUTH_URL}/token · ${RES_URL}/api/profile`,
        headers: { "Content-Type": "application/json" },
        payload: st.accessToken
          ? {
              access_token: st.accessToken,
              token_type: st.tokenType,
              expires_in: st.expiresIn,
              scope: st.grantedScope,
              refresh_token: st.refreshToken,
              api_profile: st.apiProfile || "(sin consultar aún)",
            }
          : { info: "Ejecuta el paso 2 para obtener el token." },
        done: Boolean(st.accessToken),
        actionHtml: `<button class="btn btn-green btn-sm" onclick="callResourceApi('lab5', '/api/profile')">GET /api/profile (:8001)</button>`,
      },
    ];
  }

  // Lab 6: Device Code (RFC 8628)
  return [
    {
      num: 1,
      title: "Device Authorization Request",
      dir: "req",
      arrow: "Client → Auth Server",
      method: "POST",
      endpoint: `${AUTH_URL}/device/code`,
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      payload: { client_id: st.clientId, scope: st.scope },
      done: Boolean(st.deviceCode),
      actionHtml: `<button class="btn btn-primary btn-sm" onclick="requestDeviceCode()">Solicitar POST /device/code</button>`,
    },
    {
      num: 2,
      title: "Device Code Response",
      dir: "res",
      arrow: "Auth Server → Client",
      method: "200 OK",
      endpoint: `${AUTH_URL}/device/code`,
      headers: { "Content-Type": "application/json" },
      payload: st.deviceCode
        ? {
            device_code: st.deviceCode,
            user_code: st.userCode,
            verification_uri: st.verificationUri,
            interval: st.interval,
            expires_in: st.expiresInDevice,
          }
        : { info: "Ejecuta el paso 1 primero." },
      done: Boolean(st.deviceCode),
    },
    {
      num: 3,
      title: "Display Code to User",
      dir: "res",
      arrow: "Client → User",
      method: "UI",
      endpoint: st.verificationUri || `${AUTH_URL}/device`,
      headers: {},
      payload: {
        mensaje: st.userCode
          ? `Visita ${st.verificationUri} e ingresa el código: ${st.userCode}`
          : "Esperando user_code del paso 1",
      },
      done: Boolean(st.userCode),
    },
    {
      num: 4,
      title: "User Authorizes (/device)",
      dir: "req",
      arrow: "User → Auth Server",
      method: "GET/POST",
      endpoint: st.verificationUriComplete || `${AUTH_URL}/device`,
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      payload: { user_code: st.userCode || "<USER_CODE>", action: "approve" },
      done: Boolean(st.accessToken),
      actionHtml: `<button class="btn btn-primary btn-sm" onclick="openDeviceVerification()">Abrir /device para autorizar</button>`,
    },
    {
      num: 5,
      title: "Poll for Token (device_code)",
      dir: "req",
      arrow: "Client → Auth Server",
      method: "POST",
      endpoint: `${AUTH_URL}/token`,
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      payload: {
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        client_id: st.clientId,
        device_code: st.deviceCode || "<DEVICE_CODE>",
      },
      done: Boolean(st.accessToken),
      actionHtml: `
        <div class="form-row">
          <button class="btn btn-primary btn-sm" onclick="pollDeviceToken()">Hacer Polling (POST /token)</button>
          ${st.pollResult ? `<span class="pill">${escapeHtml(st.pollResult)}</span>` : ""}
        </div>`,
    },
    {
      num: 6,
      title: "Access Token (+ API Resource Server)",
      dir: "res",
      arrow: "Auth Server ↔ Resource Server (:8001)",
      method: "200 OK",
      endpoint: `${AUTH_URL}/token · ${RES_URL}/api/*`,
      headers: { Authorization: `Bearer ${st.accessToken ? st.accessToken.slice(0, 24) + "..." : "<ACCESS_TOKEN>"}` },
      payload: st.accessToken
        ? {
            access_token: st.accessToken,
            token_type: st.tokenType,
            expires_in: st.expiresIn,
            scope: st.grantedScope,
            refresh_token: st.refreshToken,
            api_profile: st.apiProfile || "(sin consultar)",
            api_products: st.apiProducts || "(sin consultar)",
          }
        : { info: "Completa el polling tras aprobar en /device." },
      done: Boolean(st.accessToken),
      actionHtml: `
        <div class="form-row">
          <button class="btn btn-green btn-sm" onclick="callResourceApi('lab6', '/api/profile')">GET /api/profile</button>
          <button class="btn btn-green btn-sm" onclick="callResourceApi('lab6', '/api/products')">GET /api/products</button>
        </div>`,
    },
  ];
}

/* ---------- Acciones interactivas contra el backend real ---------- */
window.generateLab2Pkce = async function () {
  const st = appState.labs.lab2;
  st.codeVerifier = generateCodeVerifier(64);
  st.codeChallenge = await computeS256Challenge(st.codeVerifier);
  st.expandedStep = 2;
  renderLabWorkspace();
};

window.fillRopcFromSha = function () {
  const sha = document.getElementById("tool-sha-output")?.value || "";
  if (!sha) return alert("Calcula primero el hash en Herramientas.");
  appState.labs.lab5.password = sha;
  renderLabWorkspace();
};

window.executeRopc = async function () {
  const st = appState.labs.lab5;
  const uEl = document.getElementById("ropc-user");
  const pEl = document.getElementById("ropc-pass");
  if (uEl) st.username = uEl.value.trim();
  if (pEl) st.password = pEl.value.trim();
  if (!st.password) return alert("Ingresa el password (hash SHA-256) en el Paso 1.");

  const resp = await window.OAuthMockServer.tokenPost({
    grant_type: "password",
    client_id: st.clientId,
    username: st.username,
    password: st.password,
    scope: st.scope,
  });
  const data = resp.body;
  if (!resp.ok) {
    alert(`Error ${resp.status}: ${data.error_description || data.error}`);
    return;
  }
  st.accessToken = data.access_token || "";
  st.refreshToken = data.refresh_token || "";
  st.tokenType = data.token_type || "Bearer";
  st.expiresIn = data.expires_in ?? "";
  st.grantedScope = data.scope || "";
  st.expandedStep = 3;
  renderLabWorkspace();
};

window.requestDeviceCode = async function () {
  const st = appState.labs.lab6;
  const resp = window.OAuthMockServer.deviceCodePost({ client_id: st.clientId, scope: st.scope });
  const data = resp.body;
  if (!resp.ok) return alert(`Error ${resp.status}: ${data.error_description || data.error}`);
  st.deviceCode = data.device_code;
  st.userCode = data.user_code;
  st.verificationUri = data.verification_uri;
  st.verificationUriComplete = data.verification_uri_complete;
  st.interval = data.interval;
  st.expiresInDevice = data.expires_in;
  st.pollResult = null;
  st.expandedStep = 3;
  renderLabWorkspace();
};

function closeOAuthModal() {
  document.getElementById("oauth-modal")?.classList.add("hidden");
}

function openOAuthModal(title, htmlContent) {
  document.getElementById("modal-title").textContent = title;
  document.getElementById("modal-body").innerHTML = htmlContent;
  document.getElementById("oauth-modal").classList.remove("hidden");
}

window.openDeviceVerification = function () {
  const st = appState.labs.lab6;
  if (!appState.student.email) {
    alert("Primero configura tu correo institucional y código único en 'Configura tu estudiante' arriba.");
    return;
  }
  openOAuthModal(
    "Autorizar Dispositivo (RFC 8628 — /device)",
    `
      <div class="modal-meta">
        <div><strong>Endpoint simulado:</strong> <code>GET/POST /device</code></div>
        <div>Ingresa el <code>user_code</code> mostrado en el dispositivo y autentícate.</div>
      </div>
      <div id="dev-modal-feedback"></div>
      <label for="dev-user-code">Código de usuario (user_code)</label>
      <input id="dev-user-code" type="text" value="${escapeHtml(st.userCode)}" placeholder="XXXX-XXXX" style="margin-bottom:0.65rem;text-transform:uppercase" />
      <label for="dev-username">Usuario o Email</label>
      <input id="dev-username" type="text" value="${escapeHtml(appState.student.username)}" style="margin-bottom:0.65rem" />
      <label for="dev-password">Contraseña (SHA-256 hex minúsculas)</label>
      <input id="dev-password" type="password" value="${escapeHtml(appState.student.passwordHash)}" style="margin-bottom:0.85rem" />
      <div class="form-row">
        <button type="button" class="btn btn-green" onclick="submitDeviceModal('approve')">Autorizar</button>
        <button type="button" class="btn btn-danger" onclick="submitDeviceModal('deny')">Rechazar</button>
      </div>
    `
  );
};

window.submitDeviceModal = function (action) {
  const user_code = document.getElementById("dev-user-code")?.value || "";
  const username = document.getElementById("dev-username")?.value || "";
  const password = document.getElementById("dev-password")?.value || "";
  const res = window.OAuthMockServer.deviceVerifyPost({ user_code, username, password, action });
  const fb = document.getElementById("dev-modal-feedback");
  if (!res.ok) {
    fb.innerHTML = `<div class="modal-error">${escapeHtml(res.body.detail)}</div>`;
    return;
  }
  fb.innerHTML = `<div class="${action === "approve" ? "modal-ok" : "modal-error"}">${escapeHtml(res.body.message)}</div>`;
};

window.pollDeviceToken = async function () {
  const st = appState.labs.lab6;
  if (!st.deviceCode) return alert("Primero ejecuta el Paso 1 (POST /device/code).");
  const resp = await window.OAuthMockServer.tokenPost({
    grant_type: "urn:ietf:params:oauth:grant-type:device_code",
    client_id: st.clientId,
    device_code: st.deviceCode,
  });
  const data = resp.body;
  if (!resp.ok) {
    st.pollResult = `HTTP ${resp.status}: ${data.error}`;
    renderLabWorkspace();
    return;
  }
  st.pollResult = "HTTP 200: Autorizado";
  st.accessToken = data.access_token || "";
  st.refreshToken = data.refresh_token || "";
  st.tokenType = data.token_type || "Bearer";
  st.expiresIn = data.expires_in ?? "";
  st.grantedScope = data.scope || "";
  st.expandedStep = 6;
  renderLabWorkspace();
};

window.openAuthorizePopup = function (labId) {
  const st = appState.labs[labId];
  if (labId === "lab2" && !st.codeChallenge) {
    alert("Primero genera el par PKCE en el Paso 1.");
    return;
  }
  if (!appState.student.email) {
    alert("Primero configura tu correo institucional y código único en 'Configura tu estudiante' arriba.");
    return;
  }
  const badgeText =
    labId === "lab4"
      ? "Implicit Flow (DEPRECATED — response_type=token)"
      : labId === "lab2"
      ? `PKCE S256 activo: ${st.codeChallenge.slice(0, 16)}...`
      : "Authorization Code estándar";

  openOAuthModal(
    "Authorization Server — /authorize",
    `
      <div class="modal-meta">
        <div><strong>Flujo:</strong> <code>${escapeHtml(badgeText)}</code></div>
        <div><strong>client_id:</strong> <code>${escapeHtml(st.clientId)}</code></div>
        <div><strong>scope:</strong> <code>${escapeHtml(st.scope)}</code></div>
        <div><strong>state:</strong> <code>${escapeHtml(st.state)}</code></div>
      </div>
      <div id="auth-modal-feedback"></div>
      <label for="auth-username">Usuario o Email</label>
      <input id="auth-username" type="text" value="${escapeHtml(appState.student.username)}" style="margin-bottom:0.65rem" />
      <label for="auth-password">Contraseña (SHA-256 hex minúsculas)</label>
      <input id="auth-password" type="password" value="${escapeHtml(appState.student.passwordHash)}" placeholder="Hash SHA-256 de la fórmula de clase" style="margin-bottom:0.85rem" />
      <button type="button" class="btn btn-primary" style="width:100%" onclick="submitAuthorizeModal('${labId}')">
        ${labId === "lab4" ? "Autorizar y Emitir Token en Fragmento (#)" : "Autorizar y Generar Code"}
      </button>
    `
  );
};

window.submitAuthorizeModal = async function (labId) {
  const st = appState.labs[labId];
  const username = document.getElementById("auth-username")?.value || "";
  const password = document.getElementById("auth-password")?.value || "";
  const res = await window.OAuthMockServer.authorizePost({
    response_type: labId === "lab4" ? "token" : "code",
    client_id: st.clientId,
    redirect_uri: st.redirectUri,
    scope: st.scope,
    state: st.state,
    code_challenge: labId === "lab2" ? st.codeChallenge : "",
    code_challenge_method: labId === "lab2" ? "S256" : "",
    username,
    password,
  });

  if (!res.ok) {
    document.getElementById("auth-modal-feedback").innerHTML = `<div class="modal-error">${escapeHtml(res.body.error_description || res.body.error)}</div>`;
    return;
  }

  closeOAuthModal();
  if (labId === "lab4" && res.body.fragment) {
    const f = res.body.fragment;
    st.accessToken = f.access_token;
    st.tokenType = f.token_type || "Bearer";
    st.expiresIn = f.expires_in;
    st.grantedScope = f.scope;
    st.refreshToken = "";
    st.expandedStep = 3;
    renderLabWorkspace();
    return;
  }
  st.code = res.body.code;
  st.expandedStep = labId === "lab1" ? 4 : 5;
  renderLabWorkspace();
};

window.setManualCode = function (labId) {
  const input = document.getElementById(`manual-code-${labId}`);
  if (!input) return;
  appState.labs[labId].code = input.value.trim();
  appState.labs[labId].expandedStep = labId === "lab1" ? 4 : 5;
  renderLabWorkspace();
};

window.exchangeToken = async function (labId) {
  const st = appState.labs[labId];
  if (!st.code) {
    alert("Primero obtén el authorization code en /authorize.");
    return;
  }
  const payload = {
    grant_type: "authorization_code",
    code: st.code,
    redirect_uri: st.redirectUri,
    client_id: st.clientId,
  };
  if (labId === "lab1") {
    payload.client_secret = st.clientSecret;
  } else {
    payload.code_verifier = st.codeVerifier;
  }

  const resp = await window.OAuthMockServer.tokenPost(payload);
  const data = resp.body;
  if (!resp.ok) {
    alert(`Error ${resp.status}: ${data.error_description || data.error}`);
    return;
  }
  st.lastUsedCode = st.code;
  st.accessToken = data.access_token || "";
  st.refreshToken = data.refresh_token || "";
  st.tokenType = data.token_type || "Bearer";
  st.expiresIn = data.expires_in ?? "";
  st.grantedScope = data.scope || "";
  st.expandedStep = 6;
  renderLabWorkspace();
};

window.refreshLab2Token = async function () {
  const st = appState.labs.lab2;
  if (!st.refreshToken) {
    alert("No hay refresh_token disponible. Ejecuta primero el Paso 5.");
    return;
  }
  const resp = await window.OAuthMockServer.refreshPost({ refresh_token: st.refreshToken });
  const data = resp.body;
  st.refreshResult = { status: resp.status, body: data };
  if (resp.ok) {
    st.accessToken = data.access_token;
    st.refreshToken = data.refresh_token;
    st.expiresIn = data.expires_in;
    st.grantedScope = data.scope;
  }
  renderLabWorkspace();
};

window.executeClientCredentials = async function () {
  const st = appState.labs.lab3;
  const resp = await window.OAuthMockServer.tokenPost({
    grant_type: "client_credentials",
    client_id: st.clientId,
    client_secret: st.clientSecret,
    scope: st.scope,
  });
  const data = resp.body;
  if (!resp.ok) {
    alert(`Error ${resp.status}: ${data.error_description || data.error}`);
    return;
  }
  st.accessToken = data.access_token || "";
  st.refreshToken = "";
  st.tokenType = data.token_type || "Bearer";
  st.expiresIn = data.expires_in ?? "";
  st.grantedScope = data.scope || "";
  st.expandedStep = 3;
  renderLabWorkspace();
};

window.callResourceApi = async function (labId, path) {
  const st = appState.labs[labId];
  if (!st.accessToken) {
    alert("Primero obtén un access_token.");
    return;
  }
  const resp = await window.OAuthMockServer.resourceApiGet(path, {
    Authorization: `Bearer ${st.accessToken}`,
  });
  const wrapped = { status: resp.status, body: resp.body };
  if (path.includes("profile")) st.apiProfile = wrapped;
  else st.apiProducts = wrapped;
  renderLabWorkspace();
};

window.runErrorChallenge = async function (labId, type) {
  const st = appState.labs[labId];
  let result = null;
  if (type === "reuse_code") {
    const codeToReuse = st.lastUsedCode || st.code || "codigo_ya_usado_demo";
    const payload = {
      grant_type: "authorization_code",
      code: codeToReuse,
      redirect_uri: `${AUTH_URL}/callback`,
      client_id: st.clientId,
    };
    if (labId === "lab1") payload.client_secret = st.clientSecret;
    else payload.code_verifier = st.codeVerifier || "verifier";
    const r = await window.OAuthMockServer.tokenPost(payload);
    result = { reto: "Reutilizar authorization code", status: r.status, body: r.body };
  } else if (type === "bad_verifier") {
    const r = await window.OAuthMockServer.tokenPost({
      grant_type: "authorization_code",
      code: st.code || st.lastUsedCode || "code_invalido",
      redirect_uri: `${AUTH_URL}/callback`,
      client_id: "lab-pkce-client",
      code_verifier: "VERIFIER_INCORRECTO_PARA_PRUEBA_DE_SEGURIDAD_12345",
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
      reto: labId === "lab3" ? "GET /api/profile sin scope profile:read (403)" : "GET /api/products sin Bearer token (401)",
      status: r.status,
      body: r.body,
    };
  }
  st.challengeResult = result;
  renderLabWorkspace();
};

window.toggleStep = function (labId, num) {
  const st = appState.labs[labId];
  st.expandedStep = st.expandedStep === num ? null : num;
  renderLabWorkspace();
};

window.advanceHint = function (labId) {
  const st = appState.labs[labId];
  st.hintLevel = (st.hintLevel + 1) % 4;
  renderLabWorkspace();
};

window.advanceStepHint = function (labId, stepNum) {
  const key = `${labId}-${stepNum}`;
  const cur = appState.stepHints[key] || 0;
  appState.stepHints[key] = (cur + 1) % 4;
  renderLabWorkspace();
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
  st.expandedStep = 1;
  st.hintLevel = 0;
  if (labId === "lab2") {
    st.codeVerifier = "";
    st.codeChallenge = "";
    st.refreshResult = null;
  }
  if (labId === "lab5") {
    st.password = "";
  }
  if (labId === "lab6") {
    st.deviceCode = "";
    st.userCode = "";
    st.verificationUri = "";
    st.verificationUriComplete = "";
    st.pollResult = null;
  }
  renderLabWorkspace();
};

/* ---------- Renderizado del Lab Workspace ---------- */
function getStepHints(labId, step) {
  const map = {
    lab1: {
      1: [
        "Pista 1: Envía response_type=code, client_id=lab-web-client, redirect_uri y state a GET /authorize.",
        "Pista 2: state es un valor aleatorio para prevenir CSRF; el cliente debe verificarlo al volver del callback.",
        "Solución: Haz clic en 'Abrir /authorize en navegador' para iniciar la redirección al Authorization Server.",
      ],
      2: [
        "Pista 1: El usuario ingresa su username (parte antes del @) y su hash SHA-256.",
        "Pista 2: La fórmula es SHA256('DEVSECGR2SW' + email + codigo_unico) en minúsculas.",
        "Solución: Configura tu estudiante arriba, pega tu hash en el formulario de :8000/authorize y presiona Autorizar.",
      ],
      3: [
        "Pista 1: El Auth Server responde 302 Found hacia /callback?code=...&state=....",
        "Pista 2: El code tiene vida corta (máx. 10 min) y es de un solo uso.",
        "Solución: El popup enviará el code automáticamente; si no, cópialo del callback y pégalo en el campo manual.",
      ],
      4: [
        "Pista 1: El cliente confidencial envía grant_type=authorization_code, code y client_secret a POST /token.",
        "Pista 2: client_secret autentica al backend del cliente; nunca debe viajar en el navegador.",
        "Solución: Haz clic en 'Ejecutar POST /token' para canjear el code por tokens.",
      ],
      5: [
        "Pista 1: Recibes access_token (JWT HS256), token_type=Bearer, expires_in y refresh_token.",
        "Pista 2: Puedes inspeccionar el JWT en Herramientas → Decodificador JWT.",
        "Solución: Verifica que scope incluye 'profile:read products:read' y guarda el refresh_token para renovar.",
      ],
      6: [
        "Pista 1: Envía Authorization: Bearer <access_token> al Resource Server (:8001).",
        "Pista 2: /api/profile exige scope profile:read y /api/products exige products:read.",
        "Solución: Usa los botones GET /api/profile y GET /api/products para probar respuestas 200 OK.",
      ],
    },
    lab2: {
      1: [
        "Pista 1: Genera code_verifier (43–128 chars aleatorios) y code_challenge = Base64URL(SHA256(code_verifier)).",
        "Pista 2: PKCE evita que un atacante que intercepte el code en el navegador pueda canjearlo sin el verifier.",
        "Solución: Presiona 'Generar Par PKCE' antes de abrir /authorize.",
      ],
      2: [
        "Pista 1: En GET /authorize se envía code_challenge y code_challenge_method=S256 (nunca plain).",
        "Pista 2: El code_verifier NO se envía aquí; queda guardado solo en el cliente.",
        "Solución: Haz clic en 'Abrir /authorize con PKCE'.",
      ],
      3: [
        "Pista 1: Autentícate con el estudiante configurado y su hash SHA-256.",
        "Pista 2: El Auth Server asocia el code_challenge recibido al authorization_code que va a emitir.",
        "Solución: Ingresa el hash SHA-256 en la ventana emergente de :8000/authorize.",
      ],
      4: [
        "Pista 1: Recibes ?code=...&state=... en /callback.",
        "Pista 2: Valida que state coincida con el enviado en el Paso 2.",
        "Solución: Espera el retorno automático del popup o pega el code manualmente.",
      ],
      5: [
        "Pista 1: Envía grant_type=authorization_code, code y code_verifier a POST /token (sin client_secret).",
        "Pista 2: El servidor recalcula Base64URL(SHA256(code_verifier)) y lo compara con code_challenge.",
        "Solución: Presiona 'Ejecutar POST /token (PKCE)'.",
      ],
      6: [
        "Pista 1: Puedes renovar el access_token enviando refresh_token a POST /refresh (con rotación).",
        "Pista 2: Luego llama a :8001/api/profile y :8001/api/products con el access_token vigente.",
        "Solución: Prueba 'Probar POST /refresh' y luego los botones de Resource Server.",
      ],
    },
    lab3: {
      1: [
        "Pista 1: Envía grant_type=client_credentials, client_id y client_secret a POST /token.",
        "Pista 2: No hay usuario ni /authorize; es comunicación directa servidor a servidor.",
        "Solución: Haz clic en 'Ejecutar POST /token (M2M)'.",
      ],
      2: [
        "Pista 1: El Auth Server devuelve access_token, token_type, expires_in y scope (products:read).",
        "Pista 2: No se emite refresh_token porque el cliente puede volver a autenticarse con su secret.",
        "Solución: Confirma que refresh_token no aparece en la respuesta.",
      ],
      3: [
        "Pista 1: Usa Authorization: Bearer <access_token> para llamar a GET /api/products.",
        "Pista 2: Si intentas llamar a /api/profile recibirás 403 Forbidden porque falta scope profile:read.",
        "Solución: Presiona 'GET /api/products' para ver los 4 productos.",
      ],
    },
    lab4: {
      1: [
        "Pista 1: Envía response_type=token a GET /authorize con client_id=lab-implicit-client.",
        "Pista 2: A diferencia de Authorization Code, aquí no se pide un code intermedio.",
        "Solución: Haz clic en 'Abrir /authorize (Implicit)'.",
      ],
      2: [
        "Pista 1: Inicia sesión con tu estudiante y hash SHA-256.",
        "Pista 2: El Auth Server emitirá el access_token directamente en la redirección.",
        "Solución: Completa el login en la ventana de :8000/authorize.",
      ],
      3: [
        "Pista 1: El token llega en el fragmento #access_token=... (después de #), nunca enviado al servidor.",
        "Pista 2: No hay refresh_token por seguridad al estar expuesto el token en la URL del navegador.",
        "Solución: Lee el token capturado y prueba 'GET /api/profile (:8001)'.",
      ],
    },
    lab5: {
      1: [
        "Pista 1: En ROPC el usuario entrega username y password directamente a la app cliente.",
        "Pista 2: Esto rompe la delegación de OAuth y expone la contraseña si el cliente es vulnerado.",
        "Solución: Usa 'Configura tu estudiante' arriba para pre-rellenar username y hash SHA-256.",
      ],
      2: [
        "Pista 1: El cliente envía grant_type=password, client_id, username, password y scope a POST /token.",
        "Pista 2: Si el hash es incorrecto, :8000 responde 401 invalid_grant.",
        "Solución: Presiona 'Ejecutar POST /token (ROPC)'.",
      ],
      3: [
        "Pista 1: El servidor devuelve access_token y refresh_token en JSON.",
        "Pista 2: Usa el access_token para consultar GET /api/profile en :8001.",
        "Solución: Presiona 'GET /api/profile (:8001)' para verificar el usuario autenticado.",
      ],
    },
    lab6: {
      1: [
        "Pista 1: El dispositivo sin navegador solicita códigos enviando client_id y scope a POST /device/code.",
        "Pista 2: No requiere interacción de usuario todavía.",
        "Solución: Haz clic en 'Solicitar POST /device/code'.",
      ],
      2: [
        "Pista 1: Recibes device_code (secreto para polling), user_code (corto para el usuario), verification_uri e interval.",
        "Pista 2: interval indica cuántos segundos esperar entre intentos de polling.",
        "Solución: Revisa el user_code generado en el payload.",
      ],
      3: [
        "Pista 1: El dispositivo muestra en pantalla el user_code y la verification_uri.",
        "Pista 2: El usuario usará otro dispositivo con navegador (ej. su teléfono) para aprobar.",
        "Solución: Copia o anota el user_code para el siguiente paso.",
      ],
      4: [
        "Pista 1: Abre /device, ingresa el user_code, autentícate con tu estudiante y pulsa Autorizar.",
        "Pista 2: Si pulsas Rechazar, el polling devolverá access_denied.",
        "Solución: Haz clic en 'Abrir /device para autorizar' y aprueba el código.",
      ],
      5: [
        "Pista 1: El dispositivo hace polling a POST /token con grant_type=urn:ietf:params:oauth:grant-type:device_code.",
        "Pista 2: Antes de aprobar devuelve 400 authorization_pending; si consultas muy rápido devuelve slow_down.",
        "Solución: Prueba polling antes y después de aprobar en /device.",
      ],
      6: [
        "Pista 1: Una vez aprobado, POST /token devuelve 200 OK con access_token y refresh_token.",
        "Pista 2: Usa el access_token en :8001/api/profile y :8001/api/products.",
        "Solución: Prueba los botones GET /api/profile y GET /api/products.",
      ],
    },
  };
  return (map[labId] && map[labId][step.num]) || [
    "Pista 1: Revisa los parámetros HTTP del paso.",
    "Pista 2: Verifica que el estudiante esté configurado arriba.",
    "Solución: Ejecuta el botón de acción de este paso.",
  ];
}

function renderLabWorkspace() {
  const labId = appState.activeLab;
  const def = LAB_DEFS[labId];
  const st = appState.labs[labId];
  const steps = getLabSteps(labId);
  const container = document.getElementById("lab-workspace");

  const actorsCols = def.actors
    .map((a) => `<div class="seq-actor-box">${escapeHtml(a)}</div>`)
    .join("");

  const stepsHtml = steps
    .map((s) => {
      const expanded = st.expandedStep === s.num ? "expanded" : "";
      const done = s.done ? "done" : "";
      const arrowClass = s.dir === "req" ? "arrow-req" : "arrow-res";
      const copyPayload = JSON.stringify(
        { method: s.method, endpoint: s.endpoint, headers: s.headers, payload: s.payload },
        null,
        2
      );
      const stepHints = getStepHints(labId, s);
      const sHintLvl = appState.stepHints[`${labId}-${s.num}`] || 0;
      const sHintBtn =
        sHintLvl === 0
          ? "Pista 1"
          : sHintLvl === 1
          ? "Pista 2"
          : sHintLvl === 2
          ? "Ver solución"
          : "Ocultar pista";
      const sHintBox =
        sHintLvl > 0
          ? `<div class="hint-content">${escapeHtml(stepHints[sHintLvl - 1])}</div>`
          : "";
      return `
      <div class="seq-step ${expanded} ${done}">
        <div class="seq-step-head" onclick="toggleStep('${labId}', ${s.num})">
          <div class="seq-step-title">
            <span class="step-num">${s.num}</span>
            <span>${escapeHtml(s.title)}</span>
          </div>
          <span class="arrow-pill ${arrowClass}">${escapeHtml(s.arrow)} · ${escapeHtml(s.method)}</span>
        </div>
        <div class="seq-step-body">
          <div class="step-meta-grid">
            <div class="kv-box"><strong>Método</strong><code>${escapeHtml(s.method)}</code></div>
            <div class="kv-box"><strong>Endpoint</strong><code style="word-break:break-all">${escapeHtml(s.endpoint)}</code></div>
          </div>
          ${s.actionHtml ? `<div style="margin-bottom:0.75rem">${s.actionHtml}</div>` : ""}
          <div class="field-label">
            <span>Headers y Parámetros / Payload</span>
            <button class="btn-copy" onclick='copyText(${JSON.stringify(copyPayload)}, this)'>Copiar</button>
          </div>
          <pre>${escapeHtml(copyPayload)}</pre>
          <div class="step-hint-box">
            <button class="btn btn-sm" onclick="advanceStepHint('${labId}', ${s.num})">${sHintBtn}</button>
            ${sHintBox}
          </div>
        </div>
      </div>`;
    })
    .join("");

  const hintText =
    st.hintLevel === 0
      ? ""
      : `<div class="hint-content">${escapeHtml(def.hints[st.hintLevel - 1])}</div>`;
  const hintBtnLabel =
    st.hintLevel === 0
      ? "Ver Pista 1"
      : st.hintLevel === 1
      ? "Ver Pista 2"
      : st.hintLevel === 2
      ? "Ver solución"
      : "Ocultar pistas";

  container.innerHTML = `
    <section class="panel">
      <div class="panel-header">
        <div>
          <h2>${escapeHtml(def.title)}</h2>
          <div class="actors-row">
            ${def.actors.map((a) => `<span class="actor-chip">${escapeHtml(a)}</span>`).join("")}
          </div>
        </div>
        <button class="btn btn-sm" onclick="resetLab('${labId}')">Reiniciar Lab</button>
      </div>

      <div class="seq-actors" style="grid-template-columns: repeat(${def.actors.length}, minmax(120px, 1fr))">
        ${actorsCols}
      </div>
      <div class="seq-steps">${stepsHtml}</div>
    </section>

    <div class="lab-bottom-grid">
      <!-- Tabla resumen de campos de respuesta -->
      <section class="panel">
        <div class="panel-header"><h3>Resumen de campos de respuesta</h3></div>
        <table class="data-table">
          <thead><tr><th>Campo</th><th>Valor actual</th></tr></thead>
          <tbody>
            <tr><td><code>access_token</code></td><td class="val-cell">${escapeHtml(st.accessToken || "—")}</td></tr>
            <tr><td><code>token_type</code></td><td class="val-cell">${escapeHtml(st.tokenType || "—")}</td></tr>
            <tr><td><code>expires_in</code></td><td class="val-cell">${escapeHtml(st.expiresIn !== "" ? `${st.expiresIn} s` : "—")}</td></tr>
            <tr><td><code>refresh_token</code></td><td class="val-cell">${labId === "lab3" || labId === "lab4" ? "No aplica en este flujo" : escapeHtml(st.refreshToken || "—")}</td></tr>
            <tr><td><code>scope</code></td><td class="val-cell">${escapeHtml(st.grantedScope || "—")}</td></tr>
          </tbody>
        </table>
      </section>

      <!-- Notas de seguridad + Pistas progresivas -->
      <section class="panel">
        <div class="panel-header"><h3>Notas de seguridad</h3></div>
        <ul class="security-list">
          ${def.securityNotes.map((n) => `<li>${escapeHtml(n)}</li>`).join("")}
        </ul>
        <div class="hint-box">
          <button class="btn btn-sm" onclick="advanceHint('${labId}')">${hintBtnLabel}</button>
          ${hintText}
        </div>
      </section>
    </div>

    <!-- Retos de error contra backend real -->
    <section class="panel">
      <div class="panel-header">
        <h3>Retos de error (pruebas reales contra :8000 y :8001)</h3>
      </div>
      <div class="challenge-list">
        ${
          labId === "lab1" || labId === "lab2"
            ? `<div class="challenge-item">
                <span>1. Reutilizar un <code>authorization_code</code> ya canjeado (single-use)</span>
                <button class="btn btn-danger btn-sm" onclick="runErrorChallenge('${labId}', 'reuse_code')">Probar error</button>
              </div>`
            : ""
        }
        ${
          labId === "lab2"
            ? `<div class="challenge-item">
                <span>2. Enviar un <code>code_verifier</code> incorrecto en PKCE</span>
                <button class="btn btn-danger btn-sm" onclick="runErrorChallenge('${labId}', 'bad_verifier')">Probar error</button>
              </div>`
            : ""
        }
        <div class="challenge-item">
          <span>${labId === "lab2" ? "3" : "2"}. Enviar un <code>refresh_token</code> inválido a <code>POST /refresh</code></span>
          <button class="btn btn-danger btn-sm" onclick="runErrorChallenge('${labId}', 'bad_refresh')">Probar error</button>
        </div>
        <div class="challenge-item">
          <span>${labId === "lab2" ? "4" : "3"}. Acceder a API protegida sin scope o sin token (<code>401</code>/<code>403</code>)</span>
          <button class="btn btn-danger btn-sm" onclick="runErrorChallenge('${labId}', 'bad_scope')">Probar error</button>
        </div>
      </div>
      ${
        st.challengeResult
          ? `<div class="challenge-output">
              <div class="field-label"><span>Resultado HTTP ${escapeHtml(st.challengeResult.status)} — ${escapeHtml(st.challengeResult.reto)}</span></div>
              <pre>${escapeHtml(JSON.stringify(st.challengeResult.body, null, 2))}</pre>
            </div>`
          : ""
      }
    </section>

    <div class="lab-bottom-grid">
      <section class="panel">
        <div class="panel-header"><h3>Pistas de depuración / examen</h3></div>
        <ul class="debug-list">
          ${def.debugTips.map((t) => `<li>${escapeHtml(t)}</li>`).join("")}
        </ul>
      </section>

      <section class="exam-summary-box">
        <h3>Qué no olvidar en la prueba</h3>
        <ol class="security-list">
          ${def.examKeyPoints.map((k) => `<li>${escapeHtml(k)}</li>`).join("")}
        </ol>
      </section>
    </div>
  `;
}

/* ---------- Pestaña 2: Herramientas ---------- */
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
    statusEl.className = "pill";
    statusEl.textContent = "Esperando token";
    scopeEl.textContent = "scope: —";
    timesEl.textContent = "";
    hdrOut.textContent = "{}";
    payOut.textContent = "{}";
    return;
  }

  try {
    const parts = token.split(".");
    if (parts.length !== 3) throw new Error("El JWT debe tener 3 segmentos separados por '.'");
    const header = decodeJwtPart(parts[0]);
    const payload = decodeJwtPart(parts[1]);

    hdrOut.textContent = JSON.stringify(header, null, 2);
    payOut.textContent = JSON.stringify(payload, null, 2);
    scopeEl.textContent = `scope: ${payload.scope || "(sin scope)"}`;

    const now = Math.floor(Date.now() / 1000);
    if (typeof payload.exp === "number") {
      const expired = now >= payload.exp;
      statusEl.className = expired ? "status-pill status-err" : "status-pill status-ok";
      statusEl.textContent = expired ? "Expirado" : `Vigente (${payload.exp - now}s restantes)`;
      const iatStr = payload.iat ? new Date(payload.iat * 1000).toLocaleString("es-EC") : "—";
      const expStr = new Date(payload.exp * 1000).toLocaleString("es-EC");
      timesEl.textContent = `iat: ${iatStr} | exp: ${expStr}`;
    } else {
      statusEl.className = "pill";
      statusEl.textContent = "Sin campo exp";
      timesEl.textContent = "";
    }
  } catch (err) {
    statusEl.className = "status-pill status-err";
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

  let out = "";
  if (lang === "curl") {
    if (ep === "authorize") {
      out = `curl -i -G "${AUTH_URL}/authorize" \\\n  --data-urlencode "response_type=code" \\\n  --data-urlencode "client_id=${cid}" \\\n  --data-urlencode "redirect_uri=${AUTH_URL}/callback" \\\n  --data-urlencode "scope=profile:read products:read" \\\n  --data-urlencode "state=demo123"`;
    } else if (ep === "implicit") {
      out = `# Abrir en navegador (devuelve #access_token=... en el fragmento)\ncurl -i -G "${AUTH_URL}/authorize" \\\n  --data-urlencode "response_type=token" \\\n  --data-urlencode "client_id=lab-implicit-client" \\\n  --data-urlencode "redirect_uri=${AUTH_URL}/callback" \\\n  --data-urlencode "scope=profile:read products:read" \\\n  --data-urlencode "state=demo123"`;
    } else if (ep === "ropc") {
      const u = appState.student.username || "usuario";
      out = `curl -s -X POST "${AUTH_URL}/token" \\\n  -H "Content-Type: application/x-www-form-urlencoded" \\\n  -d "grant_type=password" \\\n  -d "client_id=lab-ropc-client" \\\n  -d "username=${u}" \\\n  -d "password=${passSha}" \\\n  -d "scope=profile:read products:read"`;
    } else if (ep === "device_code") {
      out = `curl -s -X POST "${AUTH_URL}/device/code" \\\n  -d "client_id=lab-device-client" \\\n  -d "scope=profile:read products:read"`;
    } else if (ep === "device_verify") {
      const u = appState.student.username || "usuario";
      out = `curl -s -X POST "${AUTH_URL}/device" \\\n  -d "user_code=ABCD-1234" \\\n  -d "username=${u}" \\\n  -d "password=${passSha}" \\\n  -d "action=approve"`;
    } else if (ep === "device_poll") {
      out = `curl -s -X POST "${AUTH_URL}/token" \\\n  -d "grant_type=urn:ietf:params:oauth:grant-type:device_code" \\\n  -d "client_id=lab-device-client" \\\n  -d "device_code=${devCode}"`;
    } else if (ep === "token") {
      const extra = csec
        ? ` \\\n  -d "client_secret=${csec}"`
        : ` \\\n  -d "code_verifier=${verifier}"`;
      out = `curl -s -X POST "${AUTH_URL}/token" \\\n  -H "Content-Type: application/x-www-form-urlencoded" \\\n  -d "grant_type=authorization_code" \\\n  -d "client_id=${cid}" \\\n  -d "code=${code}" \\\n  -d "redirect_uri=${AUTH_URL}/callback"${extra}`;
    } else if (ep === "refresh") {
      out = `curl -s -X POST "${AUTH_URL}/refresh" \\\n  -H "Content-Type: application/json" \\\n  -d '{"refresh_token": "${refresh}"}'`;
    } else if (ep === "profile") {
      out = `curl -s "${RES_URL}/api/profile" \\\n  -H "Authorization: Bearer ${access}"`;
    } else {
      out = `curl -s "${RES_URL}/api/products" \\\n  -H "Authorization: Bearer ${access}"`;
    }
  } else {
    if (ep === "authorize") {
      out = `import requests\n\nparams = {\n    "response_type": "code",\n    "client_id": "${cid}",\n    "redirect_uri": "${AUTH_URL}/callback",\n    "scope": "profile:read products:read",\n    "state": "demo123",\n}\nr = requests.get("${AUTH_URL}/authorize", params=params)\nprint(r.status_code)`;
    } else if (ep === "implicit") {
      out = `import requests\n\nparams = {\n    "response_type": "token",\n    "client_id": "lab-implicit-client",\n    "redirect_uri": "${AUTH_URL}/callback",\n    "scope": "profile:read products:read",\n    "state": "demo123",\n}\nr = requests.get("${AUTH_URL}/authorize", params=params)\nprint(r.status_code)`;
    } else if (ep === "ropc") {
      const u = appState.student.username || "usuario";
      out = `import requests\n\ndata = {\n    "grant_type": "password",\n    "client_id": "lab-ropc-client",\n    "username": "${u}",\n    "password": "${passSha}",\n    "scope": "profile:read products:read",\n}\nr = requests.post("${AUTH_URL}/token", data=data)\nprint(r.status_code, r.json())`;
    } else if (ep === "device_code") {
      out = `import requests\n\nr = requests.post("${AUTH_URL}/device/code", data={"client_id": "lab-device-client", "scope": "profile:read products:read"})\nprint(r.status_code, r.json())`;
    } else if (ep === "device_verify") {
      const u = appState.student.username || "usuario";
      out = `import requests\n\nr = requests.post("${AUTH_URL}/device", data={"user_code": "ABCD-1234", "username": "${u}", "password": "${passSha}", "action": "approve"})\nprint(r.status_code)`;
    } else if (ep === "device_poll") {
      out = `import requests\n\ndata = {\n    "grant_type": "urn:ietf:params:oauth:grant-type:device_code",\n    "client_id": "lab-device-client",\n    "device_code": "${devCode}",\n}\nr = requests.post("${AUTH_URL}/token", data=data)\nprint(r.status_code, r.json())`;
    } else if (ep === "token") {
      const extra = csec ? `    "client_secret": "${csec}",\n` : `    "code_verifier": "${verifier}",\n`;
      out = `import requests\n\ndata = {\n    "grant_type": "authorization_code",\n    "client_id": "${cid}",\n    "code": "${code}",\n    "redirect_uri": "${AUTH_URL}/callback",\n${extra}}\nr = requests.post("${AUTH_URL}/token", data=data)\nprint(r.status_code, r.json())`;
    } else if (ep === "refresh") {
      out = `import requests\n\nr = requests.post("${AUTH_URL}/refresh", json={"refresh_token": "${refresh}"})\nprint(r.status_code, r.json())`;
    } else {
      const path = ep === "profile" ? "/api/profile" : "/api/products";
      out = `import requests\n\nr = requests.get("${RES_URL}${path}", headers={"Authorization": "Bearer ${access}"})\nprint(r.status_code, r.json())`;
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

/* ---------- Eventos DOM ---------- */
document.addEventListener("DOMContentLoaded", () => {
  // Navegación principal
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      appState.activeTab = btn.dataset.tab;
      document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
    });
  });

  // Selección de Lab
  document.querySelectorAll(".lab-card").forEach((card) => {
    card.addEventListener("click", () => {
      document.querySelectorAll(".lab-card").forEach((c) => c.classList.remove("active"));
      card.classList.add("active");
      appState.activeLab = card.dataset.lab;
      renderLabWorkspace();
    });
  });

  // Copiar genérico
  document.querySelectorAll(".btn-copy[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = document.getElementById(btn.dataset.copyTarget);
      if (!target) return;
      const val = target.value !== undefined ? target.value : target.textContent;
      copyText(val, btn);
    });
  });

  // Tool 1: PKCE
  document.getElementById("btn-gen-pkce").addEventListener("click", async () => {
    const len = document.getElementById("tool-pkce-len").value;
    const v = generateCodeVerifier(len);
    const c = await computeS256Challenge(v);
    document.getElementById("tool-pkce-verifier").value = v;
    document.getElementById("tool-pkce-challenge").value = c;
  });

  // Tool 2: SHA-256
  document.getElementById("tool-sha-email").addEventListener("input", updateShaTool);
  document.getElementById("tool-sha-codigo").addEventListener("input", updateShaTool);

  // Tool 3: JWT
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

  // Tool 4: Snippets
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

  // Estudiante dinámico y modal
  document.getElementById("btn-save-student").addEventListener("click", saveStudent);
  document.getElementById("btn-clear-student").addEventListener("click", clearStudent);
  document.getElementById("modal-close").addEventListener("click", closeOAuthModal);
  document.getElementById("oauth-modal").addEventListener("click", (e) => {
    if (e.target.id === "oauth-modal") closeOAuthModal();
  });

  // Inicializar estado
  renderLabWorkspace();
  document.getElementById("btn-gen-pkce").click();
  updateShaTool();
  renderSnippet();
  loadLabConfig().then(loadStudentFromStorage);
  checkServers();
});
