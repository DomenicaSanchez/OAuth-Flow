"use strict";

/**
 * Simulador 100% en navegador de Authorization Server y Resource Server OAuth 2.0.
 * Usa Web Crypto API (HS256 + SHA-256) para firmar/validar JWTs y verificar PKCE S256.
 */
(function (global) {
  const JWT_SECRET = "devsec-oauth2-lab-hs256-secret-key-epn-2026";
  const JWT_ISSUER = "https://oauth-lab.local";
  const ACCESS_TOKEN_TTL = 300;
  const REFRESH_TOKEN_TTL = 3600;
  const AUTH_CODE_TTL = 300;
  const DEVICE_CODE_TTL = 900;
  const DEVICE_CODE_INTERVAL = 5;

  const CLIENTS = {
    "lab-web-client": {
      client_id: "lab-web-client",
      client_secret: "lab-web-secret",
      client_type: "confidential",
      name: "Lab 1 — Cliente Web Confidencial",
      scopes: ["profile:read", "products:read"],
      allowed_grants: ["authorization_code", "refresh_token"],
    },
    "lab-pkce-client": {
      client_id: "lab-pkce-client",
      client_secret: null,
      client_type: "public",
      name: "Lab 2 — Cliente Público + PKCE",
      scopes: ["profile:read", "products:read"],
      allowed_grants: ["authorization_code", "refresh_token"],
    },
    "lab-m2m-client": {
      client_id: "lab-m2m-client",
      client_secret: "lab-m2m-secret",
      client_type: "confidential",
      name: "Lab 3 — Cliente M2M (Client Credentials)",
      scopes: ["products:read"],
      allowed_grants: ["client_credentials"],
    },
    "lab-implicit-client": {
      client_id: "lab-implicit-client",
      client_secret: null,
      client_type: "public",
      name: "Lab 4 — Implicit (Deprecated)",
      scopes: ["profile:read", "products:read"],
      allowed_grants: ["implicit"],
    },
    "lab-ropc-client": {
      client_id: "lab-ropc-client",
      client_secret: null,
      client_type: "public",
      name: "Lab 5 — Resource Owner Password (Deprecated)",
      scopes: ["profile:read", "products:read"],
      allowed_grants: ["password", "refresh_token"],
    },
    "lab-device-client": {
      client_id: "lab-device-client",
      client_secret: null,
      client_type: "public",
      name: "Lab 6 — Device Code (RFC 8628)",
      scopes: ["profile:read", "products:read"],
      allowed_grants: ["urn:ietf:params:oauth:grant-type:device_code", "refresh_token"],
    },
  };

  const SAMPLE_PRODUCTS = [
    { id: "prod-01", name: "YubiKey 5C NFC", category: "Hardware Security", price_usd: 55.0, stock: 14 },
    { id: "prod-02", name: "Guía Práctica OAuth 2.1 & OIDC", category: "Documentación", price_usd: 29.9, stock: 42 },
    { id: "prod-03", name: "Licencia Burp Suite Lab", category: "AppSec Tools", price_usd: 120.0, stock: 8 },
    { id: "prod-04", name: "Sensor TLS/JWT Auditor", category: "Monitoring", price_usd: 79.5, stock: 5 },
  ];

  // Almacenes en memoria del navegador
  const STUDENTS = {};
  const AUTH_CODES = {};
  const REFRESH_TOKENS = {};
  const DEVICE_CODES = {};

  function b64UrlFromBytes(bytes) {
    let bin = "";
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function b64UrlFromJson(obj) {
    const bytes = new TextEncoder().encode(JSON.stringify(obj));
    return b64UrlFromBytes(bytes);
  }

  function jsonFromB64Url(str) {
    const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4);
    const json = decodeURIComponent(
      atob(padded)
        .split("")
        .map((c) => "%" + ("00" + c.charCodeAt(0).toString(16)).slice(-2))
        .join("")
    );
    return JSON.parse(json);
  }

  async function getHmacKey() {
    return crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(JWT_SECRET),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign", "verify"]
    );
  }

  async function signJwt(payload) {
    const header = { alg: "HS256", typ: "JWT" };
    const signingInput = `${b64UrlFromJson(header)}.${b64UrlFromJson(payload)}`;
    const key = await getHmacKey();
    const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(signingInput));
    return `${signingInput}.${b64UrlFromBytes(new Uint8Array(sig))}`;
  }

  async function verifyJwt(token) {
    const parts = String(token || "").split(".");
    if (parts.length !== 3) throw new Error("Token JWT mal formado");
    const signingInput = `${parts[0]}.${parts[1]}`;
    const sigB64 = parts[2].replace(/-/g, "+").replace(/_/g, "/") + "===".slice((parts[2].length + 3) % 4);
    const sigBin = atob(sigB64);
    const sigBytes = new Uint8Array(sigBin.length);
    for (let i = 0; i < sigBin.length; i++) sigBytes[i] = sigBin.charCodeAt(i);

    const key = await getHmacKey();
    const valid = await crypto.subtle.verify("HMAC", key, sigBytes, new TextEncoder().encode(signingInput));
    if (!valid) throw new Error("Firma HS256 inválida");

    const payload = jsonFromB64Url(parts[1]);
    const now = Math.floor(Date.now() / 1000);
    if (typeof payload.exp === "number" && now >= payload.exp) {
      const err = new Error("El token ha expirado");
      err.isExpired = true;
      throw err;
    }
    return payload;
  }

  async function computeS256Challenge(verifier) {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
    return b64UrlFromBytes(new Uint8Array(digest));
  }

  function randomToken(bytes = 24) {
    const arr = new Uint8Array(bytes);
    crypto.getRandomValues(arr);
    return b64UrlFromBytes(arr);
  }

  function generateUserCode() {
    const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    const arr = new Uint8Array(8);
    crypto.getRandomValues(arr);
    const chars = Array.from(arr, (b) => alphabet[b % alphabet.length]).join("");
    return `${chars.slice(0, 4)}-${chars.slice(4)}`;
  }

  function oauthError(status, error, error_description) {
    return { ok: false, status, body: { error, error_description } };
  }

  function validateScopes(requested, allowed) {
    if (!requested || !requested.trim()) return [...allowed];
    const req = requested.trim().split(/\s+/);
    const invalid = req.filter((s) => !allowed.includes(s));
    if (invalid.length) {
      throw new Error(`Scopes no permitidos para este cliente: ${invalid.join(", ")}`);
    }
    return req;
  }

  function authenticateStudent(identifier, password) {
    const ident = String(identifier || "").trim().toLowerCase();
    const pwd = String(password || "").trim().toLowerCase();
    if (!ident || !pwd) return null;
    let student = STUDENTS[ident];
    if (!student) {
      student = Object.values(STUDENTS).find((s) => s.email === ident);
    }
    if (!student || student.password_hash !== pwd) return null;
    return { sub: student.username, username: student.username, email: student.email };
  }

  async function issueUserTokenPair(clientId, scope, user) {
    const now = Math.floor(Date.now() / 1000);
    const accessToken = await signJwt({
      iss: JWT_ISSUER,
      sub: user.sub,
      username: user.username,
      email: user.email,
      client_id: clientId,
      scope,
      token_type: "access",
      iat: now,
      exp: now + ACCESS_TOKEN_TTL,
      jti: randomToken(12),
    });
    const refreshJti = randomToken(12);
    const refreshToken = await signJwt({
      iss: JWT_ISSUER,
      sub: user.sub,
      username: user.username,
      email: user.email,
      client_id: clientId,
      scope,
      token_type: "refresh",
      iat: now,
      exp: now + REFRESH_TOKEN_TTL,
      jti: refreshJti,
    });
    REFRESH_TOKENS[refreshJti] = { client_id: clientId, scope, user, revoked: false };
    return {
      access_token: accessToken,
      token_type: "Bearer",
      expires_in: ACCESS_TOKEN_TTL,
      scope,
      refresh_token: refreshToken,
    };
  }

  const OAuthMockServer = {
    registerStudent({ email, password_hash }) {
      const cleanEmail = String(email || "").trim().toLowerCase();
      const cleanHash = String(password_hash || "").trim().toLowerCase();
      if (!cleanEmail.includes("@") || !cleanEmail.split("@")[0]) {
        return { ok: false, status: 400, body: { detail: "Correo institucional inválido" } };
      }
      if (!/^[0-9a-f]{64}$/.test(cleanHash)) {
        return { ok: false, status: 400, body: { detail: "Hash SHA-256 inválido" } };
      }
      const username = cleanEmail.split("@")[0];
      STUDENTS[username] = { username, email: cleanEmail, password_hash: cleanHash };
      return { ok: true, status: 200, body: { registered: true, username, email: cleanEmail } };
    },

    async authorizePost({
      response_type,
      client_id,
      redirect_uri,
      scope,
      state,
      code_challenge,
      code_challenge_method,
      username,
      password,
    }) {
      const client = CLIENTS[client_id];
      if (!client) return oauthError(400, "invalid_client", "client_id no registrado");
      if (response_type !== "code" && response_type !== "token") {
        return oauthError(400, "unsupported_response_type", "response_type debe ser 'code' o 'token'");
      }
      if (response_type === "code" && !client.allowed_grants.includes("authorization_code")) {
        return oauthError(400, "unauthorized_client", "Cliente no autorizado para authorization_code");
      }
      if (response_type === "token" && !client.allowed_grants.includes("implicit")) {
        return oauthError(400, "unauthorized_client", "Cliente no autorizado para flujo Implicit");
      }
      if (response_type === "code" && client.client_type === "public" && !code_challenge) {
        return oauthError(400, "invalid_request", "El cliente público PKCE requiere code_challenge");
      }
      if (code_challenge && code_challenge_method !== "S256") {
        return oauthError(400, "invalid_request", "Solo se admite code_challenge_method=S256 (nunca 'plain')");
      }

      const student = authenticateStudent(username, password);
      if (!student) {
        return {
          ok: false,
          status: 401,
          body: { error: "access_denied", error_description: "Credenciales inválidas. Verifica tu estudiante y el hash SHA-256." },
        };
      }

      let scopeStr = "";
      try {
        scopeStr = validateScopes(scope, client.scopes).join(" ");
      } catch (err) {
        return oauthError(400, "invalid_scope", err.message);
      }

      if (response_type === "token") {
        const now = Math.floor(Date.now() / 1000);
        const accessToken = await signJwt({
          iss: JWT_ISSUER,
          sub: student.sub,
          username: student.username,
          email: student.email,
          client_id,
          scope: scopeStr,
          token_type: "access",
          iat: now,
          exp: now + ACCESS_TOKEN_TTL,
          jti: randomToken(12),
        });
        return {
          ok: true,
          status: 302,
          body: {
            fragment: {
              access_token: accessToken,
              token_type: "Bearer",
              expires_in: String(ACCESS_TOKEN_TTL),
              scope: scopeStr,
              state: state || "",
            },
          },
        };
      }

      const code = randomToken(24);
      AUTH_CODES[code] = {
        client_id,
        redirect_uri,
        scope: scopeStr,
        user: student,
        code_challenge: code_challenge || null,
        code_challenge_method: code_challenge_method || null,
        expires_at: Date.now() + AUTH_CODE_TTL * 1000,
        used: false,
      };
      return { ok: true, status: 302, body: { code, state: state || "" } };
    },

    async tokenPost(params) {
      const grantType = params.grant_type || "";
      const clientId = params.client_id || "";
      const clientSecret = params.client_secret || "";
      const client = CLIENTS[clientId];
      if (!client) return oauthError(401, "invalid_client", "Cliente OAuth no registrado");

      if (grantType === "authorization_code") {
        const record = AUTH_CODES[params.code || ""];
        if (!record) return oauthError(400, "invalid_grant", "Authorization code inexistente");
        if (record.used) return oauthError(400, "invalid_grant", "Authorization code ya fue utilizado (un solo uso)");
        if (Date.now() > record.expires_at) return oauthError(400, "invalid_grant", "Authorization code expirado");
        if (record.client_id !== clientId || record.redirect_uri !== (params.redirect_uri || "")) {
          return oauthError(400, "invalid_grant", "client_id o redirect_uri no coinciden con el authorization code");
        }
        if (client.client_type === "confidential" && clientSecret !== client.client_secret) {
          return oauthError(401, "invalid_client", "client_secret inválido");
        }
        if (record.code_challenge) {
          if (!params.code_verifier) {
            return oauthError(400, "invalid_request", "Falta code_verifier para flujo PKCE");
          }
          const computed = await computeS256Challenge(params.code_verifier);
          if (computed !== record.code_challenge) {
            return oauthError(400, "invalid_grant", "code_verifier inválido: no coincide con code_challenge (S256)");
          }
        }
        record.used = true;
        const pair = await issueUserTokenPair(clientId, record.scope, record.user);
        return { ok: true, status: 200, body: pair };
      }

      if (grantType === "client_credentials") {
        if (!client.allowed_grants.includes("client_credentials")) {
          return oauthError(400, "unauthorized_client", "Este cliente no tiene permitido client_credentials");
        }
        if (clientSecret !== client.client_secret) {
          return oauthError(401, "invalid_client", "client_secret inválido");
        }
        let scopeStr = "";
        try {
          scopeStr = validateScopes(params.scope || "", client.scopes).join(" ");
        } catch (err) {
          return oauthError(400, "invalid_scope", err.message);
        }
        const now = Math.floor(Date.now() / 1000);
        const accessToken = await signJwt({
          iss: JWT_ISSUER,
          sub: clientId,
          client_id: clientId,
          scope: scopeStr,
          token_type: "access",
          iat: now,
          exp: now + ACCESS_TOKEN_TTL,
          jti: randomToken(12),
        });
        return {
          ok: true,
          status: 200,
          body: { access_token: accessToken, token_type: "Bearer", expires_in: ACCESS_TOKEN_TTL, scope: scopeStr },
        };
      }

      if (grantType === "password") {
        if (!client.allowed_grants.includes("password")) {
          return oauthError(400, "unauthorized_client", "Este cliente no tiene permitido grant_type=password");
        }
        const student = authenticateStudent(params.username, params.password);
        if (!student) {
          return oauthError(401, "invalid_grant", "Credenciales de usuario inválidas (ROPC)");
        }
        let scopeStr = "";
        try {
          scopeStr = validateScopes(params.scope || "", client.scopes).join(" ");
        } catch (err) {
          return oauthError(400, "invalid_scope", err.message);
        }
        const pair = await issueUserTokenPair(clientId, scopeStr, student);
        return { ok: true, status: 200, body: pair };
      }

      if (grantType === "urn:ietf:params:oauth:grant-type:device_code") {
        if (!client.allowed_grants.includes("urn:ietf:params:oauth:grant-type:device_code")) {
          return oauthError(400, "unauthorized_client", "Este cliente no tiene permitido Device Code");
        }
        const rec = DEVICE_CODES[params.device_code || ""];
        if (!rec || rec.client_id !== clientId) {
          return oauthError(400, "invalid_grant", "device_code inexistente o no pertenece al cliente");
        }
        const now = Date.now();
        if (now > rec.expires_at) return oauthError(400, "expired_token", "El device_code ha expirado");
        if (rec.status === "denied") return oauthError(400, "access_denied", "El usuario rechazó la autorización del dispositivo");
        if (rec.status === "consumed") return oauthError(400, "invalid_grant", "El device_code ya fue canjeado");
        if (rec.status === "pending") {
          const elapsedSec = (now - rec.last_poll_at) / 1000;
          rec.last_poll_at = now;
          if (elapsedSec < rec.interval) {
            return oauthError(
              400,
              "slow_down",
              `Polling demasiado rápido (${elapsedSec.toFixed(1)}s). Espera al menos ${rec.interval}s.`
            );
          }
          return oauthError(400, "authorization_pending", "El usuario aún no ha autorizado el user_code en /device");
        }
        rec.status = "consumed";
        const pair = await issueUserTokenPair(clientId, rec.scope, rec.user);
        return { ok: true, status: 200, body: pair };
      }

      return oauthError(400, "unsupported_grant_type", "grant_type no soportado");
    },

    async refreshPost({ refresh_token }) {
      const tok = String(refresh_token || "").trim();
      if (!tok) return oauthError(400, "invalid_request", "Falta el parámetro refresh_token");
      let payload;
      try {
        payload = await verifyJwt(tok);
      } catch (err) {
        return oauthError(401, "invalid_grant", `refresh_token inválido: ${err.message}`);
      }
      if (payload.token_type !== "refresh") {
        return oauthError(400, "invalid_grant", "El token enviado no es un refresh_token");
      }
      const stored = REFRESH_TOKENS[payload.jti];
      if (!stored || stored.revoked) {
        return oauthError(401, "invalid_grant", "refresh_token revocado o ya rotado");
      }
      stored.revoked = true;
      const pair = await issueUserTokenPair(stored.client_id, stored.scope, stored.user);
      return { ok: true, status: 200, body: pair };
    },

    deviceCodePost({ client_id, scope }) {
      const client = CLIENTS[client_id];
      if (!client || !client.allowed_grants.includes("urn:ietf:params:oauth:grant-type:device_code")) {
        return oauthError(401, "invalid_client", "Cliente no autorizado para Device Code");
      }
      let scopeStr = "";
      try {
        scopeStr = validateScopes(scope || "", client.scopes).join(" ");
      } catch (err) {
        return oauthError(400, "invalid_scope", err.message);
      }
      const deviceCode = randomToken(24);
      const userCode = generateUserCode();
      const verificationUri = `${global.location.origin}${global.location.pathname}#/device`;
      DEVICE_CODES[deviceCode] = {
        device_code: deviceCode,
        user_code: userCode,
        client_id,
        scope: scopeStr,
        status: "pending",
        expires_at: Date.now() + DEVICE_CODE_TTL * 1000,
        interval: DEVICE_CODE_INTERVAL,
        last_poll_at: 0,
        user: null,
      };
      return {
        ok: true,
        status: 200,
        body: {
          device_code: deviceCode,
          user_code: userCode,
          verification_uri: verificationUri,
          verification_uri_complete: `${verificationUri}?user_code=${userCode}`,
          expires_in: DEVICE_CODE_TTL,
          interval: DEVICE_CODE_INTERVAL,
        },
      };
    },

    deviceVerifyPost({ user_code, username, password, action }) {
      const student = authenticateStudent(username, password);
      if (!student) {
        return { ok: false, status: 401, body: { detail: "Credenciales inválidas. Verifica tu estudiante y hash SHA-256." } };
      }
      const codeUpper = String(user_code || "").trim().toUpperCase();
      const rec = Object.values(DEVICE_CODES).find((r) => r.user_code === codeUpper);
      if (!rec) return { ok: false, status: 400, body: { detail: "user_code no encontrado." } };
      if (Date.now() > rec.expires_at) return { ok: false, status: 400, body: { detail: "El código ha expirado." } };
      if (action === "deny") {
        rec.status = "denied";
        return { ok: true, status: 200, body: { status: "denied", message: "Autorización rechazada." } };
      }
      rec.status = "authorized";
      rec.user = student;
      return { ok: true, status: 200, body: { status: "authorized", message: "¡Dispositivo autorizado! Ya puedes hacer polling en POST /token." } };
    },

    async resourceApiGet(path, headers = {}) {
      const auth = headers.Authorization || headers.authorization || "";
      if (!auth) {
        return { ok: false, status: 401, body: { detail: "Falta el header Authorization: Bearer <access_token>" } };
      }
      const parts = auth.split(" ");
      if (parts.length !== 2 || parts[0].toLowerCase() !== "bearer" || !parts[1].trim()) {
        return { ok: false, status: 401, body: { detail: "Formato inválido. Se espera: Authorization: Bearer <token>" } };
      }
      let payload;
      try {
        payload = await verifyJwt(parts[1].trim());
      } catch (err) {
        return { ok: false, status: 401, body: { detail: `access_token inválido: ${err.message}` } };
      }
      if (payload.token_type !== "access") {
        return { ok: false, status: 401, body: { detail: "Solo se aceptan access_token en este endpoint" } };
      }
      const tokenScopes = String(payload.scope || "").split(/\s+/).filter(Boolean);
      const requiredScope = path.includes("profile") ? "profile:read" : "products:read";
      if (!tokenScopes.includes(requiredScope)) {
        return {
          ok: false,
          status: 403,
          body: { detail: `Scope insuficiente. Se requiere '${requiredScope}', token tiene: '${payload.scope || ""}'` },
        };
      }
      if (path.includes("profile")) {
        return {
          ok: true,
          status: 200,
          body: {
            username: payload.username || payload.sub,
            email: payload.email || "",
            role: "Estudiante - Seguridad en Desarrollo",
            scope: payload.scope,
            client_id: payload.client_id,
            authenticated_at: new Date().toISOString(),
          },
        };
      }
      return {
        ok: true,
        status: 200,
        body: {
          products: SAMPLE_PRODUCTS,
          total: SAMPLE_PRODUCTS.length,
          scope: payload.scope,
          client_id: payload.client_id,
        },
      };
    },
  };

  global.OAuthMockServer = OAuthMockServer;
})(window);
