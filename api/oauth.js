import crypto from "node:crypto";
import { createClient } from "@supabase/supabase-js";
import {
  OAUTH_SCOPES,
  b64url,
  sha256Hex,
  safeEqual,
  signStateless,
  verifyStateless,
  isValidRedirectUri,
  matchesRedirectUri,
  resolveClient,
  verifyPkceS256,
  parseBasicAuth,
  getOrigin,
  sendJson,
  applyCors,
  readFormOrJson,
  markCodeUsed,
} from "./_oauth.js";

function renderAuthorizeHtml() {
  return `<!DOCTYPE html>
<html lang="uz">
<head>
<script src="/theme.js"></script>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>MRdrive → OAuth 2.1 Ruxsat</title>
<link rel="icon" type="image/png" href="/assets/logo.png">
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif; }
  :root {
    --primary: #2563eb; --bg: #f1f5fb; --surface: #ffffff; --border: #dbe4f0;
    --text: #0f172a; --muted: #64748b; --soft: #eef3fb;
  }
  html[data-theme="dark"], html.theme-dark {
    --bg: #0b0e14; --surface: #111827; --border: #1e293b; --text: #e2e8f0; --muted: #94a3b8; --soft: #1e293b;
  }
  body { background: var(--bg); color: var(--text); min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 20px; }
  .card { width: 100%; max-width: 420px; background: var(--surface); border: 1px solid var(--border); border-radius: 16px; padding: 26px; }
  h1 { font-size: 18px; margin-bottom: 6px; }
  p { font-size: 13px; color: var(--muted); margin-bottom: 16px; line-height: 1.45; }
  .client { background: var(--soft); border: 1px solid var(--border); border-radius: 10px; padding: 10px 12px; font-size: 13px; font-weight: 600; color: var(--primary); margin-bottom: 14px; }
  label { display: block; font-size: 12px; color: var(--muted); margin: 10px 0 5px; }
  input { width: 100%; padding: 10px 12px; border-radius: 10px; border: 1px solid var(--border); background: var(--bg); color: var(--text); font-size: 14px; }
  .btns { display: flex; gap: 10px; margin-top: 18px; }
  button { flex: 1; padding: 11px; border: none; border-radius: 10px; background: var(--primary); color: #fff; font-weight: 600; font-size: 14px; cursor: pointer; }
  button.secondary { background: var(--soft); color: var(--text); }
  button:disabled { opacity: .55; cursor: default; }
  .err { margin-top: 12px; font-size: 13px; color: #ef4444; min-height: 18px; }
  .hint { margin-top: 8px; font-size: 12px; color: var(--muted); }
</style>
</head>
<body>
  <div class="card">
    <h1>MRdrive MCP ulanish ruxsati</h1>
    <p>Tashqi MCP mijoz MRdrive fayllaringizga ulanmoqchi (OAuth 2.1 + PKCE).</p>
    <div class="client" id="clientInfo">Mijoz tekshirilmoqda...</div>
    <form id="authForm">
      <div id="credFields">
        <label for="loginId">Foydalanuvchi nomi, ism yoki email</label>
        <input id="loginId" type="text" autocomplete="username" />
        <label for="password">Parol</label>
        <input id="password" type="password" autocomplete="current-password" />
      </div>
      <div class="hint" id="sessionHint" style="display:none;">Faol MRdrive sessiyasi aniqlandi — "Ruxsat berish" tugmasini bosing.</div>
      <div class="btns">
        <button type="button" class="secondary" id="denyBtn">Bekor qilish</button>
        <button type="submit" id="approveBtn">Ruxsat berish</button>
      </div>
      <div class="err" id="err"></div>
    </form>
  </div>
<script>
(async () => {
  const params = new URLSearchParams(window.location.search);
  const clientId = params.get("client_id") || "";
  const redirectUri = params.get("redirect_uri") || "";
  const state = params.get("state") || "";
  const scope = params.get("scope") || "mcp";
  const codeChallenge = params.get("code_challenge") || "";
  const codeChallengeMethod = params.get("code_challenge_method") || "S256";
  const infoEl = document.getElementById("clientInfo");
  const errEl = document.getElementById("err");
  const approveBtn = document.getElementById("approveBtn");
  const denyBtn = document.getElementById("denyBtn");
  const credFields = document.getElementById("credFields");
  const sessionHint = document.getElementById("sessionHint");

  if (!clientId || !redirectUri || !codeChallenge || codeChallengeMethod !== "S256") {
    infoEl.textContent = "Noto'g'ri OAuth 2.1 parametrlari.";
    approveBtn.disabled = true;
    return;
  }

  let sbSessionToken = "";
  try {
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i) || "";
      if (k.startsWith("sb-") && k.endsWith("-auth-token")) {
        const parsed = JSON.parse(localStorage.getItem(k) || "{}");
        const expSec = Number(parsed?.expires_at || 0);
        const isExpired = expSec > 0 && expSec * 1000 <= Date.now() + 15000;
        if (parsed && parsed.access_token && !isExpired) {
          sbSessionToken = parsed.access_token;
          break;
        }
      }
    }
  } catch {}

  if (sbSessionToken) {
    credFields.style.display = "none";
    sessionHint.style.display = "block";
  }

  try {
    const r = await fetch("/api/oauth/client?client_id=" + encodeURIComponent(clientId) + "&redirect_uri=" + encodeURIComponent(redirectUri));
    const d = await r.json();
    if (!r.ok || !d.valid) {
      infoEl.textContent = "Mijoz yaroqsiz: " + (d.error_description || d.error || "xato");
      approveBtn.disabled = true;
      return;
    }
    infoEl.textContent = "Mijoz: " + (d.client_name || clientId);
  } catch {
    infoEl.textContent = "Mijoz: " + clientId;
  }

  denyBtn.addEventListener("click", () => {
    try {
      const u = new URL(redirectUri);
      u.searchParams.set("error", "access_denied");
      if (state) u.searchParams.set("state", state);
      window.location.href = u.toString();
    } catch { window.close(); }
  });

  document.getElementById("authForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    errEl.textContent = "";
    approveBtn.disabled = true;
    try {
      const headers = { "Content-Type": "application/json" };
      if (sbSessionToken) headers["Authorization"] = "Bearer " + sbSessionToken;
      const r = await fetch("/api/oauth/authorize-approve", {
        method: "POST",
        headers,
        body: JSON.stringify({
          client_id: clientId,
          redirect_uri: redirectUri,
          state,
          scope,
          code_challenge: codeChallenge,
          code_challenge_method: codeChallengeMethod,
          login: document.getElementById("loginId").value.trim(),
          password: document.getElementById("password").value,
        }),
      });
      const d = await r.json().catch(() => ({}));
      if (!r.ok || !d.redirectUrl) {
        if (sbSessionToken) {
          sbSessionToken = "";
          credFields.style.display = "block";
          sessionHint.style.display = "none";
          errEl.textContent = "Sessiya muddati tugagan — login va parolingizni kiriting.";
          approveBtn.disabled = false;
          document.getElementById("loginId").focus();
          return;
        }
        errEl.textContent = d.error_description || d.error || "Kirish rad etildi.";
        approveBtn.disabled = false;
        return;
      }
      window.location.href = d.redirectUrl;
    } catch {
      errEl.textContent = "Server bilan bog'lanib bo'lmadi.";
      approveBtn.disabled = false;
    }
  });
})();
</script>
</body>
</html>`;
}

async function resolveEmailViaAdmin(supabaseUrl, serviceRoleKey, loginRaw) {
  if (!supabaseUrl || !serviceRoleKey) return [];
  try {
    const adminSb = createClient(supabaseUrl, serviceRoleKey, {
      auth: { autoRefreshToken: false, persistSession: false },
    });
    const needle = loginRaw.trim().toLowerCase();
    const { data, error } = await adminSb.auth.admin.listUsers({ page: 1, perPage: 200 });
    if (error || !Array.isArray(data?.users)) return [];
    const matched = [];
    for (const u of data.users) {
      if (!u?.email) continue;
      const meta = u.user_metadata || {};
      const uEmail = String(u.email).trim().toLowerCase();
      const uName = String(meta.username || "").trim().toLowerCase();
      const dName = String(meta.name || "").trim().toLowerCase();
      if (uEmail === needle || (uName && uName === needle) || (dName && dName === needle)) {
        matched.push(u.email);
      }
    }
    return matched;
  } catch {
    return [];
  }
}

export async function resolveUserFromApproveRequest(req, body) {
  const supabaseUrl = process.env.SUPABASE_URL;
  const supabaseAnonKey = process.env.SUPABASE_ANON_KEY;
  const serviceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!supabaseUrl || !supabaseAnonKey) {
    throw new Error("SUPABASE_URL yoki SUPABASE_ANON_KEY sozlanmagan");
  }
  const sb = createClient(supabaseUrl, supabaseAnonKey, {
    auth: { autoRefreshToken: false, persistSession: false },
  });

  const authHeader = String(req.headers["authorization"] || "");
  if (authHeader.toLowerCase().startsWith("bearer ")) {
    const sbToken = authHeader.slice(7).trim();
    if (sbToken) {
      const { data, error } = await sb.auth.getUser(sbToken);
      if (!error && data?.user?.id) {
        const meta = data.user.user_metadata || {};
        return { id: data.user.id, name: meta.name || meta.username || data.user.email || "user" };
      }
    }
  }

  const loginRaw = String(body.login || body.email || body.username || "").trim();
  const password = String(body.password || "");
  if (!loginRaw || !password) return null;

  const cleanUser = loginRaw.toLowerCase().replace(/[^a-z0-9_.-]/g, "");
  const initialCandidates = loginRaw.includes("@")
    ? [loginRaw]
    : [
        ...(cleanUser ? [`mrdrive.${cleanUser}@gmail.com`] : []),
        `${loginRaw.toLowerCase()}@mrdrive.local`,
      ];

  const tried = new Set();
  for (const email of initialCandidates) {
    const key = email.toLowerCase();
    if (tried.has(key)) continue;
    tried.add(key);
    const { data, error } = await sb.auth.signInWithPassword({ email, password });
    if (!error && data?.user?.id) {
      const meta = data.user.user_metadata || {};
      return { id: data.user.id, name: meta.name || meta.username || loginRaw };
    }
  }

  // Admin fallback: foydalanuvchi `name` yoki boshqa email formatida ro'yxatdan o'tgan bo'lsa
  const adminEmails = await resolveEmailViaAdmin(supabaseUrl, serviceRoleKey, loginRaw);
  for (const email of adminEmails) {
    const key = email.toLowerCase();
    if (tried.has(key)) continue;
    tried.add(key);
    const { data, error } = await sb.auth.signInWithPassword({ email, password });
    if (!error && data?.user?.id) {
      const meta = data.user.user_metadata || {};
      return { id: data.user.id, name: meta.name || meta.username || loginRaw };
    }
  }

  return null;
}

export default async function handler(req, res) {
  if (applyCors(req, res)) return;

  const url = new URL(req.url, "http://localhost");
  const route = url.searchParams.get("__route") || url.pathname;
  const origin = getOrigin(req);

  if (route === "/.well-known/oauth-protected-resource" || route.startsWith("/.well-known/oauth-protected-resource/")) {
    return sendJson(res, 200, {
      resource: `${origin}/api/mcp`,
      authorization_servers: [origin],
      scopes_supported: OAUTH_SCOPES,
      bearer_methods_supported: ["header"],
    });
  }

  if (
    route === "/.well-known/oauth-authorization-server" ||
    route.startsWith("/.well-known/oauth-authorization-server/") ||
    route === "/.well-known/openid-configuration" ||
    route.startsWith("/.well-known/openid-configuration/")
  ) {
    return sendJson(res, 200, {
      issuer: origin,
      authorization_endpoint: `${origin}/oauth/authorize`,
      token_endpoint: `${origin}/api/oauth/token`,
      registration_endpoint: `${origin}/api/oauth/register`,
      revocation_endpoint: `${origin}/api/oauth/revoke`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"],
      scopes_supported: OAUTH_SCOPES,
    });
  }

  if (route === "/api/oauth/register" || route === "/oauth/register") {
    if (req.method !== "POST") {
      return sendJson(res, 405, { error: "invalid_request", error_description: "Method not allowed" });
    }
    let body;
    try {
      body = await readFormOrJson(req);
    } catch {
      return sendJson(res, 400, { error: "invalid_client_metadata", error_description: "Invalid JSON body" });
    }
    const redirectUris = Array.isArray(body.redirect_uris) ? body.redirect_uris : [];
    if (!redirectUris.length || redirectUris.length > 10 || !redirectUris.every(isValidRedirectUri)) {
      return sendJson(res, 400, {
        error: "invalid_redirect_uri",
        error_description: "redirect_uris must contain 1..10 valid redirect URIs",
      });
    }
    let clientName = typeof body.client_name === "string" ? body.client_name.trim() : "";
    if (!clientName) {
      try {
        const u = new URL(redirectUris[0]);
        clientName = u.hostname ? `MCP Client (${u.hostname})` : "MCP Client";
      } catch {
        clientName = "MCP Client";
      }
    }
    clientName = clientName.slice(0, 120);

    const authMethod = ["none", "client_secret_post", "client_secret_basic"].includes(body.token_endpoint_auth_method)
      ? body.token_endpoint_auth_method
      : "none";
    const nowSec = Math.floor(Date.now() / 1000);
    const clientSecret = authMethod === "none" ? "" : `mrdrive_cs_${b64url(crypto.randomBytes(24))}`;
    const clientId = signStateless({
      typ: "client",
      name: clientName,
      uris: redirectUris,
      auth: authMethod,
      csh: clientSecret ? sha256Hex(clientSecret) : "",
      iat: nowSec,
    });

    const resp = {
      client_id: clientId,
      client_name: clientName,
      redirect_uris: redirectUris,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: authMethod,
      client_id_issued_at: nowSec,
    };
    if (clientSecret) {
      resp.client_secret = clientSecret;
      resp.client_secret_expires_at = 0;
    }
    return sendJson(res, 201, resp);
  }

  if (route === "/api/oauth/client") {
    const clientId = url.searchParams.get("client_id") || "";
    const redirectUri = url.searchParams.get("redirect_uri") || "";
    const client = resolveClient(clientId, redirectUri);
    if (!client) {
      return sendJson(res, 400, { valid: false, error: "invalid_client", error_description: "Unknown client_id or redirect_uri" });
    }
    return sendJson(res, 200, {
      valid: true,
      client_id: clientId,
      client_name: client.name || "MCP Client",
    });
  }

  if (route === "/oauth/authorize" || route === "/oauth/authorize/") {
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
    });
    return res.end(renderAuthorizeHtml());
  }

  if (route === "/api/oauth/authorize-approve") {
    if (req.method !== "POST") {
      return sendJson(res, 405, { error: "invalid_request", error_description: "Method not allowed" });
    }
    let body;
    try {
      body = await readFormOrJson(req);
    } catch {
      return sendJson(res, 400, { error: "invalid_request", error_description: "Invalid JSON body" });
    }
    const clientId = String(body.client_id || "");
    const redirectUri = String(body.redirect_uri || "");
    const state = String(body.state || "");
    const codeChallenge = String(body.code_challenge || "");
    const codeChallengeMethod = String(body.code_challenge_method || "");
    const client = resolveClient(clientId, redirectUri);
    if (!client) {
      return sendJson(res, 400, { error: "invalid_client", error_description: "Invalid client_id or redirect_uri" });
    }
    if (codeChallengeMethod !== "S256" || !/^[A-Za-z0-9_-]{43,128}$/.test(codeChallenge)) {
      return sendJson(res, 400, { error: "invalid_request", error_description: "S256 code_challenge required" });
    }

    let user;
    try {
      user = await resolveUserFromApproveRequest(req, body);
    } catch (e) {
      return sendJson(res, 500, { error: "server_error", error_description: e.message });
    }
    if (!user) {
      return sendJson(res, 401, { error: "access_denied", error_description: "Login yoki parol noto'g'ri" });
    }

    const code = signStateless({
      typ: "code",
      jti: b64url(crypto.randomBytes(16)),
      cid: clientId,
      uri: redirectUri,
      cc: codeChallenge,
      scope: "mcp",
      uid: user.id,
      uname: user.name,
      exp: Date.now() + 5 * 60 * 1000,
    });
    const out = new URL(redirectUri);
    out.searchParams.set("code", code);
    if (state) out.searchParams.set("state", state);
    return sendJson(res, 200, { code, redirectUrl: out.toString() });
  }

  if (route === "/api/oauth/token" || route === "/oauth/token") {
    if (req.method !== "POST") {
      return sendJson(res, 405, { error: "invalid_request", error_description: "Method not allowed" });
    }
    let body;
    try {
      body = await readFormOrJson(req);
    } catch {
      return sendJson(res, 400, { error: "invalid_request", error_description: "Invalid request body" });
    }
    const basic = parseBasicAuth(req);
    const clientId = String(basic.clientId || body.client_id || "");
    const clientSecret = String(basic.clientSecret || body.client_secret || "");
    const client = resolveClient(clientId);
    if (!client) {
      return sendJson(res, 401, { error: "invalid_client", error_description: "Invalid client_id" });
    }
    if (client.auth !== "none") {
      if (!clientSecret || !safeEqual(sha256Hex(clientSecret), client.csh || "")) {
        return sendJson(res, 401, { error: "invalid_client", error_description: "Invalid client_secret" });
      }
    }

    const grantType = String(body.grant_type || "");
    if (grantType === "authorization_code") {
      const code = String(body.code || "");
      const redirectUri = String(body.redirect_uri || "");
      const codeVerifier = String(body.code_verifier || "");
      const claims = verifyStateless(code, "code");
      if (!claims || claims.cid !== clientId || !matchesRedirectUri(claims.uri, redirectUri) || !claims.uid) {
        return sendJson(res, 400, { error: "invalid_grant", error_description: "Invalid or expired authorization code" });
      }
      if (!markCodeUsed(claims.jti)) {
        return sendJson(res, 400, { error: "invalid_grant", error_description: "Authorization code already used" });
      }
      if (!verifyPkceS256(codeVerifier, claims.cc)) {
        return sendJson(res, 400, { error: "invalid_grant", error_description: "PKCE verification failed" });
      }
      const expiresIn = 3600;
      const accessToken = signStateless({
        typ: "access",
        uid: claims.uid,
        uname: claims.uname || "user",
        cid: clientId,
        scope: "mcp",
        exp: Date.now() + expiresIn * 1000,
      });
      const refreshToken = signStateless({
        typ: "refresh",
        uid: claims.uid,
        uname: claims.uname || "user",
        cid: clientId,
        scope: "mcp",
        exp: Date.now() + 30 * 24 * 3600 * 1000,
      });
      return sendJson(res, 200, {
        access_token: accessToken,
        token_type: "Bearer",
        expires_in: expiresIn,
        refresh_token: refreshToken,
        scope: "mcp",
      });
    }

    if (grantType === "refresh_token") {
      const rt = String(body.refresh_token || "");
      const claims = verifyStateless(rt, "refresh");
      if (!claims || (clientId && claims.cid !== clientId) || !claims.uid) {
        return sendJson(res, 400, { error: "invalid_grant", error_description: "Invalid or expired refresh_token" });
      }
      const expiresIn = 3600;
      const accessToken = signStateless({
        typ: "access",
        uid: claims.uid,
        uname: claims.uname || "user",
        cid: clientId,
        scope: "mcp",
        exp: Date.now() + expiresIn * 1000,
      });
      const newRefreshToken = signStateless({
        typ: "refresh",
        uid: claims.uid,
        uname: claims.uname || "user",
        cid: clientId,
        scope: "mcp",
        exp: Date.now() + 30 * 24 * 3600 * 1000,
      });
      return sendJson(res, 200, {
        access_token: accessToken,
        token_type: "Bearer",
        expires_in: expiresIn,
        refresh_token: newRefreshToken,
        scope: "mcp",
      });
    }

    return sendJson(res, 400, { error: "unsupported_grant_type", error_description: "Supported: authorization_code, refresh_token" });
  }

  if (route === "/api/oauth/revoke" || route === "/oauth/revoke") {
    return sendJson(res, 200, { ok: true });
  }

  return sendJson(res, 404, { error: "not_found" });
}
