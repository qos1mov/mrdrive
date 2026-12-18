import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import crypto from "node:crypto";

process.env.OAUTH_SECRET = "test-mrdrive-oauth-secret-123456";
process.env.SUPABASE_URL = "https://example.supabase.co";
process.env.SUPABASE_SERVICE_ROLE_KEY = "dummy-service-role-key";

const { signStateless } = await import("../api/_oauth.js");
const { default: oauthHandler } = await import("../api/oauth.js");
const { default: mcpHandler } = await import("../api/mcp.js");

let server;
let baseUrl;

before(async () => {
  server = http.createServer(async (req, res) => {
    const u = new URL(req.url, "http://localhost");
    if (u.pathname === "/api/mcp") {
      // Simulate Vercel res.status().json() helper
      res.status = (code) => { res.statusCode = code; return res; };
      res.json = (obj) => {
        res.setHeader("Content-Type", "application/json; charset=utf-8");
        res.end(JSON.stringify(obj));
      };
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const raw = Buffer.concat(chunks).toString("utf8");
      req.body = raw ? JSON.parse(raw) : undefined;
      return mcpHandler(req, res);
    }
    return oauthHandler(req, res);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(() => server.close());

describe("mrdrive OAuth 2.1 + PKCE", () => {
  it("rejects invalid ?name=&token= and returns 401 with WWW-Authenticate resource_metadata", async () => {
    const res = await fetch(`${baseUrl}/api/mcp?name=mr&token=${"a".repeat(48)}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    assert.equal(res.status, 401);
    const www = res.headers.get("www-authenticate") || "";
    assert.ok(www.includes(`${baseUrl}/.well-known/oauth-protected-resource`));
  });

  it("completes DCR + PKCE S256 + refresh + full MCP Hub sequence (initialize -> notifications/initialized -> tools/list)", async () => {
    const prm = await (await fetch(`${baseUrl}/.well-known/oauth-protected-resource`)).json();
    assert.equal(prm.resource, `${baseUrl}/api/mcp`);

    const asm = await (await fetch(`${baseUrl}/.well-known/oauth-authorization-server`)).json();
    const redirectUri = "https://mcp-hub.example/api/oauth/connector-callback";
    const regRes = await fetch(asm.registration_endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_name: "MCP Hub (test)",
        redirect_uris: [redirectUri],
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
      }),
    });
    assert.equal(regRes.status, 201);
    const client = await regRes.json();

    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
    const userId = "11111111-2222-3333-4444-555555555555";

    const code = signStateless({
      typ: "code",
      jti: crypto.randomBytes(16).toString("base64url"),
      cid: client.client_id,
      uri: redirectUri,
      cc: challenge,
      scope: "mcp",
      uid: userId,
      uname: "mr",
      exp: Date.now() + 60_000,
    });

    const tokRes = await fetch(asm.token_endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        client_id: client.client_id,
        redirect_uri: redirectUri,
        code,
        code_verifier: verifier,
      }),
    });
    assert.equal(tokRes.status, 200);
    const tokens = await tokRes.json();
    assert.equal(tokens.token_type, "Bearer");

    const refRes = await fetch(asm.token_endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: client.client_id,
        refresh_token: tokens.refresh_token,
      }),
    });
    assert.equal(refRes.status, 200);
    const refTokens = await refRes.json();

    // 1. initialize
    const initRes = await fetch(`${baseUrl}/api/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-03-26",
        Authorization: `Bearer ${refTokens.access_token}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-03-26",
          capabilities: {},
          clientInfo: { name: "mcp-hub", version: "1.0.0" },
        },
      }),
    });
    assert.equal(initRes.status, 200);
    const initText = await initRes.text();
    assert.ok(initText.includes("mrdrive"));

    // 2. notifications/initialized
    const notifRes = await fetch(`${baseUrl}/api/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-03-26",
        Authorization: `Bearer ${refTokens.access_token}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        method: "notifications/initialized",
        params: {},
      }),
    });
    assert.ok(notifRes.status === 200 || notifRes.status === 202 || notifRes.status === 204);

    // 3. tools/list
    const mcpRes = await fetch(`${baseUrl}/api/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-03-26",
        Authorization: `Bearer ${refTokens.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }),
    });
    assert.equal(mcpRes.status, 200);
    const text = await mcpRes.text();
    assert.ok(text.includes("list_folders"));
    assert.ok(text.includes("get"));
  });

  it("supports client_secret_basic and client_secret_post on /api/oauth/token", async () => {
    const dcr = await fetch(`${baseUrl}/api/oauth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        redirect_uris: ["https://claude.ai/api/mcp/auth_callback"],
        token_endpoint_auth_method: "client_secret_basic",
      }),
    });
    assert.equal(dcr.status, 201);
    const client = await dcr.json();
    assert.ok(client.client_secret);

    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
    const code = signStateless({
      typ: "code",
      jti: crypto.randomBytes(16).toString("base64url"),
      cid: client.client_id,
      uri: "https://claude.ai/api/mcp/auth_callback",
      cc: challenge,
      scope: "mcp",
      uid: "00000000-0000-0000-0000-000000000002",
      uname: "mr",
      exp: Date.now() + 60_000,
    });

    const basic = Buffer.from(`${encodeURIComponent(client.client_id)}:${encodeURIComponent(client.client_secret)}`).toString("base64");
    const tokRes = await fetch(`${baseUrl}/api/oauth/token`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Authorization: `Basic ${basic}`,
      },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        redirect_uri: "https://claude.ai/api/mcp/auth_callback",
        code,
        code_verifier: verifier,
      }),
    });
    assert.equal(tokRes.status, 200);
    const body = await tokRes.json();
    assert.ok(body.access_token);
  });

  it("accepts Vercel pre-parsed req.body object on /api/oauth/token form-urlencoded", async () => {
    const dcr = await fetch(`${baseUrl}/api/oauth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ redirect_uris: ["https://claude.ai/api/mcp/auth_callback"] }),
    });
    const client = await dcr.json();
    const verifier = "verifier-vercel-form-body-pre-parsed-12345678901234567890";
    const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
    const code = signStateless({
      typ: "code",
      jti: "jti_vercel_form_obj",
      cid: client.client_id,
      uri: "https://claude.ai/api/mcp/auth_callback",
      cc: challenge,
      scope: "mcp",
      uid: "00000000-0000-0000-0000-000000000001",
      uname: "mr",
      exp: Date.now() + 60_000,
    });
    let status = 0;
    let raw = "";
    const req = {
      method: "POST",
      url: "/api/oauth/token",
      headers: { "content-type": "application/x-www-form-urlencoded", host: "mrdrive.vercel.app" },
      body: {
        grant_type: "authorization_code",
        client_id: client.client_id,
        redirect_uri: "https://claude.ai/api/mcp/auth_callback",
        code,
        code_verifier: verifier,
      },
    };
    const res = {
      setHeader() {},
      writeHead(s) { status = s; },
      end(chunk) { raw = String(chunk || ""); },
    };
    await oauthHandler(req, res);
    assert.equal(status, 200);
    const body = JSON.parse(raw);
    assert.ok(body.access_token);
  });
});
