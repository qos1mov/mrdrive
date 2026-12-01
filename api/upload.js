import { createClient } from "@supabase/supabase-js";
import crypto from "crypto";

const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;
const APP_URL = (process.env.APP_URL || "https://mrdrive.vercel.app").replace(/\/+$/, "");
const BUCKET = "files";
const TABLE = "files";

const BLOCKED_EXTENSIONS = [
  "exe", "bat", "cmd", "sh", "msi", "com", "scr",
  "vbs", "js", "jar", "ps1", "app", "dmg", "apk",
];

const MIME_TYPES = {
  svg: "image/svg+xml", png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg",
  gif: "image/gif", webp: "image/webp", bmp: "image/bmp", avif: "image/avif", ico: "image/x-icon",
  mp4: "video/mp4", webm: "video/webm", mov: "video/quicktime",
  mp3: "audio/mpeg", wav: "audio/wav", ogg: "audio/ogg",
  pdf: "application/pdf", txt: "text/plain", csv: "text/csv",
  json: "application/json", html: "text/html", css: "text/css",
  zip: "application/zip",
};

function isBlockedFile(filename) {
  const ext = (filename.split(".").pop() || "").toLowerCase();
  return BLOCKED_EXTENSIONS.includes(ext);
}
function getContentType(filename) {
  const ext = (filename.split(".").pop() || "").toLowerCase();
  return MIME_TYPES[ext] || "application/octet-stream";
}
function extractAuth(req) {
  const params = new URL(req.url, "http://localhost").searchParams;
  const auth = req.headers["authorization"] || "";
  const bearer = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  const headerToken = (req.headers["x-mcp-token"] || "").toString().trim();
  const headerName = (req.headers["x-mcp-name"] || "").toString().trim();
  const token = bearer || headerToken || params.get("token") || "";
  const name = headerName || params.get("name") || "";
  return { name, token };
}
async function readRawBody(req) {
  if (Buffer.isBuffer(req.body)) return req.body;
  if (typeof req.body === "string") return Buffer.from(req.body);
  const chunks = [];
  for await (const c of req) chunks.push(c);
  return Buffer.concat(chunks);
}


const MAX_DIRECT_BYTES = 50 * 1024 * 1024; // Supabase bucket chegarasi: 50 MB

async function register(sb, uid, { filename, folder, path, size }) {
  const insertData = { user_id: uid, filename, storage_path: path, size };
  if (folder) insertData.folder = folder;
  const { data: inserted, error: dbErr } = await sb
    .from(TABLE)
    .insert(insertData)
    .select("id, is_public, public_token, expires_at")
    .single();
  if (dbErr) throw new Error(dbErr.message);

  const tokenShare = crypto.randomBytes(16).toString("hex");
  const stillValid =
    inserted.is_public &&
    inserted.public_token &&
    (!inserted.expires_at || new Date(inserted.expires_at) > new Date());
  let shareToken = inserted.public_token;
  if (!stillValid) {
    const { error } = await sb
      .from(TABLE)
      .update({ is_public: true, public_token: tokenShare, expires_at: null })
      .eq("id", inserted.id);
    if (error) throw new Error(error.message);
    shareToken = tokenShare;
  }
  return `${APP_URL}/?share=${shareToken}`;
}

export default async function handler(req, res) {
  if (req.method === "OPTIONS") {
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Access-Control-Allow-Headers", "Authorization, X-MCP-Name, X-MCP-Token, X-Filename, X-Folder, Content-Type");
    res.status(204).end();
    return;
  }
  if (req.method !== "POST") {
    res.status(405).json({ error: "POST only" });
    return;
  }

  const { name, token } = extractAuth(req);
  if (!name || !token) {
    res.status(401).json({ error: "Authorization: Bearer <token> + X-MCP-Name required" });
    return;
  }
  if (!/^[0-9a-f]{48}$/i.test(token)) {
    res.status(401).json({ error: "token must be 48 hex chars" });
    return;
  }

  const params = new URL(req.url, "http://localhost").searchParams;
  const filename = (req.headers["x-filename"] || params.get("filename") || "").toString().trim();
  const folder = (req.headers["x-folder"] || params.get("folder") || "").toString().trim();
  if (!filename) {
    res.status(400).json({ error: "X-Filename or ?filename= required" });
    return;
  }
  if (isBlockedFile(filename)) {
    res.status(400).json({ error: `blocked type: ${filename}` });
    return;
  }

  try {
    const sb = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
      auth: { autoRefreshToken: false, persistSession: false },
    });
    const { data: uid, error: authErr } = await sb.rpc("resolve_mcp_user", {
      p_name: name,
      p_token: token.toLowerCase(),
    });
    if (authErr) throw new Error("Auth lookup failed: " + authErr.message);
    if (!uid) {
      res.status(401).json({ error: "invalid name/token" });
      return;
    }

    const action = (params.get("action") || "").toLowerCase();

    // --- 1-qadam: to'g'ridan-to'g'ri Supabase'ga yuklash uchun imzolangan URL ---
    if (action === "init") {
      const size = Number(req.headers["x-size"] || params.get("size") || 0);
      if (size > MAX_DIRECT_BYTES) {
        res.status(413).json({ error: `file too large (max ${MAX_DIRECT_BYTES / 1048576} MB)` });
        return;
      }
      const safeNameInit = filename.replace(/[^a-zA-Z0-9_.\-]/g, "_");
      const pathInit = `${uid}/${Date.now()}_${safeNameInit}`;
      const { data: signed, error: signErr } = await sb.storage
        .from(BUCKET)
        .createSignedUploadUrl(pathInit);
      if (signErr) throw new Error(signErr.message);
      res.status(200).json({
        ok: true,
        path: pathInit,
        upload_url: signed.signedUrl,
        content_type: getContentType(filename),
      });
      return;
    }

    // --- 2-qadam: fayl yuklangach bazaga yozish va ochiq link berish ---
    if (action === "finalize") {
      const pathFin = (req.headers["x-path"] || params.get("path") || "").toString().trim();
      if (!pathFin || !pathFin.startsWith(`${uid}/`) || pathFin.includes("..")) {
        res.status(400).json({ error: "invalid path" });
        return;
      }
      const cut = pathFin.lastIndexOf("/");
      const dir = pathFin.slice(0, cut);
      const base = pathFin.slice(cut + 1);
      const { data: listed, error: listErr } = await sb.storage
        .from(BUCKET)
        .list(dir, { search: base, limit: 20 });
      if (listErr) throw new Error(listErr.message);
      const obj = (listed || []).find((o) => o.name === base);
      if (!obj) {
        res.status(400).json({ error: "file not found in storage (upload first)" });
        return;
      }
      const sizeFin = Number(obj.metadata && obj.metadata.size) || 0;
      let shareUrlFin;
      try {
        shareUrlFin = await register(sb, uid, { filename, folder, path: pathFin, size: sizeFin });
      } catch (e) {
        await sb.storage.from(BUCKET).remove([pathFin]).catch(() => {});
        throw e;
      }
      res.status(200).json({
        ok: true,
        filename,
        bytes: sizeFin,
        folder: folder || null,
        link: shareUrlFin,
      });
      return;
    }

    const buffer = await readRawBody(req);
    if (!buffer.length) {
      res.status(400).json({ error: "empty body" });
      return;
    }

    const safeName = filename.replace(/[^a-zA-Z0-9_.\-]/g, "_");
    const path = `${uid}/${Date.now()}_${safeName}`;
    const { error: upErr } = await sb.storage.from(BUCKET).upload(path, buffer, {
      contentType: getContentType(filename),
    });
    if (upErr) throw new Error(upErr.message);

    const shareUrl = await register(sb, uid, {
      filename,
      folder,
      path,
      size: buffer.length,
    });
    res.status(200).json({
      ok: true,
      filename,
      bytes: buffer.length,
      folder: folder || null,
      link: shareUrl,
    });
  } catch (e) {
    res.status(500).json({ error: String(e.message || e) });
  }
}

export const config = {
  api: {
    bodyParser: false,
  },
};
