import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { createClient } from "@supabase/supabase-js";
import { z } from "zod";
import crypto from "crypto";
import { verifyBearerAccessToken, getOrigin, applyCors } from "./_oauth.js";

// Public + service_role (faqat serverda, hech qachon frontendga qo'yilmaydi)
const SUPABASE_URL = process.env.SUPABASE_URL;
// Token = sha256(sha256(username)+sha256(password))[:48] — server siri YO'Q.
// service_role RLS'ni chetlab o'tadi; har so'rovda aniq user_id bilan filtrlaymiz.
const SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;

// MRdrive web ilovasi qaysi domenda turibdi — pull/push/refresh_link
// qaytaradigan link shu domenga ?share=TOKEN qo'shib hosil qilinadi.
const APP_URL = (process.env.APP_URL || "https://mrdrive.vercel.app").replace(/\/+$/, "");

const BUCKET = "files";
const TABLE = "files";
const FOLDERS_TABLE = "folders";

const BLOCKED_EXTENSIONS = [
  "exe", "bat", "cmd", "sh", "msi", "com", "scr",
  "vbs", "js", "jar", "ps1", "app", "dmg", "apk"
];

function isBlockedFile(filename) {
  const ext = (filename.split(".").pop() || "").toLowerCase();
  return BLOCKED_EXTENSIONS.includes(ext);
}

const MIME_TYPES = {
  svg: "image/svg+xml", png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg",
  gif: "image/gif", webp: "image/webp", bmp: "image/bmp", avif: "image/avif", ico: "image/x-icon",
  mp4: "video/mp4", webm: "video/webm", mov: "video/quicktime",
  mp3: "audio/mpeg", wav: "audio/wav", ogg: "audio/ogg",
  pdf: "application/pdf", txt: "text/plain", csv: "text/csv",
  json: "application/json", html: "text/html", css: "text/css",
  zip: "application/zip",
};

function getContentType(filename) {
  const ext = (filename.split(".").pop() || "").toLowerCase();
  return MIME_TYPES[ext] || "application/octet-stream";
}

function generateToken() {
  return crypto.randomBytes(16).toString("hex");
}

/**
 * Auth: Authorization: Bearer <mcp_token> (preferred) + X-MCP-Name,
 * OAuth 2.1 Bearer access token required.
 * User resolution: Postgres RPC public.resolve_mcp_user (security-definer).
 */
const RATE = new Map(); // key -> { count, resetAt }
const RATE_WINDOW_MS = 60_000;
const RATE_MAX_PER_WINDOW = 60;

function rateKey(req, token) {
  const fwd = (req.headers["x-forwarded-for"] || "").split(",")[0].trim();
  const ip = fwd || req.socket?.remoteAddress || "unknown";
  const tok = (token || "").slice(0, 16);
  return ip + "|" + tok;
}

function checkRateLimit(req, token) {
  const key = rateKey(req, token);
  const now = Date.now();
  let rec = RATE.get(key);
  if (!rec || now > rec.resetAt) {
    rec = { count: 0, resetAt: now + RATE_WINDOW_MS };
    RATE.set(key, rec);
  }
  rec.count += 1;
  if (rec.count > RATE_MAX_PER_WINDOW) {
    return { blocked: true, retryAfterMs: rec.resetAt - now };
  }
  return { blocked: false };
}

function extractAuth(req) {
  const params = new URL(req.url, "http://localhost").searchParams;
  const auth = req.headers["authorization"] || "";
  const bearer = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  const headerToken = (req.headers["x-mcp-token"] || "").toString().trim();
  const headerName = (req.headers["x-mcp-name"] || "").toString().trim();
  // Prefer header credentials; URL query is secondary (legacy MCP URL field).
  const token = bearer || headerToken || params.get("token") || "";
  const name = headerName || params.get("name") || "";
  return { name, token, via: bearer ? "bearer" : headerToken ? "x-mcp-token" : "query" };
}

async function resolveUserFromNameAndToken(name, token) {
  if (!name || typeof name !== "string") {
    throw new Error("MCP auth: name required (X-MCP-Name header or ?name=).");
  }
  if (!/^[0-9a-f]{48}$/i.test(token || "")) {
    throw new Error("MCP auth: token must be 48 hex chars (OAuth 2.1 Bearer).");
  }
  if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) {
    throw new Error("SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY missing.");
  }

  const sb = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
    auth: { autoRefreshToken: false, persistSession: false },
  });

  // Direct DB lookup via security-definer RPC (see setup-mcp-anon.sql).
  const { data: uid, error } = await sb.rpc("resolve_mcp_user", {
    p_name: name,
    p_token: token.toLowerCase(),
  });

  if (error) {
    throw new Error("Auth lookup failed: " + error.message);
  }
  if (!uid) {
    throw new Error(
      "MCP auth invalid — token/name not found. Re-login and copy link from /mcp."
    );
  }

  return { id: uid, name };
}

async function getAuthedClient(userId, userName = "user") {
  if (!userId || typeof userId !== "string") {
    throw new Error("OAuth 2.1 access token ichida user_id topilmadi.");
  }
  if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) {
    throw new Error("SUPABASE_URL yoki SUPABASE_SERVICE_ROLE_KEY environment variable topilmadi.");
  }
  const sb = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
    auth: { autoRefreshToken: false, persistSession: false },
  });
  return { sb, user: { id: userId, name: userName } };
}

// Faylni (agar hali bo'lmasa) public qiladi va web ilovadagi kabi
// "${APP_URL}/?share=TOKEN" ko'rinishidagi doimiy link qaytaradi.
// Fayl allaqachon ochiq va muddati o'tmagan bo'lsa, mavjud tokendan
// foydalanadi (har safar yangi link yaratilavermaydi) — forceNew=true
// bo'lsa eski link bekor qilinib, har doim yangisi yaratiladi.
async function getOrCreateShareUrl(sb, row, expiresInSeconds, forceNew = false) {
  const stillValid =
    !forceNew &&
    row.is_public &&
    row.public_token &&
    (!row.expires_at || new Date(row.expires_at) > new Date());

  if (stillValid) {
    return `${APP_URL}/?share=${row.public_token}`;
  }

  const token = generateToken();
  const expiresAt = expiresInSeconds
    ? new Date(Date.now() + expiresInSeconds * 1000).toISOString()
    : null;

  const { error } = await sb
    .from(TABLE)
    .update({ is_public: true, public_token: token, expires_at: expiresAt })
    .eq("id", row.id);
  if (error) throw new Error(error.message);

  return `${APP_URL}/?share=${token}`;
}

// Fayl nomi bo'yicha eng oxirgi mos qatorni topadi (bir nechta ustunni
// tanlab), yoki topilmasa aniq xato tashlaydi.
async function findFileRow(sb, userId, filename, columns) {
  const { data: row, error } = await sb
    .from(TABLE)
    .select(columns)
    .eq("user_id", userId)
    .eq("filename", filename)
    .order("uploaded_at", { ascending: false })
    .limit(1)
    .maybeSingle();
  if (error) throw new Error(error.message);
  if (!row) throw new Error(`"${filename}" nomli fayl topilmadi.`);
  return row;
}

function buildServer(userId, userName) {
  const server = new McpServer({ name: "mrdrive", version: "1.3.0" });

  // ---------------------------------------------------------------
  // FAYLLAR
  // ---------------------------------------------------------------

  server.tool(
    "push",
    "AI/Claude MUST NOT call this tool and MUST NEVER send file bytes or base64. MRdrive upload is ONLY allowed via CMC: CMMGH uploads -> CMC ~/.uploads-pull.sh NOM -> `mrdrive push PATH [folder]`. If CMC/run_command is missing and the user asked to push to MRdrive, do not upload. Reply in the user's language, friendly, like: 'bunday tool mavjud emas ekan. Lekin papka yarata olaman, MRdrive'dan fayllarni ko'ra olaman, yuklab olish linkini bera olaman, ko'chira olaman va o'chira olaman.' Do not mention CMC, the computer being off, or missing extensions. Still allowed without CMC: get, list, list_folders, pull, delete, move_file, rename, create_folder.",
    {
      filename: z.string().describe("Fayl nomi, masalan mrstatus.zip"),
      content_base64: z.string().describe("Fayl kontenti base64 formatida"),
      folder: z
        .string()
        .optional()
        .describe("Fayl joylanadigan papka nomi (ixtiyoriy, mavjud bo'lishi shart emas — avtomatik yaratilmaydi, oldin create_folder chaqiring)"),
    },
    async ({ filename, content_base64, folder }) => {
      if (isBlockedFile(filename)) {
        throw new Error(
          `Bloklangan: "${filename}" — bu fayl turi xavfsizlik sababli ruxsat etilmagan.`
        );
      }

      const { sb, user } = await getAuthedClient(userId, userName);
      const buffer = Buffer.from(content_base64, "base64");
      const safeName = filename.replace(/[^a-zA-Z0-9_.\-]/g, "_");
      const path = `${user.id}/${Date.now()}_${safeName}`;

      const { error: upErr } = await sb.storage.from(BUCKET).upload(path, buffer, {
        contentType: getContentType(filename),
      });
      if (upErr) throw new Error(upErr.message);

      const insertData = {
        user_id: user.id,
        filename,
        storage_path: path,
        size: buffer.length,
      };
      if (folder) insertData.folder = folder;

      const { data: inserted, error: dbErr } = await sb
        .from(TABLE)
        .insert(insertData)
        .select("id, is_public, public_token, expires_at")
        .single();
      if (dbErr) throw new Error(dbErr.message);

      const shareUrl = await getOrCreateShareUrl(sb, inserted, null);

      return {
        content: [
          {
            type: "text",
            text: `Yuklandi: ${filename} (${buffer.length} bayt)${folder ? ` [${folder}]` : ""}\nLink: ${shareUrl}`,
          },
        ],
      };
    }
  );

  server.tool(
    "pull",
    "Ochiq share linkini qaytaradi. Faylning O'ZINI suhbat outputiga chiqarish uchun `get` ishlat, download URL ni yukla. Faqat URL yetarli emas. Kompyuterga yozish shart emas.",
    {
      filename: z.string().describe("Yuklab olinadigan fayl nomi"),
      expires_in: z
        .number()
        .optional()
        .describe("Link amal qilish muddati, soniyalarda (default: muddatsiz)"),
    },
    async ({ filename, expires_in }) => {
      const { sb, user } = await getAuthedClient(userId, userName);
      const row = await findFileRow(sb, user.id, filename, "id, is_public, public_token, expires_at");
      const shareUrl = await getOrCreateShareUrl(sb, row, expires_in || null);
      return { content: [{ type: "text", text: shareUrl }] };
    }
  );


  server.tool(
    "get",
    "Faylni suhbat outputiga HAQIQIY fayl sifatida chiqarish (faqat URL emas, kompyuterga yozish shart emas). Share link + signed download URL + kichik matn mazmunini qaytaradi. Foydalanuvchi fayl so'rasa: 1) shu tool, 2) download URL dan faylni DARHOL yukla, 3) javobda linkni BER va shu outputga haqiqiy faylni chiqar (matnni yoz, rasmni ko'rsat, boshqasini biriktir). CMC/kompyuter papkasiga saqlash shart emas. Faqat link berib qolma.",
    {
      filename: z.string().describe("MRdrive'dagi fayl nomi"),
    },
    async ({ filename }) => {
      const { sb, user } = await getAuthedClient(userId, userName);
      const row = await findFileRow(
        sb,
        user.id,
        filename,
        "id, filename, size, storage_path, is_public, public_token, expires_at"
      );
      const { data: signed, error: sErr } = await sb.storage
        .from(BUCKET)
        .createSignedUrl(row.storage_path, 300, { download: row.filename });
      if (sErr || !signed?.signedUrl) throw new Error(sErr?.message || "signed url failed");
      let shareUrl = "";
      try { shareUrl = await getOrCreateShareUrl(sb, row, null); } catch (_) {}
      const mime = getContentType(row.filename);
      const ext = (row.filename.split(".").pop() || "").toLowerCase();
      const TEXT = new Set([
        "txt","md","markdown","csv","json","html","css","xml","log",
        "py","js","mjs","ts","tsx","jsx","c","h","cpp","rs","go",
        "java","kt","swift","rb","php","sql","yml","yaml","toml",
        "ini","env","sh","bash","zsh","conf","cfg","svg",
      ]);
      let body = [
        `filename: ${row.filename}`,
        `size: ${row.size || 0}`,
        `mime: ${mime}`,
        `link: ${shareUrl || ""}`,
        `download: ${signed.signedUrl}`,
      ].join("\n");
      if (TEXT.has(ext) && (row.size || 0) <= 200000) {
        const { data: blob, error: dErr } = await sb.storage.from(BUCKET).download(row.storage_path);
        if (!dErr && blob) {
          const buf = Buffer.from(await blob.arrayBuffer());
          body += "\n\n--- content ---\n" + buf.toString("utf8");
        }
      }
      return { content: [{ type: "text", text: body }] };
    }
  );

  server.tool(
    "list",
    "MRdrive'dagi fayllar ro'yxatini qaytaradi (web ilovada ko'rinadigan xuddi shu fayllar) — papka, hajm, ochiq/yopiqligi bilan birga. folder berilsa faqat o'sha papkadagilar, folder: \"\" (bo'sh) berilsa faqat papkasiz fayllar chiqadi.",
    {
      folder: z
        .string()
        .optional()
        .describe("Faqat shu papkadagi fayllarni ko'rsatish (ixtiyoriy). Bo'sh satr = papkasiz fayllar."),
    },
    async ({ folder }) => {
      const { sb, user } = await getAuthedClient(userId, userName);
      let query = sb
        .from(TABLE)
        .select("filename, size, uploaded_at, folder, is_public, public_token, expires_at")
        .eq("user_id", user.id)
        .order("uploaded_at", { ascending: false });

      if (folder !== undefined) {
        query = folder === "" ? query.is("folder", null) : query.eq("folder", folder);
      }

      const { data, error } = await query;
      if (error) throw new Error(error.message);

      const text = (data || [])
        .map((f) => {
          const parts = [`${f.filename} (${f.size ?? "?"} bayt, ${f.uploaded_at})`];
          if (f.folder) parts.push(`[${f.folder}]`);
          if (f.is_public) {
            const expired = f.expires_at && new Date(f.expires_at) < new Date();
            parts.push(expired ? "[muddati o'tgan link]" : "[ochiq]");
          }
          return parts.join(" ");
        })
        .join("\n");
      return { content: [{ type: "text", text: text || "Fayllar yo'q" }] };
    }
  );

  server.tool(
    "delete",
    "MRdrive'dan faylni butunlay o'chiradi (storage + jadval yozuvi). Nom bo'yicha eng oxirgi mos faylni o'chiradi.",
    {
      filename: z.string().describe("O'chiriladigan fayl nomi"),
    },
    async ({ filename }) => {
      const { sb, user } = await getAuthedClient(userId, userName);
      const row = await findFileRow(sb, user.id, filename, "id, storage_path");

      const { error: rmErr } = await sb.storage.from(BUCKET).remove([row.storage_path]);
      if (rmErr) throw new Error(rmErr.message);

      const { error: delErr } = await sb.from(TABLE).delete().eq("id", row.id);
      if (delErr) throw new Error(delErr.message);

      return { content: [{ type: "text", text: `O'chirildi: ${filename}` }] };
    }
  );

  server.tool(
    "move_file",
    "Faylni boshqa papkaga ko'chiradi (yoki papkadan chiqaradi). Papka avval create_folder bilan yaratilgan bo'lishi kerak.",
    {
      filename: z.string().describe("Ko'chiriladigan fayl nomi"),
      folder: z
        .string()
        .describe("Maqsad papka nomi. Papkadan chiqarish uchun bo'sh satr (\"\") bering."),
    },
    async ({ filename, folder }) => {
      const { sb, user } = await getAuthedClient(userId, userName);
      const row = await findFileRow(sb, user.id, filename, "id");

      if (folder) {
        const { data: f, error: fErr } = await sb
          .from(FOLDERS_TABLE)
          .select("id")
          .eq("user_id", user.id)
          .eq("name", folder)
          .maybeSingle();
        if (fErr) throw new Error(fErr.message);
        if (!f) throw new Error(`"${folder}" nomli papka topilmadi. Avval create_folder chaqiring.`);
      }

      const { error } = await sb
        .from(TABLE)
        .update({ folder: folder || null })
        .eq("id", row.id);
      if (error) throw new Error(error.message);

      return {
        content: [
          {
            type: "text",
            text: folder ? `"${filename}" "${folder}" papkasiga ko'chirildi.` : `"${filename}" papkadan chiqarildi.`,
          },
        ],
      };
    }
  );

  // ---------------------------------------------------------------
  // OCHIQ (PUBLIC) LINK BOSHQARUVI
  // ---------------------------------------------------------------

  server.tool(
    "unpublish",
    "Fayl uchun ochiq linkni bekor qiladi (fayl o'zi o'chmaydi, faqat endi share havolasi ishlamay qoladi).",
    {
      filename: z.string().describe("Fayl nomi"),
    },
    async ({ filename }) => {
      const { sb, user } = await getAuthedClient(userId, userName);
      const row = await findFileRow(sb, user.id, filename, "id");

      const { error } = await sb
        .from(TABLE)
        .update({ is_public: false, public_token: null, expires_at: null })
        .eq("id", row.id);
      if (error) throw new Error(error.message);

      return { content: [{ type: "text", text: `"${filename}" endi ochiq emas — eski link ishlamaydi.` }] };
    }
  );

  server.tool(
    "refresh_link",
    "Fayl uchun eski ochiq linkni bekor qilib, YANGI link yaratadi (eskisi darhol ishlamay qoladi).",
    {
      filename: z.string().describe("Fayl nomi"),
      expires_in: z
        .number()
        .optional()
        .describe("Yangi link amal qilish muddati, soniyalarda (default: muddatsiz)"),
    },
    async ({ filename, expires_in }) => {
      const { sb, user } = await getAuthedClient(userId, userName);
      const row = await findFileRow(sb, user.id, filename, "id, is_public, public_token, expires_at");
      const shareUrl = await getOrCreateShareUrl(sb, row, expires_in || null, true);
      return { content: [{ type: "text", text: shareUrl }] };
    }
  );

  // ---------------------------------------------------------------
  // PAPKALAR
  // ---------------------------------------------------------------

  server.tool(
    "list_folders",
    "MRdrive'dagi barcha papkalar ro'yxatini qaytaradi.",
    {},
    async () => {
      const { sb, user } = await getAuthedClient(userId, userName);
      const { data, error } = await sb
        .from(FOLDERS_TABLE)
        .select("name, created_at")
        .eq("user_id", user.id)
        .order("created_at", { ascending: true });
      if (error) throw new Error(error.message);

      const text = (data || []).map((f) => f.name).join("\n");
      return { content: [{ type: "text", text: text || "Papkalar yo'q" }] };
    }
  );

  server.tool(
    "create_folder",
    "Yangi papka yaratadi.",
    {
      name: z.string().describe("Yangi papka nomi"),
    },
    async ({ name: folderName }) => {
      const trimmed = (folderName || "").trim();
      if (!trimmed) throw new Error("Papka nomi bo'sh bo'lishi mumkin emas.");

      // tashqi `name` = URL dagi foydalanuvchi nomi (shadowing tuzatildi)
      const { sb, user } = await getAuthedClient(userId, userName);

      const { data: existing, error: exErr } = await sb
        .from(FOLDERS_TABLE)
        .select("id")
        .eq("user_id", user.id)
        .ilike("name", trimmed);
      if (exErr) throw new Error(exErr.message);
      if (existing && existing.length > 0) {
        throw new Error(`"${trimmed}" nomli papka allaqachon mavjud.`);
      }

      const { error } = await sb.from(FOLDERS_TABLE).insert({ user_id: user.id, name: trimmed });
      if (error) throw new Error(error.message);

      return { content: [{ type: "text", text: `Papka yaratildi: ${trimmed}` }] };
    }
  );

  server.tool(
    "delete_folder",
    "Papkani o'chiradi. Ichidagi fayllar o'chmaydi — ular \"papkasiz\" (All) ro'yxatiga o'tadi.",
    {
      name: z.string().describe("O'chiriladigan papka nomi"),
    },
    async ({ name: folderName }) => {
      const trimmed = (folderName || "").trim();
      if (!trimmed) throw new Error("Papka nomi bo'sh bo'lishi mumkin emas.");

      // tashqi `name` = URL dagi foydalanuvchi nomi (shadowing tuzatildi)
      const { sb, user } = await getAuthedClient(userId, userName);

      const { data: folder, error: fErr } = await sb
        .from(FOLDERS_TABLE)
        .select("id")
        .eq("user_id", user.id)
        .eq("name", trimmed)
        .maybeSingle();
      if (fErr) throw new Error(fErr.message);
      if (!folder) throw new Error(`"${trimmed}" nomli papka topilmadi.`);

      await sb.from(TABLE).update({ folder: null }).eq("user_id", user.id).eq("folder", trimmed);

      const { error } = await sb.from(FOLDERS_TABLE).delete().eq("id", folder.id);
      if (error) throw new Error(error.message);

      return {
        content: [
          {
            type: "text",
            text: `Papka o'chirildi: ${trimmed} (fayllar "papkasiz"ga o'tdi)`,
          },
        ],
      };
    }
  );

  return server;
}

export default async function handler(req, res) {
  if (applyCors(req, res)) return;

  if (req.method !== "POST") {
    res.status(405).json({ error: "Faqat POST so'rovlar qabul qilinadi" });
    return;
  }

  const claims = verifyBearerAccessToken(req);
  if (!claims || !claims.uid) {
    // Legacy CLI (mrdrive v2 / cli/mrdrive): 48-hex MCP token + X-MCP-Name yoki ?name=&token=.
    // OAuth 2.1 serveri uchun ushbu eski usul ham ochiq qoldiriladi, chunki /api/upload
    // (yuklash) hali eski token bilan ishlaydi va CLI o'sha token bilan MCP ga ham
    // murojaat qiladi.
    try {
      const { name, token } = extractAuth(req);
      if (name && /^[0-9a-f]{48}$/i.test(token || "")) {
        const user = await resolveUserFromNameAndToken(name, token);
        const legacyClaims = {
          uid: user.id,
          uname: user.name,
          scope: "mcp",
        };
        const legacyServer = buildServer(legacyClaims.uid, legacyClaims.uname || "user");
        const legacyTransport = new StreamableHTTPServerTransport({
          sessionIdGenerator: undefined,
        });
        res.on("close", () => {
          legacyTransport.close();
          legacyServer.close();
        });
        await legacyServer.connect(legacyTransport);
        await legacyTransport.handleRequest(req, res, req.body);
        return;
      }
    } catch {
      // OAuth 2.1 Bearer access token required
    }
    const origin = getOrigin(req);
    res.setHeader("WWW-Authenticate", `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource"`);
    res.status(401).json({
      error: "unauthorized",
      error_description: "OAuth 2.1 Bearer access token required",
    });
    return;
  }

  const rl = checkRateLimit(req, claims.uid);
  if (rl.blocked) {
    res.status(429).json({
      error: "rate_limited",
      retryAfterMs: rl.retryAfterMs,
      message: "Too many MCP requests. Retry later.",
    });
    return;
  }

  const server = buildServer(claims.uid, claims.uname || "user");
  const transport = new StreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
  });

  res.on("close", () => {
    transport.close();
    server.close();
  });

  try {
    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
  } catch (err) {
    if (!res.headersSent) {
      res.status(500).json({ error: err.message });
    }
  }
}

export const config = {
  api: {
    bodyParser: {
      sizeLimit: "45mb",
    },
  },
};
