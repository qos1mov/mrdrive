import { createClient } from "@supabase/supabase-js";
import { getOrigin } from "./_oauth.js";

const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_ANON_KEY = process.env.SUPABASE_ANON_KEY;

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");

  if (!SUPABASE_URL || !SUPABASE_ANON_KEY) {
    res.status(500).json({ error: "Server sozlanmagan: SUPABASE_URL / SUPABASE_ANON_KEY yo'q." });
    return;
  }

  const authHeader = req.headers.authorization || "";
  const accessToken = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : null;
  if (!accessToken) {
    res.status(401).json({ error: "Avval MRdrive'ga tizimga kiring." });
    return;
  }

  try {
    const sbAuth = createClient(SUPABASE_URL, SUPABASE_ANON_KEY);
    const { data, error } = await sbAuth.auth.getUser(accessToken);
    if (error || !data?.user) {
      res.status(401).json({ error: "Sessiya yaroqsiz — qayta tizimga kiring." });
      return;
    }

    const meta = data.user.user_metadata || {};
    const name = meta.name || meta.username || data.user.email || "user";
    const mcpUrl = `${getOrigin(req)}/api/mcp`;

    res.status(200).json({ mcpUrl, authMode: "oauth2.1", name });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
}
