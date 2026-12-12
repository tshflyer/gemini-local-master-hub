import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

// Clean-room RFC 9728 / RFC 8414 / RFC 7591 / OAuth 2.1 + PKCE S256 + Local One-Time PIN Gate

const DEFAULT_REDIRECT_HOSTS = [
  "oauth-redirect.googleusercontent.com",
  "oauth-redirect-sandbox.googleusercontent.com",
  "oauth-redirect-test.googleusercontent.com",
  "vertexaisearch.cloud.google.com",
  "chatgpt.com",
  "chat.openai.com",
  "platform.openai.com",
  "claude.ai",
  "console.anthropic.com",
  "127.0.0.1",
  "localhost"
];

const PIN_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // unambiguous chars (no 0/O/1/I)
const PIN_MAX_FAILURES = 5;
const PIN_LOCK_MS = 5 * 60 * 1000;
const CSRF_TTL_MS = 30 * 60 * 1000; // 人工取 PIN/输错的耗时远大于 10 分钟，放宽到 30 分钟
const AUTH_CODE_TTL_MS = 5 * 60 * 1000;
const DEFAULT_ACCESS_TTL_SEC = 30 * 24 * 3600;  // 30 days (friendly to Gemini Web long sessions)
const DEFAULT_REFRESH_TTL_SEC = 90 * 24 * 3600; // 90 days (non-rotating by default to avoid Gemini multi-worker races)

function sha256Hex(str) {
  return crypto.createHash("sha256").update(String(str || ""), "utf8").digest("hex");
}

function sha256Base64Url(str) {
  return crypto.createHash("sha256").update(String(str || ""), "utf8").digest("base64url");
}

function safeEq(a, b) {
  const ba = Buffer.from(String(a || ""), "utf8");
  const bb = Buffer.from(String(b || ""), "utf8");
  if (ba.length !== bb.length) {
    crypto.timingSafeEqual(ba, ba);
    return false;
  }
  return crypto.timingSafeEqual(ba, bb);
}

function generateFormattedPin() {
  let raw = "";
  for (let i = 0; i < 12; i++) {
    raw += PIN_ALPHABET[crypto.randomInt(0, PIN_ALPHABET.length)];
  }
  return `${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}`;
}

function normalizePin(pin) {
  return String(pin || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
}

function hashPin(pinNormalized, saltHex) {
  return crypto.scryptSync(pinNormalized, saltHex, 32).toString("hex");
}

function escapeHtml(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function validateRedirectUri(rawUri, allowedHosts) {
  if (typeof rawUri !== "string" || !rawUri.trim()) return { ok: false, reason: "Missing redirect_uri" };
  let parsed;
  try {
    parsed = new URL(rawUri);
  } catch {
    return { ok: false, reason: "Invalid redirect_uri URL" };
  }
  if (parsed.hash) return { ok: false, reason: "redirect_uri must not contain a fragment" };
  if (parsed.username || parsed.password) return { ok: false, reason: "redirect_uri must not contain userinfo" };
  const host = parsed.hostname.toLowerCase();
  const isLocal = host === "127.0.0.1" || host === "localhost";
  if (parsed.protocol !== "https:" && !(isLocal && parsed.protocol === "http:")) {
    return { ok: false, reason: "redirect_uri must use https (or http for localhost/127.0.0.1)" };
  }
  const allowSet = new Set((allowedHosts || DEFAULT_REDIRECT_HOSTS).map((h) => String(h).toLowerCase()));
  if (!allowSet.has(host)) {
    return { ok: false, reason: `redirect_uri host "${host}" is not in oauthAllowedRedirectHosts` };
  }
  return { ok: true, url: parsed };
}

async function readBodyRaw(req, maxBytes = 256 * 1024) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) throw new Error("Request body too large");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

function writeJson(res, status, obj, extraHeaders = {}) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
    ...extraHeaders
  });
  res.end(JSON.stringify(obj));
}

function renderApprovalHtml({ clientName, clientId, redirectHost, scope, state, csrfToken, formAction, errorMsg = "", lockedUntil = 0, hiddenFields = {} }) {
  const hiddenInputs = Object.entries(hiddenFields)
    .map(([k, v]) => `<input type="hidden" name="${escapeHtml(k)}" value="${escapeHtml(v)}">`)
    .join("\n");
  const lockBanner = lockedUntil > Date.now()
    ? `<div class="err">PIN verification is temporarily locked due to repeated invalid attempts. Try again in ${Math.ceil((lockedUntil - Date.now()) / 1000)}s.</div>`
    : (errorMsg ? `<div class="err">${escapeHtml(errorMsg)}</div>` : "");

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Authorize Connection — Gemini Local Master Hub</title>
<style>
  :root { color-scheme: dark; }
  body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: #0b1020; color: #e5e7eb; display: grid; place-items: center; min-height: 100vh; padding: 20px; }
  .card { width: 100%; max-width: 460px; background: #131a2e; border: 1px solid #263252; border-radius: 16px; padding: 28px; box-shadow: 0 20px 50px rgba(0,0,0,.45); }
  .badge { display: inline-block; font-size: 12px; font-weight: 600; color: #93c5fd; background: rgba(59,130,246,.15); border: 1px solid rgba(59,130,246,.35); padding: 4px 10px; border-radius: 999px; margin-bottom: 12px; }
  h1 { margin: 0 0 8px; font-size: 20px; color: #f8fafc; }
  p.sub { margin: 0 0 18px; font-size: 13px; color: #94a3b8; line-height: 1.5; }
  .meta { background: #0e1424; border: 1px solid #1f2a44; border-radius: 10px; padding: 12px 14px; font-size: 13px; margin-bottom: 18px; }
  .meta div { display: flex; justify-content: space-between; gap: 12px; padding: 4px 0; }
  .meta span.k { color: #94a3b8; }
  .meta span.v { color: #f1f5f9; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; word-break: break-all; text-align: right; }
  label { display: block; font-size: 13px; font-weight: 600; margin-bottom: 8px; color: #cbd5e1; }
  input[type=text] { width: 100%; box-sizing: border-box; padding: 12px 14px; font-size: 18px; letter-spacing: 2px; text-transform: uppercase; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; background: #0b1020; color: #f8fafc; border: 1px solid #334155; border-radius: 10px; outline: none; }
  input[type=text]:focus { border-color: #60a5fa; box-shadow: 0 0 0 3px rgba(96,165,250,.2); }
  .err { background: rgba(239,68,68,.15); border: 1px solid rgba(239,68,68,.4); color: #fca5a5; padding: 10px 12px; border-radius: 8px; font-size: 13px; margin-bottom: 14px; }
  .actions { display: flex; gap: 10px; margin-top: 18px; }
  button { flex: 1; padding: 11px 14px; border-radius: 10px; border: none; font-size: 14px; font-weight: 600; cursor: pointer; }
  button.approve { background: #2563eb; color: #fff; }
  button.approve:hover { background: #1d4ed8; }
  button.deny { background: #1e293b; color: #cbd5e1; border: 1px solid #334155; }
  button.deny:hover { background: #334155; }
  .hint { margin-top: 14px; font-size: 12px; color: #64748b; line-height: 1.5; }
</style>
</head>
<body>
  <div class="card">
    <div class="badge">OAuth 2.1 · Local Owner Gate</div>
    <h1>Approve MCP Connection</h1>
    <p class="sub">An external AI client is requesting access to your local <strong>Gemini Local Master Hub</strong>. Enter the one-time approval PIN displayed in your local terminal or Admin Console.</p>
    ${lockBanner}
    <div class="meta">
      <div><span class="k">Client</span><span class="v">${escapeHtml(clientName || clientId)}</span></div>
      <div><span class="k">Callback Host</span><span class="v">${escapeHtml(redirectHost)}</span></div>
      <div><span class="k">Scope</span><span class="v">${escapeHtml(scope || "mcp:tools")}</span></div>
    </div>
    <form method="POST" action="${escapeHtml(formAction)}">
      ${hiddenInputs}
      <input type="hidden" name="_csrf" value="${escapeHtml(csrfToken)}">
      <label for="pin">One-Time Approval PIN (XXXX-XXXX-XXXX)</label>
      <input id="pin" name="pin" type="text" autocomplete="off" spellcheck="false" placeholder="ABCD-EFGH-2345" autofocus>
      <div class="actions">
        <button class="deny" type="submit" name="decision" value="deny">Deny</button>
        <button class="approve" type="submit" name="decision" value="approve">Approve Connection</button>
      </div>
    </form>
    <p class="hint">The PIN automatically rotates after approval. You can revoke all tokens instantly at any time from your local Admin Console.</p>
  </div>
</body>
</html>`;
}

export function createOAuth2Manager({ dataDir, getConfig, onAudit = () => {} } = {}) {
  const statePath = path.join(dataDir, "oauth-state.json");
  fs.mkdirSync(dataDir, { recursive: true });

  function loadState() {
    try {
      if (fs.existsSync(statePath)) {
        const parsed = JSON.parse(fs.readFileSync(statePath, "utf8"));
        return {
          clients: parsed?.clients && typeof parsed.clients === "object" ? parsed.clients : {},
          tokens: parsed?.tokens && typeof parsed.tokens === "object" ? parsed.tokens : {}
        };
      }
    } catch {}
    return { clients: {}, tokens: {} };
  }

  let state = loadState();

  function saveState() {
    const tmp = `${statePath}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(state, null, 2), { encoding: "utf8", mode: 0o600 });
    fs.renameSync(tmp, statePath);
    if (process.platform !== "win32") {
      try { fs.chmodSync(statePath, 0o600); } catch {}
    }
  }

  // One-time PIN state (plaintext held strictly in memory; scrypt hash used for constant-time verify)
  let currentPin = "";
  let pinSalt = "";
  let pinHash = "";
  let pinCreatedAt = 0;
  let pinFailures = 0;
  let pinLockedUntil = 0;

  function rotatePin() {
    currentPin = generateFormattedPin();
    pinSalt = crypto.randomBytes(16).toString("hex");
    pinHash = hashPin(normalizePin(currentPin), pinSalt);
    pinCreatedAt = Date.now();
    pinFailures = 0;
    pinLockedUntil = 0;
    return currentPin;
  }

  rotatePin();

  // Single-use authorization codes & form CSRF tokens (in-memory, short TTL, bounded size)
  const authCodes = new Map();
  const formCsrfTokens = new Map();
  // 已批准的会话：同一 CSRF 在 2 分钟内重复提交（双击/客户端重试）直接重放同一个 302
  const approvedReplays = new Map();
  const MAX_CSRF_TOKENS = 500;
  const MAX_AUTH_CODES = 200;
  const MAX_APPROVED_REPLAYS = 200;

  function setBoundedMap(map, key, val, maxSize) {
    if (map.size >= maxSize) {
      const oldest = map.keys().next().value;
      if (oldest !== undefined) map.delete(oldest);
    }
    map.set(key, val);
  }

  function pruneEphemeral() {
    const now = Date.now();
    for (const [k, v] of authCodes) {
      if (v.expiresAt <= now) authCodes.delete(k);
    }
    for (const [k, exp] of formCsrfTokens) {
      if (exp <= now) formCsrfTokens.delete(k);
    }
    for (const [k, v] of approvedReplays) {
      if (v.expiresAt <= now) approvedReplays.delete(k);
    }
    let dirty = false;
    for (const [hash, rec] of Object.entries(state.tokens)) {
      if ((rec.superseded && rec.expiresAt <= now) || (rec.refreshExpiresAt && rec.refreshExpiresAt <= now && rec.expiresAt <= now)) {
        delete state.tokens[hash];
        dirty = true;
      }
    }
    if (dirty) saveState();
  }

  function isValidPkceS256Challenge(c) {
    return typeof c === "string" && /^[A-Za-z0-9_-]{43,128}$/.test(c);
  }

  function getAllowedRedirectHosts() {
    const cfg = getConfig ? getConfig() : {};
    const extra = Array.isArray(cfg?.oauthAllowedRedirectHosts) ? cfg.oauthAllowedRedirectHosts : [];
    return [...new Set([...DEFAULT_REDIRECT_HOSTS, ...extra])];
  }

  function isTrustedPublicHost(hostHeader, cfg) {
    const raw = String(hostHeader || "").trim().toLowerCase();
    if (!raw || /[\s/\\@]/.test(raw)) return false;
    const hostname = raw.replace(/^\[([^\]]+)\](:\d+)?$/, "$1").replace(/:\d+$/, "");
    if (!hostname) return false;
    if (hostname === "127.0.0.1" || hostname === "localhost" || hostname === "::1") return true;
    if (cfg?.publicDomain && hostname === String(cfg.publicDomain).trim().toLowerCase()) return true;
    if (hostname.endsWith(".ts.net") || hostname.endsWith(".trycloudflare.com")) return true;
    const extra = Array.isArray(cfg?.oauthAllowedPublicHosts) ? cfg.oauthAllowedPublicHosts : [];
    return extra.some((h) => String(h || "").trim().toLowerCase() === hostname);
  }

  function resolvePublicOrigin(req) {
    const cfg = getConfig ? getConfig() : {};
    const rawHost = String(req.headers.host || "").split(",")[0].trim();
    const fwdHost = String(req.headers["x-forwarded-host"] || "").split(",")[0].trim();
    const protoHeader = String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim().toLowerCase();
    const isDirectLocal = !fwdHost && !req.headers["cf-connecting-ip"] && /^(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$/i.test(rawHost);

    // Prefer explicitly configured publicDomain for all proxied/external requests to prevent X-Forwarded-Host poisoning
    if (cfg?.publicDomain && !isDirectLocal) {
      return `https://${String(cfg.publicDomain).trim()}`;
    }
    const candidate = fwdHost || rawHost;
    if (candidate && isTrustedPublicHost(candidate, cfg)) {
      const isLocal = /^(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$/i.test(candidate);
      const scheme = isLocal ? "http" : (protoHeader === "http" ? "http" : "https");
      return `${scheme}://${candidate}`;
    }
    if (cfg?.publicDomain) return `https://${String(cfg.publicDomain).trim()}`;
    return `http://127.0.0.1:${cfg?.port || 28790}`;
  }

  function verifyBearerToken(authHeader) {
    const raw = String(authHeader || "");
    if (raw.length < 8 || raw.slice(0, 6).toLowerCase() !== "bearer") {
      return { ok: false };
    }
    const afterScheme = raw.slice(6);
    if (afterScheme[0].trim() !== "") return { ok: false };
    const token = afterScheme.trim();
    if (!token || token.includes("\n") || token.includes("\r")) return { ok: false };
    const hash = sha256Hex(token);
    const rec = state.tokens[hash];
    if (!rec) return { ok: false };
    const now = Date.now();
    if (rec.expiresAt <= now) return { ok: false, expired: true };
    rec.lastUsedAt = new Date(now).toISOString();
    return {
      ok: true,
      client_id: rec.client_id,
      client_name: rec.client_name,
      scope: rec.scope || "mcp:tools",
      tokenHash: hash
    };
  }

  function revokeAllTokens() {
    const count = Object.keys(state.tokens).length;
    state.tokens = {};
    authCodes.clear();
    saveState();
    rotatePin();
    onAudit("oauth_revoke_all", { revokedTokens: count });
    return { revokedTokens: count, newPin: currentPin };
  }

  function revokeTokenByHash(prefixOrHash) {
    const needle = String(prefixOrHash || "").trim();
    if (!needle) return false;
    const key = Object.keys(state.tokens).find((h) => h === needle || h.startsWith(needle));
    if (!key) return false;
    const target = state.tokens[key];
    const targetRefreshHash = target?.refreshHash || null;
    let revokedCount = 0;
    for (const [h, rec] of Object.entries(state.tokens)) {
      if (h === key || (targetRefreshHash && rec?.refreshHash === targetRefreshHash)) {
        delete state.tokens[h];
        revokedCount += 1;
      }
    }
    saveState();
    onAudit("oauth_revoke_token", { tokenHashPrefix: key.slice(0, 12), revokedCount });
    return true;
  }

  function getStatus() {
    pruneEphemeral();
    const now = Date.now();
    const activeTokens = Object.values(state.tokens)
      .filter((t) => t.expiresAt > now && !t.superseded)
      .map((t) => ({
        id: t.accessHash.slice(0, 12),
        client_id: t.client_id,
        client_name: t.client_name || t.client_id,
        scope: t.scope,
        createdAt: t.createdAt,
        expiresAt: new Date(t.expiresAt).toISOString(),
        lastUsedAt: t.lastUsedAt || null
      }));
    return {
      pin: currentPin,
      pinCreatedAt: new Date(pinCreatedAt).toISOString(),
      pinLocked: pinLockedUntil > now,
      pinLockRemainingSec: pinLockedUntil > now ? Math.ceil((pinLockedUntil - now) / 1000) : 0,
      registeredClients: Object.keys(state.clients).length,
      activeTokens
    };
  }

  function sendWwwAuthenticate401(req, res, message = "Authentication required") {
    const origin = resolvePublicOrigin(req);
    const metaUrl = `${origin}/.well-known/oauth-protected-resource/mcp`;
    res.writeHead(401, {
      "Content-Type": "application/json; charset=utf-8",
      "WWW-Authenticate": `Bearer realm="gemini-local-master-hub", resource_metadata="${metaUrl}"`,
      "Cache-Control": "no-store"
    });
    res.end(JSON.stringify({ error: "unauthorized", error_description: message }));
  }

  async function handleOAuthHttp(req, res, url) {
    pruneEphemeral();
    const pathname = url.pathname;
    const origin = resolvePublicOrigin(req);

    // 1. RFC 9728 Protected Resource Metadata (only reached when authMode === 'oauth2')
    if ((pathname === "/.well-known/oauth-protected-resource" || pathname === "/.well-known/oauth-protected-resource/mcp") && req.method === "GET") {
      writeJson(res, 200, {
        resource: `${origin}/mcp`,
        authorization_servers: [origin],
        bearer_methods_supported: ["header"],
        scopes_supported: ["mcp:tools"],
        resource_name: "Gemini Local Master Hub"
      });
      return true;
    }

    // 2. RFC 8414 Authorization Server Metadata
    if ((pathname === "/.well-known/oauth-authorization-server" || pathname === "/.well-known/openid-configuration") && req.method === "GET") {
      writeJson(res, 200, {
        issuer: origin,
        authorization_endpoint: `${origin}/oauth/authorize`,
        token_endpoint: `${origin}/oauth/token`,
        registration_endpoint: `${origin}/oauth/register`,
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code", "refresh_token"],
        code_challenge_methods_supported: ["S256"],
        token_endpoint_auth_methods_supported: ["none"],
        scopes_supported: ["mcp:tools"]
      });
      return true;
    }

    // 3. RFC 7591 Dynamic Client Registration (DCR)
    if (pathname === "/oauth/register" && req.method === "POST") {
      let body;
      try {
        body = JSON.parse(await readBodyRaw(req));
      } catch {
        writeJson(res, 400, { error: "invalid_client_metadata", error_description: "Invalid JSON body" });
        return true;
      }
      const uris = Array.isArray(body?.redirect_uris) ? body.redirect_uris : [];
      if (uris.length === 0 || uris.length > 10) {
        writeJson(res, 400, { error: "invalid_redirect_uri", error_description: "1 to 10 redirect_uris required" });
        return true;
      }
      const allowedHosts = getAllowedRedirectHosts();
      for (const u of uris) {
        const v = validateRedirectUri(u, allowedHosts);
        if (!v.ok) {
          writeJson(res, 400, { error: "invalid_redirect_uri", error_description: v.reason });
          return true;
        }
      }
      const client_id = `gmh_cli_${crypto.randomBytes(12).toString("hex")}`;
      const client_name = String(body?.client_name || "MCP Client").slice(0, 120);
      // Cap total registered DCR clients (max 100) to prevent unbounded oauth-state.json growth
      const activeClientIds = new Set(Object.values(state.tokens).map((t) => t.client_id));
      const allClientIds = Object.keys(state.clients);
      if (allClientIds.length >= 100) {
        const evictable = allClientIds
          .filter((id) => !activeClientIds.has(id))
          .sort((a, b) => String(state.clients[a]?.createdAt || "").localeCompare(String(state.clients[b]?.createdAt || "")));
        const toDrop = evictable.length ? evictable.slice(0, Math.max(1, allClientIds.length - 99)) : allClientIds.slice(0, 1);
        for (const dropId of toDrop) delete state.clients[dropId];
      }
      const record = {
        client_id,
        client_name,
        redirect_uris: uris,
        token_endpoint_auth_method: "none",
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        createdAt: new Date().toISOString()
      };
      state.clients[client_id] = record;
      saveState();
      onAudit("oauth_register", { client_id, client_name, redirectHosts: uris.map((u) => new URL(u).hostname) });
      writeJson(res, 201, {
        client_id,
        client_name,
        redirect_uris: uris,
        token_endpoint_auth_method: "none",
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"]
      });
      return true;
    }

    // 4. OAuth 2.1 Authorization Endpoint (GET shows PIN approval page; POST verifies PIN)
    if (pathname === "/oauth/authorize" && req.method === "GET") {
      const p = url.searchParams;
      const responseType = p.get("response_type") || "";
      const clientId = p.get("client_id") || "";
      const redirectUri = p.get("redirect_uri") || "";
      const codeChallenge = p.get("code_challenge") || "";
      const codeChallengeMethod = p.get("code_challenge_method") || "";
      const scope = p.get("scope") || "mcp:tools";
      const stateParam = p.get("state") || "";
      const resource = p.get("resource") || `${origin}/mcp`;

      if (responseType !== "code") {
        writeJson(res, 400, { error: "unsupported_response_type" });
        return true;
      }
      if (!clientId) {
        writeJson(res, 400, { error: "invalid_request", error_description: "Missing client_id" });
        return true;
      }
      const vUri = validateRedirectUri(redirectUri, getAllowedRedirectHosts());
      if (!vUri.ok) {
        writeJson(res, 400, { error: "invalid_request", error_description: vUri.reason });
        return true;
      }
      const client = state.clients[clientId];
      if (client && !client.redirect_uris.includes(redirectUri)) {
        writeJson(res, 400, { error: "invalid_request", error_description: "redirect_uri does not match registered client" });
        return true;
      }
      if (codeChallengeMethod !== "S256" || !isValidPkceS256Challenge(codeChallenge)) {
        writeJson(res, 400, { error: "invalid_request", error_description: "PKCE S256 code_challenge (43-128 base64url chars) required" });
        return true;
      }

      const csrfToken = crypto.randomBytes(24).toString("hex");
      setBoundedMap(formCsrfTokens, csrfToken, Date.now() + CSRF_TTL_MS, MAX_CSRF_TOKENS);

      const html = renderApprovalHtml({
        clientName: client?.client_name || clientId,
        clientId,
        redirectHost: vUri.url.hostname,
        scope,
        state: stateParam,
        csrfToken,
        formAction: "/oauth/authorize",
        lockedUntil: pinLockedUntil,
        hiddenFields: {
          response_type: responseType,
          client_id: clientId,
          redirect_uri: redirectUri,
          code_challenge: codeChallenge,
          code_challenge_method: codeChallengeMethod,
          scope,
          state: stateParam,
          resource
        }
      });
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Frame-Options": "DENY",
        // form-action 必须放行批准后的 302 目标域（Chrome 会对表单提交后的重定向执行同一策略），否则浏览器停在 302 不跳转
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https: http://127.0.0.1:* http://localhost:*; frame-ancestors 'none'"
      });
      res.end(html);
      return true;
    }

    if (pathname === "/oauth/authorize" && req.method === "POST") {
      const rawBody = await readBodyRaw(req);
      const form = new URLSearchParams(rawBody);
      const csrf = form.get("_csrf") || "";
      const decision = form.get("decision") || "deny";
      const clientId = form.get("client_id") || "";
      const redirectUri = form.get("redirect_uri") || "";
      const codeChallenge = form.get("code_challenge") || "";
      const codeChallengeMethod = form.get("code_challenge_method") || "";
      const scope = form.get("scope") || "mcp:tools";
      const stateParam = form.get("state") || "";
      const resource = form.get("resource") || `${origin}/mcp`;
      const submittedPin = form.get("pin") || "";

      if (!clientId) {
        writeJson(res, 400, { error: "invalid_request", error_description: "client_id is required" });
        return true;
      }
      const vUri = validateRedirectUri(redirectUri, getAllowedRedirectHosts());
      if (!vUri.ok) {
        writeJson(res, 400, { error: "invalid_request", error_description: vUri.reason });
        return true;
      }
      if (codeChallengeMethod !== "S256" || !isValidPkceS256Challenge(codeChallenge)) {
        writeJson(res, 400, { error: "invalid_request", error_description: "PKCE S256 code_challenge (43-128 base64url chars) required" });
        return true;
      }
      const registeredClient = state.clients[clientId];
      if (registeredClient && !registeredClient.redirect_uris.includes(redirectUri)) {
        writeJson(res, 400, { error: "invalid_request", error_description: "redirect_uri does not match registered client" });
        return true;
      }
      const csrfExp = formCsrfTokens.get(csrf);
      if (!csrf || !csrfExp || csrfExp <= Date.now()) {
        const replay = csrf ? approvedReplays.get(csrf) : null;
        if (replay && replay.expiresAt > Date.now()) {
          res.writeHead(302, { Location: replay.location, "Cache-Control": "no-store" });
          res.end();
          return true;
        }
        writeJson(res, 400, { error: "invalid_request", error_description: "Expired or invalid approval session. Please retry from your client." });
        return true;
      }
      formCsrfTokens.delete(csrf);

      const redirectWith = (params) => {
        const dest = new URL(redirectUri);
        for (const [k, v] of Object.entries(params)) {
          if (v !== undefined && v !== "") dest.searchParams.set(k, v);
        }
        const destStr = dest.toString();
        const safeHref = escapeHtml(destStr);
        // 302 之外再给一个可点的兜底链接：某些浏览器/内嵌视图拦掉跨域跳转时，页面不会变成空白
        const fallback = `<!doctype html><meta charset="utf-8"><title>Redirecting…</title><p>Approval completed. If this page does not continue automatically, open:<br><a href="${safeHref}">${safeHref}</a></p>`;
        res.writeHead(302, { Location: destStr, "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
        res.end(fallback);
      };

      if (decision !== "approve") {
        onAudit("oauth_denied", { client_id: clientId, redirectHost: vUri.url.hostname });
        redirectWith({ error: "access_denied", error_description: "Owner denied connection", state: stateParam });
        return true;
      }

      const client = state.clients[clientId];
      if (pinLockedUntil > Date.now()) {
        const nextCsrf = crypto.randomBytes(24).toString("hex");
        setBoundedMap(formCsrfTokens, nextCsrf, Date.now() + CSRF_TTL_MS, MAX_CSRF_TOKENS);
        res.writeHead(429, {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
          "X-Frame-Options": "DENY",
          "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https: http://127.0.0.1:* http://localhost:*; frame-ancestors 'none'"
        });
        res.end(renderApprovalHtml({
          clientName: client?.client_name || clientId,
          clientId,
          redirectHost: vUri.url.hostname,
          scope,
          state: stateParam,
          csrfToken: nextCsrf,
          formAction: "/oauth/authorize",
          lockedUntil: pinLockedUntil,
          hiddenFields: { response_type: "code", client_id: clientId, redirect_uri: redirectUri, code_challenge: codeChallenge, code_challenge_method: codeChallengeMethod, scope, state: stateParam, resource }
        }));
        return true;
      }

      const candidateHash = hashPin(normalizePin(submittedPin), pinSalt);
      if (!safeEq(candidateHash, pinHash)) {
        pinFailures += 1;
        if (pinFailures >= PIN_MAX_FAILURES) {
          pinLockedUntil = Date.now() + PIN_LOCK_MS;
          pinFailures = 0;
        }
        onAudit("oauth_pin_failed", { client_id: clientId, locked: pinLockedUntil > Date.now() }, { ok: false });
        const nextCsrf = crypto.randomBytes(24).toString("hex");
        setBoundedMap(formCsrfTokens, nextCsrf, Date.now() + CSRF_TTL_MS, MAX_CSRF_TOKENS);
        res.writeHead(403, {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
          "X-Frame-Options": "DENY",
          "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https: http://127.0.0.1:* http://localhost:*; frame-ancestors 'none'"
        });
        res.end(renderApprovalHtml({
          clientName: client?.client_name || clientId,
          clientId,
          redirectHost: vUri.url.hostname,
          scope,
          state: stateParam,
          csrfToken: nextCsrf,
          formAction: "/oauth/authorize",
          errorMsg: "Invalid approval PIN. Check your local terminal or Admin Console and try again.",
          lockedUntil: pinLockedUntil,
          hiddenFields: { response_type: "code", client_id: clientId, redirect_uri: redirectUri, code_challenge: codeChallenge, code_challenge_method: codeChallengeMethod, scope, state: stateParam, resource }
        }));
        return true;
      }

      // Approved! Immediately rotate one-time PIN so it can never be reused
      rotatePin();
      const code = `gmh_code_${crypto.randomBytes(24).toString("base64url")}`;
      setBoundedMap(authCodes, code, {
        client_id: clientId,
        client_name: client?.client_name || clientId,
        redirect_uri: redirectUri,
        code_challenge: codeChallenge,
        code_challenge_method: codeChallengeMethod,
        scope,
        resource,
        expiresAt: Date.now() + AUTH_CODE_TTL_MS
      }, MAX_AUTH_CODES);
      onAudit("oauth_approved", { client_id: clientId, redirectHost: vUri.url.hostname, scope });
      try {
        const replayDest = new URL(redirectUri);
        for (const [k, v] of Object.entries({ code, state: stateParam })) {
          if (v !== undefined && v !== "") replayDest.searchParams.set(k, v);
        }
        setBoundedMap(approvedReplays, csrf, { location: replayDest.toString(), expiresAt: Date.now() + 2 * 60 * 1000 }, MAX_APPROVED_REPLAYS);
      } catch {}
      redirectWith({ code, state: stateParam });
      return true;
    }

    // 5. OAuth 2.1 Token Endpoint (authorization_code + refresh_token)
    if (pathname === "/oauth/token" && req.method === "POST") {
      const rawBody = await readBodyRaw(req);
      const ct = String(req.headers["content-type"] || "").toLowerCase();
      let params;
      if (ct.includes("application/json")) {
        try {
          const obj = JSON.parse(rawBody);
          params = new URLSearchParams(Object.entries(obj || {}).map(([k, v]) => [k, String(v ?? "")]));
        } catch {
          writeJson(res, 400, { error: "invalid_request" });
          return true;
        }
      } else {
        params = new URLSearchParams(rawBody);
      }

      const cfg = getConfig ? getConfig() : {};
      const accessTtlSec = Number(cfg?.oauthAccessTtlSec) > 60 ? Number(cfg.oauthAccessTtlSec) : DEFAULT_ACCESS_TTL_SEC;
      const refreshTtlSec = Number(cfg?.oauthRefreshTtlSec) > 300 ? Number(cfg.oauthRefreshTtlSec) : DEFAULT_REFRESH_TTL_SEC;
      const grantType = params.get("grant_type") || "";

      if (grantType === "authorization_code") {
        const code = params.get("code") || "";
        const codeVerifier = params.get("code_verifier") || "";
        const redirectUri = params.get("redirect_uri") || "";
        const clientId = params.get("client_id") || "";

        const rec = authCodes.get(code);
        authCodes.delete(code); // strictly single-use
        if (!rec || rec.expiresAt <= Date.now()) {
          writeJson(res, 400, { error: "invalid_grant", error_description: "Invalid or expired authorization code" });
          return true;
        }
        if (clientId && rec.client_id !== clientId) {
          writeJson(res, 400, { error: "invalid_grant", error_description: "client_id mismatch" });
          return true;
        }
        if (redirectUri && rec.redirect_uri !== redirectUri) {
          writeJson(res, 400, { error: "invalid_grant", error_description: "redirect_uri mismatch" });
          return true;
        }
        const expectedChallenge = sha256Base64Url(codeVerifier);
        if (!codeVerifier || !safeEq(expectedChallenge, rec.code_challenge)) {
          writeJson(res, 400, { error: "invalid_grant", error_description: "PKCE code_verifier verification failed" });
          return true;
        }

        const accessToken = `gmh_at_${crypto.randomBytes(32).toString("base64url")}`;
        const refreshToken = `gmh_rt_${crypto.randomBytes(32).toString("base64url")}`;
        const accessHash = sha256Hex(accessToken);
        const refreshHash = sha256Hex(refreshToken);
        const now = Date.now();
        state.tokens[accessHash] = {
          accessHash,
          refreshHash,
          client_id: rec.client_id,
          client_name: rec.client_name,
          scope: rec.scope || "mcp:tools",
          resource: rec.resource,
          createdAt: new Date(now).toISOString(),
          expiresAt: now + accessTtlSec * 1000,
          refreshExpiresAt: now + refreshTtlSec * 1000,
          lastUsedAt: null
        };
        saveState();
        onAudit("oauth_token_issued", { client_id: rec.client_id, grantType: "authorization_code" });
        writeJson(res, 200, {
          access_token: accessToken,
          token_type: "Bearer",
          expires_in: accessTtlSec,
          refresh_token: refreshToken,
          scope: rec.scope || "mcp:tools"
        });
        return true;
      }

      if (grantType === "refresh_token") {
        const refreshToken = params.get("refresh_token") || "";
        const clientId = params.get("client_id") || "";
        if (!refreshToken) {
          writeJson(res, 400, { error: "invalid_request", error_description: "Missing refresh_token" });
          return true;
        }
        const rHash = sha256Hex(refreshToken);
        const matchingEntries = Object.entries(state.tokens).filter(([, v]) => v.refreshHash === rHash);
        const existingEntry = matchingEntries.find(([, v]) => !v.superseded) || matchingEntries[0];
        if (!existingEntry) {
          writeJson(res, 400, { error: "invalid_grant", error_description: "Unknown or revoked refresh_token" });
          return true;
        }
        const [oldAccessHash, oldRec] = existingEntry;
        const now = Date.now();
        if (oldRec.refreshExpiresAt <= now) {
          delete state.tokens[oldAccessHash];
          saveState();
          writeJson(res, 400, { error: "invalid_grant", error_description: "Expired refresh_token" });
          return true;
        }
        if (clientId && oldRec.client_id !== clientId) {
          writeJson(res, 400, { error: "invalid_grant", error_description: "client_id mismatch" });
          return true;
        }

        // Non-rotating refresh token + 5-min grace window on superseded access token to prevent concurrent cloud worker 401 races
        const rotateRefresh = Boolean(cfg?.oauthRotateRefreshTokens);
        const newAccessToken = `gmh_at_${crypto.randomBytes(32).toString("base64url")}`;
        const newAccessHash = sha256Hex(newAccessToken);
        const nextRefreshToken = rotateRefresh ? `gmh_rt_${crypto.randomBytes(32).toString("base64url")}` : refreshToken;
        const nextRefreshHash = rotateRefresh ? sha256Hex(nextRefreshToken) : rHash;

        if (rotateRefresh) {
          delete state.tokens[oldAccessHash];
        } else {
          oldRec.superseded = true;
          oldRec.expiresAt = Math.min(oldRec.expiresAt, now + 5 * 60 * 1000);
        }
        // Prune expired tokens & cap total tokens to prevent unbounded growth on repeated refreshes
        for (const [h, rec] of Object.entries(state.tokens)) {
          if (!rec || (rec.expiresAt <= now && rec.refreshExpiresAt <= now)) {
            delete state.tokens[h];
          }
        }
        const tokenKeys = Object.keys(state.tokens);
        if (tokenKeys.length >= 200) {
          const removable = tokenKeys
            .filter((h) => state.tokens[h]?.superseded)
            .sort((a, b) => (state.tokens[a]?.expiresAt || 0) - (state.tokens[b]?.expiresAt || 0));
          for (const h of removable.slice(0, Math.max(1, tokenKeys.length - 180))) {
            delete state.tokens[h];
          }
        }
        state.tokens[newAccessHash] = {
          ...oldRec,
          superseded: false,
          accessHash: newAccessHash,
          refreshHash: nextRefreshHash,
          expiresAt: now + accessTtlSec * 1000,
          refreshExpiresAt: now + refreshTtlSec * 1000
        };
        saveState();
        onAudit("oauth_token_refreshed", { client_id: oldRec.client_id, rotateRefresh });
        writeJson(res, 200, {
          access_token: newAccessToken,
          token_type: "Bearer",
          expires_in: accessTtlSec,
          refresh_token: nextRefreshToken,
          scope: oldRec.scope || "mcp:tools"
        });
        return true;
      }

      writeJson(res, 400, { error: "unsupported_grant_type" });
      return true;
    }

    return false;
  }

  return {
    statePath,
    getPin: () => currentPin,
    rotatePin,
    verifyBearerToken,
    revokeAllTokens,
    revokeTokenByHash,
    getStatus,
    sendWwwAuthenticate401,
    handleOAuthHttp
  };
}
