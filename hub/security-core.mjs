import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const IS_WIN = process.platform === "win32";
const IS_MAC = process.platform === "darwin";
const CASE_INSENSITIVE = IS_WIN || IS_MAC;

// ---- Secret Shield: output & audit sanitizer (100% original regex ruleset) ----

const PLACEHOLDER_RE = /^(?:REPLACE_WITH_|YOUR_|EXAMPLE|DUMMY|TEST_|CHANGEME|PLACEHOLDER|REDACTED|xxxxxx|000000)/i;

const UPPER_ENV_NAME_RE = /^[A-Z][A-Z0-9_]{2,}$/;
const PLAIN_IDENTIFIER_RE = /^[A-Za-z_$][A-Za-z0-9_$]*$/;

function looksLikeRealSecretLiteral(val) {
  if (!val || val.length < 12) return false;
  if (PLACEHOLDER_RE.test(val) || val.includes("[REDACTED:")) return false;
  if (UPPER_ENV_NAME_RE.test(val)) return false;
  if (/[()[\]{}\s]/.test(val)) return false;
  // Require either a digit or high-entropy mixed/symbol content so normal English/camelCase words are never mangled
  if (PLAIN_IDENTIFIER_RE.test(val) && !/\d/.test(val) && val.length < 28) return false;
  return true;
}

const HUB_SECRET_PATH_HINT_RE = /\/mcp-/i;
const BEARER_HINT_RE = /bearer\s/i;

const SECRET_RULES = [
  {
    type: "pem_private_key",
    guard: (s) => s.includes("PRIVATE KEY"),
    re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{10,16384}?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replace: () => "[REDACTED:pem_private_key]"
  },
  {
    type: "anthropic_key",
    guard: (s) => s.includes("sk-ant-"),
    re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
    replace: () => "[REDACTED:anthropic_key]"
  },
  {
    type: "openai_key",
    guard: (s) => s.includes("sk-"),
    re: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{24,}\b/g,
    replace: () => "[REDACTED:openai_key]"
  },
  {
    type: "google_api_key",
    guard: (s) => s.includes("AIza"),
    re: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    replace: () => "[REDACTED:google_api_key]"
  },
  {
    type: "github_token",
    guard: (s) => s.includes("gh") && (s.includes("github_pat_") || s.includes("ghp_") || s.includes("gho_") || s.includes("ghu_") || s.includes("ghs_") || s.includes("ghr_")),
    re: /\b(?:gh[pousr]_[A-Za-z0-9_]{30,}|github_pat_[A-Za-z0-9_]{30,})\b/g,
    replace: () => "[REDACTED:github_token]"
  },
  {
    type: "npm_token",
    guard: (s) => s.includes("npm_"),
    re: /\bnpm_[A-Za-z0-9]{20,}\b/g,
    replace: () => "[REDACTED:npm_token]"
  },
  {
    type: "hub_oauth_token",
    guard: (s) => s.includes("gmh_"),
    re: /\bgmh_(?:at|rt)_[A-Za-z0-9_-]{24,}\b/g,
    replace: () => "[REDACTED:hub_oauth_token]"
  },
  {
    type: "hub_secret_path",
    guard: (s) => HUB_SECRET_PATH_HINT_RE.test(s),
    re: /\/mcp-(?:[a-z0-9_-]{1,24}-)?[0-9a-f]{24,}\b/gi,
    replace: () => "/mcp-[REDACTED:secret_path]"
  },
  {
    type: "aws_access_key",
    guard: (s) => s.includes("AKIA") || s.includes("ASIA"),
    re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    replace: () => "[REDACTED:aws_access_key]"
  },
  {
    type: "stripe_key",
    guard: (s) => s.includes("sk_live_") || s.includes("sk_test_") || s.includes("rk_live_") || s.includes("rk_test_"),
    re: /\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}\b/g,
    replace: () => "[REDACTED:stripe_key]"
  },
  {
    type: "slack_token",
    guard: (s) => s.includes("xox"),
    re: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g,
    replace: () => "[REDACTED:slack_token]"
  },
  {
    type: "jwt_token",
    guard: (s) => s.includes("eyJ"),
    re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    replace: () => "[REDACTED:jwt_token]"
  },
  {
    type: "bearer_token",
    guard: (s) => BEARER_HINT_RE.test(s),
    re: /(\bBearer\s+)([A-Za-z0-9._~+/-]{20,}=*)/gi,
    replace: (_m, prefix, val) => (PLACEHOLDER_RE.test(val) ? `${prefix}${val}` : `${prefix}[REDACTED:bearer_token]`)
  },
  {
    type: "url_password",
    guard: (s) => s.includes("://") && s.includes("@"),
    re: /((?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s/@]{1,64}:)([^@\s/]{4,128})(@)/gi,
    replace: (_m, p1, secret, p3) => (PLACEHOLDER_RE.test(secret) ? `${p1}${secret}${p3}` : `${p1}[REDACTED:url_password]${p3}`)
  },
  {
    type: "kv_quoted_secret",
    guard: (s) => (s.includes("=") || s.includes(":")) && (s.includes('"') || s.includes("'")),
    re: /((?:^|[\s"'`,{])(?:[A-Z0-9_]*(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|REFRESH_TOKEN|AUTH_TOKEN|PRIVATE_KEY|CLIENT_SECRET|BEARER_TOKEN|PASSWORD|PASSWD)|bearerToken|secretPath|geminiApiKey|visionGeminiApiKey|geminiCliApiKey)["']?\s*[:=]\s*)(["'])([^\s"'()[\]{}]{12,})(\2)/gim,
    replace: (_m, prefix, quote, val) => {
      if (!looksLikeRealSecretLiteral(val)) return `${prefix}${quote}${val}${quote}`;
      return `${prefix}${quote}[REDACTED:secret_value]${quote}`;
    }
  },
  {
    type: "env_line_secret",
    guard: (s) => s.includes("="),
    re: /^([ \t]*(?:export[ \t]+)?[A-Z][A-Z0-9_]*(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|REFRESH_TOKEN|AUTH_TOKEN|PRIVATE_KEY|CLIENT_SECRET|BEARER_TOKEN|PASSWORD|PASSWD)[ \t]*=[ \t]*)([^\s"'#;,()[\]{}]{12,})([ \t]*(?:#.*)?)$/gm,
    replace: (_m, prefix, val, suffix) => {
      // Skip code expressions like os.environ.get / process.env.KEY / plain identifiers
      if (val.includes(".") || !looksLikeRealSecretLiteral(val)) return `${prefix}${val}${suffix}`;
      return `${prefix}[REDACTED:secret_value]${suffix}`;
    }
  },
  {
    type: "yaml_unquoted_secret",
    guard: (s) => s.includes(":"),
    re: /^([ \t]*(?:-[ \t]+)?(?:[a-z0-9_.-]*(?:api[_-]?key|secret[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret|bearer[_-]?token|password|passwd)|secret|token)[ \t]*:[ \t]+)([^\s"'#;,()[\]{}]{8,})([ \t]*(?:#.*)?)$/gim,
    replace: (_m, prefix, val, suffix) => {
      if (val.includes(".") || val.includes("/") || val.startsWith("${") || !looksLikeRealSecretLiteral(val)) {
        return `${prefix}${val}${suffix}`;
      }
      return `${prefix}[REDACTED:secret_value]${suffix}`;
    }
  }
];

export function redactSecrets(input, { enabled = true } = {}) {
  const str = typeof input === "string" ? input : String(input ?? "");
  if (!enabled || !str) return { text: str, redactedCount: 0, types: [] };

  let out = str;
  let redactedCount = 0;
  let hitTypes = null;

  for (const rule of SECRET_RULES) {
    if (rule.guard && !rule.guard(out)) continue;
    rule.re.lastIndex = 0;
    out = out.replace(rule.re, (...args) => {
      const fullMatch = args[0];
      const replaced = rule.replace(...args);
      if (replaced !== fullMatch) {
        redactedCount += 1;
        if (!hitTypes) hitTypes = new Set();
        hitTypes.add(rule.type);
      }
      return replaced;
    });
  }

  return { text: out, redactedCount, types: hitTypes ? [...hitTypes] : [] };
}

export function redactDeep(value, { enabled = true, maxDepth = 8 } = {}, depth = 0) {
  if (!enabled || value === null || value === undefined) {
    return { value, redactedCount: 0, types: [] };
  }
  if (typeof value === "string") {
    const r = redactSecrets(value, { enabled });
    return { value: r.text, redactedCount: r.redactedCount, types: r.types };
  }
  if (depth > maxDepth) {
    // Never bypass secret redaction on deep nesting: redact serialized representation safely
    if (typeof value === "object") {
      try {
        const serialized = JSON.stringify(value);
        if (typeof serialized === "string") {
          const r = redactSecrets(serialized, { enabled });
          if (r.redactedCount > 0) {
            try {
              return { value: JSON.parse(r.text), redactedCount: r.redactedCount, types: r.types };
            } catch {
              return { value: r.text, redactedCount: r.redactedCount, types: r.types };
            }
          }
        }
      } catch {
        return { value: "[REDACTED:unserializable_deep_object]", redactedCount: 1, types: ["deep_object"] };
      }
    }
    return { value, redactedCount: 0, types: [] };
  }
  if (Array.isArray(value)) {
    let count = 0;
    const types = new Set();
    const arr = value.map((item) => {
      const r = redactDeep(item, { enabled, maxDepth }, depth + 1);
      count += r.redactedCount;
      for (const t of r.types) types.add(t);
      return r.value;
    });
    return { value: arr, redactedCount: count, types: [...types] };
  }
  if (typeof value === "object") {
    let count = 0;
    const types = new Set();
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      // Never corrupt base64 binary payloads (e.g. MCP image content blocks)
      if (k === "data" && typeof v === "string" && value.type === "image") {
        out[k] = v;
        continue;
      }
      const r = redactDeep(v, { enabled, maxDepth }, depth + 1);
      count += r.redactedCount;
      for (const t of r.types) types.add(t);
      out[k] = r.value;
    }
    return { value: out, redactedCount: count, types: [...types] };
  }
  return { value, redactedCount: 0, types: [] };
}

export function redactMcpToolResult(result, { enabled = true } = {}) {
  if (!enabled || !result || typeof result !== "object") {
    return { result, redactedCount: 0, types: [] };
  }
  let redactedCount = 0;
  const types = new Set();
  const next = { ...result };

  if (Array.isArray(result.content)) {
    next.content = result.content.map((item) => {
      if (item && item.type === "text" && typeof item.text === "string") {
        const r = redactSecrets(item.text, { enabled: true });
        redactedCount += r.redactedCount;
        for (const t of r.types) types.add(t);
        return r.redactedCount > 0 ? { ...item, text: r.text } : item;
      }
      return item;
    });
  }
  if (result.structuredContent && typeof result.structuredContent === "object") {
    const r = redactDeep(result.structuredContent, { enabled: true });
    redactedCount += r.redactedCount;
    for (const t of r.types) types.add(t);
    next.structuredContent = r.value;
  }

  return { result: next, redactedCount, types: [...types] };
}

// ---- Sensitive Path Guard & Dangling Symlink Traversal Check ----

function normPathForCompare(p) {
  const resolved = path.resolve(String(p || ""));
  let end = resolved.length;
  while (end > 0 && (resolved[end - 1] === "/" || resolved[end - 1] === "\\")) end--;
  const cleaned = end > 0 ? resolved.slice(0, end) : resolved;
  return CASE_INSENSITIVE ? cleaned.toLowerCase() : cleaned;
}

function isSameOrChildPath(candidate, base) {
  const c = normPathForCompare(candidate);
  const b = normPathForCompare(base);
  if (c === b) return true;
  const sep = b.endsWith(path.sep) ? "" : path.sep;
  return c.startsWith(b + sep);
}

export function buildSensitivePathRules({ userHome = os.homedir(), dataDir = "", extraBlocked = [] } = {}) {
  const dirs = [];
  const files = [];

  if (userHome) {
    const homeDirs = [
      [".ssh"],
      [".gnupg"],
      [".aws"],
      [".kube"],
      [".config", "gh"],
      [".config", "gcloud"],
      [".config", "op"],
      [".cloudflared"],
      [".local", "share", "keyrings"],
      ["Library", "Keychains"],
      ["AppData", "Roaming", "Microsoft", "Credentials"],
      ["AppData", "Local", "Microsoft", "Credentials"],
      ["AppData", "Roaming", "Microsoft", "Vault"]
    ];
    for (const segs of homeDirs) dirs.push(path.join(userHome, ...segs));

    const homeFiles = [
      [".npmrc"],
      [".netrc"],
      [".pypirc"],
      [".git-credentials"],
      [".docker", "config.json"],
      [".codex", "auth.json"],
      [".gemini", "oauth_creds.json"],
      [".claude", ".credentials.json"]
    ];
    for (const segs of homeFiles) files.push(path.join(userHome, ...segs));
  }

  if (dataDir) {
    files.push(path.join(dataDir, "config.json"));
    files.push(path.join(dataDir, "config.json.tmp"));
    files.push(path.join(dataDir, "oauth-state.json"));
    files.push(path.join(dataDir, "oauth-state.json.tmp"));
    files.push(path.join(dataDir, "tunnel-config.yml"));
    files.push(path.join(dataDir, "current-public-url.txt"));
    files.push(path.join(dataDir, "client-urls.txt"));
    files.push(path.join(dataDir, "client-sync-state.json"));
  }

  for (const raw of extraBlocked || []) {
    if (typeof raw !== "string" || !raw.trim()) continue;
    const resolved = path.resolve(raw.trim());
    let isFile = false;
    try {
      if (fs.existsSync(resolved)) isFile = fs.statSync(resolved).isFile();
      else isFile = Boolean(path.extname(resolved));
    } catch {
      isFile = Boolean(path.extname(resolved));
    }
    if (isFile) files.push(resolved);
    else dirs.push(resolved);
  }

  return { dirs, files };
}

const BROWSER_CREDENTIAL_RE = /(?:[\\/](?:chrome|chromium|edge|brave|arc|opera|vivaldi)[^\\/]*[\\/]user data[\\/].*(?:login data|cookies|local state|web data|network[\\/]cookies)|[\\/]firefox[\\/]profiles[\\/][^\\/]+[\\/](?:logins\.json|key4\.db|cookies\.sqlite))$/i;

export function checkSensitivePath(targetPath, { userHome = os.homedir(), dataDir = "", blockedPaths = [], allowedSensitivePaths = [] } = {}) {
  const resolved = path.resolve(String(targetPath || ""));
  for (const allow of allowedSensitivePaths || []) {
    if (allow && isSameOrChildPath(resolved, allow)) return { blocked: false, reason: null };
  }

  const { dirs, files } = buildSensitivePathRules({ userHome, dataDir, extraBlocked: blockedPaths });
  for (const d of dirs) {
    if (isSameOrChildPath(resolved, d)) {
      return { blocked: true, reason: `Sensitive credential directory blocked: "${d}"` };
    }
  }
  for (const f of files) {
    const normRes = normPathForCompare(resolved);
    const normFile = normPathForCompare(f);
    if (normRes === normFile) {
      return { blocked: true, reason: `Sensitive credential file blocked: "${f}"` };
    }
    if (normRes.startsWith(`${normFile}.`) || normRes.startsWith(`${normFile}~`)) {
      return { blocked: true, reason: `Sensitive credential file blocked (sidecar): "${f}"` };
    }
  }
  if (BROWSER_CREDENTIAL_RE.test(resolved)) {
    return { blocked: true, reason: "Browser credential/cookie store access is blocked by Sensitive Path Guard." };
  }
  return { blocked: false, reason: null };
}

export function resolvePathWithSecurity(targetPath, {
  allowAllPaths = false,
  allowedRoots = [],
  sensitivePathGuard = true,
  userHome = os.homedir(),
  dataDir = "",
  blockedPaths = [],
  allowedSensitivePaths = []
} = {}) {
  if (!targetPath || typeof targetPath !== "string") {
    throw new Error("Path is required.");
  }
  const rawTrimmed = targetPath.trim();
  if (IS_WIN && (/^\\\\[?.]\\/.test(rawTrimmed) || /^\/\/[?.]\//.test(rawTrimmed))) {
    throw new Error("Access denied (SensitivePathGuard): Windows extended-length or device namespace paths (\\\\?\\, \\\\.\\) are blocked.");
  }
  const resolved = path.resolve(rawTrimmed);
  if (IS_WIN && (/^\\\\[?.]\\/.test(resolved) || resolved.slice(2).includes(":"))) {
    throw new Error("Access denied (SensitivePathGuard): Windows device paths or NTFS Alternate Data Streams (:) are blocked.");
  }

  const normalizedRoots = [...new Set((allowedRoots || []).flatMap((p) => {
    const abs = normPathForCompare(p);
    const out = [abs];
    const resolvedRoot = path.resolve(p);
    try {
      const real = normPathForCompare(fs.realpathSync(resolvedRoot));
      if (!out.includes(real)) out.push(real);
    } catch {}
    if (IS_WIN && typeof fs.realpathSync?.native === "function") {
      try {
        const nativeReal = normPathForCompare(fs.realpathSync.native(resolvedRoot));
        if (!out.includes(nativeReal)) out.push(nativeReal);
      } catch {}
    }
    return out;
  }))];

  const isAllowedRoot = (candidate) => {
    const c = normPathForCompare(candidate);
    return normalizedRoots.some((root) => c === root || c.startsWith(root.endsWith(path.sep) ? root : root + path.sep));
  };

  const assertNotSensitive = (candidate) => {
    if (!sensitivePathGuard) return;
    const hit = checkSensitivePath(candidate, { userHome, dataDir, blockedPaths, allowedSensitivePaths });
    if (hit.blocked) {
      throw new Error(`Access denied (SensitivePathGuard): ${hit.reason}`);
    }
  };

  if (!allowAllPaths && !isAllowedRoot(resolved)) {
    throw new Error(`Access denied: "${resolved}" outside allowedRoots`);
  }
  assertNotSensitive(resolved);

  // Inspect every existing prefix + dangling symlinks to prevent symlink escape
  const parsed = path.parse(resolved);
  const rel = resolved.slice(parsed.root.length);
  const parts = rel.split(/[\\/]+/).filter(Boolean);
  let cur = parsed.root;
  for (let i = 0; i < parts.length; i++) {
    cur = path.join(cur, parts[i]);
    let lst;
    try {
      lst = fs.lstatSync(cur);
    } catch {
      // Segment does not exist yet (e.g. new file/dir to be created)
      break;
    }
    if (lst.isSymbolicLink()) {
      let target;
      try {
        target = fs.realpathSync(cur);
      } catch {
        // Dangling symlink: resolve link target statically and verify both root + sensitive guard
        try {
          const rawLink = fs.readlinkSync(cur);
          target = path.resolve(path.dirname(cur), rawLink);
        } catch {
          throw new Error(`Access denied: unreadable dangling symlink at "${cur}"`);
        }
      }
      const tail = parts.slice(i + 1);
      const effective = tail.length ? path.join(target, ...tail) : target;
      if (!allowAllPaths && !isAllowedRoot(effective)) {
        throw new Error(`Access denied: "${resolved}" resolves via symlink outside allowedRoots (${effective})`);
      }
      assertNotSensitive(effective);
    } else if (IS_WIN && typeof fs.realpathSync?.native === "function") {
      // Canonicalize Windows 8.3 short names (e.g. ADMINI~1 -> Administrator) so short paths cannot bypass guards
      try {
        const nativeCur = fs.realpathSync.native(cur);
        const tail = parts.slice(i + 1);
        const effective = tail.length ? path.join(nativeCur, ...tail) : nativeCur;
        if (!allowAllPaths && !isAllowedRoot(effective)) {
          throw new Error(`Access denied: "${resolved}" resolves outside allowedRoots (${effective})`);
        }
        assertNotSensitive(effective);
      } catch (e) {
        if (String(e?.message || "").startsWith("Access denied")) throw e;
      }
    }
  }

  return resolved;
}

// ---- Runtime Kill-Switch Policy Evaluator (exact 53 registered tool names) ----

const ALWAYS_WRITE_TOOLS = new Set([
  "write_file",
  "edit_file",
  "batch_edit",
  "git_action",
  "cocos_build",
  "cancel_task",
  "desktop_bring_to_front",
  "desktop_click",
  "desktop_drag",
  "desktop_type_text",
  "desktop_hotkey",
  "desktop_scroll",
  "desktop_run_steps"
]);

const ALWAYS_SHELL_TOOLS = new Set([
  "run_shell",
  "run_script",
  "run_checks",
  "dispatch_antigravity",
  "dispatch_gemini_cli",
  "cocos_build",
  "project_diagnostics",
  "git_action",
  "desktop_run_steps"
]);

const MUTATING_FS_ACTIONS = new Set(["mkdir", "move", "copy", "delete", "restore_backup", "restore_checkpoint"]);
const MUTATING_MCP_HUB_ACTIONS = new Set(["call", "reconnect"]);
const SPAWNING_MCP_HUB_ACTIONS = new Set(["call", "search", "reconnect"]);
const MUTATING_TERMINAL_ACTIONS = new Set(["start", "send", "close"]);
const MUTATING_MEMORY_ACTIONS = new Set(["append", "replace_section", "write"]);
const MUTATING_DESKTOP_WINDOW_ACTIONS = new Set([
  "launch_app", "kill_app", "bring_to_front", "set_window_frame", "invoke_menu",
  "clipboard_write", "set_config", "set_value", "move_cursor", "zoom", "page",
  "start_recording", "stop_recording", "replay_trajectory", "run_steps", "run_script"
]);
const SHELL_DESKTOP_WINDOW_ACTIONS = new Set(["launch_app", "kill_app", "run_script", "run_steps"]);
const MUTATING_BROWSER_CUA_ACTIONS = new Set([
  "navigate", "click", "type", "select", "dialog", "set_input_files", "download", "pointer", "prepare", "motion_policy"
]);
const MUTATING_DEVTOOLS_ACTIONS = new Set([
  "click", "fill", "fill_form", "type_text", "press_key", "drag", "hover",
  "upload_file", "handle_dialog", "navigate_page", "new_page", "close_page", "select_page",
  "evaluate_script", "resize_page", "emulate", "set_logpoints",
  "take_heapsnapshot", "screencast_start", "screencast_stop",
  "performance_start_trace", "performance_stop_trace"
]);
const MUTATING_MANAGE_PROCESS_ACTIONS = new Set(["start_detached", "stop_pid", "safe_cleanup"]);
const CLICK_CAPABLE_VISION_TOOLS = new Set(["desktop_ocr_find", "desktop_find_image", "vision_inspect"]);

const PROFILE_RANK = { readonly: 0, standard: 1, power: 2 };

export function mergeSecurityProfile(globalProfile, overrideProfile) {
  const norm = (p) => {
    if (p === undefined || p === null || String(p).trim() === "") return "power";
    const s = String(p).trim().toLowerCase();
    // Fail-closed on typo/unknown non-empty profile names
    return Object.prototype.hasOwnProperty.call(PROFILE_RANK, s) ? s : "readonly";
  };
  const g = norm(globalProfile);
  if (overrideProfile === undefined || overrideProfile === null || String(overrideProfile).trim() === "") return g;
  const o = norm(overrideProfile);
  return PROFILE_RANK[o] < PROFILE_RANK[g] ? o : g;
}

export function isLoopbackHttpUrl(rawUrl) {
  try {
    const u = new URL(String(rawUrl || "").trim());
    if (u.protocol !== "http:" && u.protocol !== "https:") return false;
    const host = u.hostname.toLowerCase();
    return host === "127.0.0.1" || host === "localhost" || host === "::1" || host === "[::1]";
  } catch {
    return false;
  }
}

export function validateToolPathArgs(args, keys, resolvePathSafe) {
  if (!args || typeof args !== "object" || typeof resolvePathSafe !== "function") return;
  for (const key of keys) {
    const val = args[key];
    if (typeof val === "string" && val.trim()) {
      resolvePathSafe(val);
    } else if (Array.isArray(val)) {
      for (const item of val) {
        if (typeof item === "string" && item.trim()) {
          resolvePathSafe(item);
        }
      }
    }
  }
}

export function evaluateToolPolicy(toolName, args = {}, policy = {}) {
  const name = String(toolName || "");
  const action = String(args?.action || "").toLowerCase();
  const profileRaw = policy.securityProfile === undefined || policy.securityProfile === null || String(policy.securityProfile).trim() === ""
    ? "power"
    : String(policy.securityProfile).trim().toLowerCase();
  const effectiveProfile = policy.readOnlyMode
    ? "readonly"
    : (Object.prototype.hasOwnProperty.call(PROFILE_RANK, profileRaw) ? profileRaw : "readonly");

  const isWriteOrMutation =
    ALWAYS_WRITE_TOOLS.has(name) ||
    (name === "manage_process" && MUTATING_MANAGE_PROCESS_ACTIONS.has(action)) ||
    (name === "dispatch_agent" && action === "run") ||
    (CLICK_CAPABLE_VISION_TOOLS.has(name) && args?.click === true) ||
    (name === "wait_task" && args?.sendInput !== undefined && args?.sendInput !== "") ||
    (name === "fs_manage" && MUTATING_FS_ACTIONS.has(action)) ||
    (name === "local_memory" && MUTATING_MEMORY_ACTIONS.has(action)) ||
    (name === "desktop_window_control" && MUTATING_DESKTOP_WINDOW_ACTIONS.has(action)) ||
    (name === "desktop_clipboard" && (action === "write" || args?.text !== undefined || args?.image_path || args?.file_path)) ||
    (name === "browser_cua" && MUTATING_BROWSER_CUA_ACTIONS.has(action)) ||
    (name === "browser_devtools" && (MUTATING_DEVTOOLS_ACTIONS.has(action) || Boolean(args?.reconnect) || Boolean(args?.browserUrl))) ||
    (name === "mcp_hub" && SPAWNING_MCP_HUB_ACTIONS.has(action)) ||
    (name === "terminal_session" && MUTATING_TERMINAL_ACTIONS.has(action)) ||
    name.startsWith("mcp_ext_");

  if (policy.pauseWrites && (isWriteOrMutation || ALWAYS_SHELL_TOOLS.has(name))) {
    return { allowed: false, reason: `Blocked by policy [423 Locked]: Writes and executions are currently paused (${name}).` };
  }

  if (effectiveProfile === "standard") {
    const STANDARD_BLOCKED_SHELL = new Set([
      "run_shell",
      "run_script",
      "run_checks",
      "project_diagnostics",
      "cocos_build",
      "dispatch_antigravity",
      "dispatch_gemini_cli",
      "desktop_run_steps"
    ]);
    if (STANDARD_BLOCKED_SHELL.has(name)) {
      return { allowed: false, reason: `Blocked by policy (securityProfile=standard): arbitrary shell/agent execution (${name}) requires securityProfile=power.` };
    }
    if (name === "batch_edit" && (args?.verify || args?.verifyCommand)) {
      return { allowed: false, reason: "Blocked by policy (securityProfile=standard): batch_edit(verify) executes shell commands and requires securityProfile=power." };
    }
    if (name === "dispatch_agent" && action === "run") {
      return { allowed: false, reason: "Blocked by policy (securityProfile=standard): dispatch_agent(run) requires securityProfile=power." };
    }
    if (name === "wait_task" && args?.sendInput !== undefined && args?.sendInput !== "") {
      return { allowed: false, reason: "Blocked by policy (securityProfile=standard): wait_task(sendInput) requires securityProfile=power." };
    }
    if (name === "manage_process" && MUTATING_MANAGE_PROCESS_ACTIONS.has(action)) {
      return { allowed: false, reason: `Blocked by policy (securityProfile=standard): manage_process(${action}) requires securityProfile=power.` };
    }
    if (name === "desktop_window_control" && SHELL_DESKTOP_WINDOW_ACTIONS.has(action)) {
      return { allowed: false, reason: `Blocked by policy (securityProfile=standard): desktop_window_control(${action}) requires securityProfile=power.` };
    }
    if ((name === "mcp_hub" && SPAWNING_MCP_HUB_ACTIONS.has(action)) || name.startsWith("mcp_ext_")) {
      return { allowed: false, reason: `Blocked by policy (securityProfile=standard): external stdio MCP execution (${name}) requires securityProfile=power.` };
    }
    if (name === "terminal_session" && MUTATING_TERMINAL_ACTIONS.has(action)) {
      return { allowed: false, reason: `Blocked by policy (securityProfile=standard): terminal_session(${action}) requires securityProfile=power.` };
    }
  }

  if (policy.disableShell) {
    if (ALWAYS_SHELL_TOOLS.has(name)) {
      return { allowed: false, reason: `Blocked by policy: shell/execution tools are currently disabled (${name}). Re-enable in Admin Console or config.json.` };
    }
    if (name === "dispatch_agent" && action === "run") {
      return { allowed: false, reason: "Blocked by policy: agent dispatch execution is disabled while disableShell=true." };
    }
    if (name === "batch_edit" && (args?.verify || args?.verifyCommand)) {
      return { allowed: false, reason: "Blocked by policy: batch_edit(verify) executes shell commands and is disabled while disableShell=true." };
    }
    if (name === "desktop_window_control" && SHELL_DESKTOP_WINDOW_ACTIONS.has(action)) {
      return { allowed: false, reason: `Blocked by policy: desktop_window_control(${action}) is disabled while disableShell=true.` };
    }
    if (name === "manage_process" && MUTATING_MANAGE_PROCESS_ACTIONS.has(action)) {
      return { allowed: false, reason: `Blocked by policy: manage_process(${action}) is disabled while disableShell=true.` };
    }
    if (name === "wait_task" && args?.sendInput !== undefined && args?.sendInput !== "") {
      return { allowed: false, reason: "Blocked by policy: wait_task(sendInput) is disabled while disableShell=true." };
    }
    if ((name === "mcp_hub" && SPAWNING_MCP_HUB_ACTIONS.has(action)) || name.startsWith("mcp_ext_")) {
      return { allowed: false, reason: `Blocked by policy: external stdio MCP execution (${name}) is disabled while disableShell=true.` };
    }
    if (name === "terminal_session" && MUTATING_TERMINAL_ACTIONS.has(action)) {
      return { allowed: false, reason: `Blocked by policy: terminal_session(${action}) is disabled while disableShell=true.` };
    }
  }

  if (effectiveProfile === "readonly") {
    if (ALWAYS_WRITE_TOOLS.has(name)) {
      return { allowed: false, reason: `Blocked by policy: Read-Only Mode is active (${name}).` };
    }
    if (ALWAYS_SHELL_TOOLS.has(name)) {
      return { allowed: false, reason: `Blocked by policy: Read-Only Mode blocks execution tool (${name}).` };
    }
    if (name === "manage_process" && MUTATING_MANAGE_PROCESS_ACTIONS.has(action)) {
      return { allowed: false, reason: `Blocked by policy: Read-Only Mode blocks manage_process(${action}).` };
    }
    if (name === "dispatch_agent" && action === "run") {
      return { allowed: false, reason: "Blocked by policy: Read-Only Mode blocks dispatch_agent(run)." };
    }
    if (CLICK_CAPABLE_VISION_TOOLS.has(name) && args?.click === true) {
      return { allowed: false, reason: `Blocked by policy: Read-Only Mode blocks ${name}(click=true).` };
    }
    if (name === "wait_task" && args?.sendInput !== undefined && args?.sendInput !== "") {
      return { allowed: false, reason: "Blocked by policy: Read-Only Mode blocks wait_task(sendInput)." };
    }
    if (name === "fs_manage" && MUTATING_FS_ACTIONS.has(action)) {
      return { allowed: false, reason: `Blocked by policy: Read-Only Mode blocks fs_manage(${action}).` };
    }
    if (name === "local_memory" && MUTATING_MEMORY_ACTIONS.has(action)) {
      return { allowed: false, reason: `Blocked by policy: Read-Only Mode blocks local_memory(${action}).` };
    }
    if (name === "desktop_window_control" && MUTATING_DESKTOP_WINDOW_ACTIONS.has(action)) {
      return { allowed: false, reason: `Blocked by policy: Read-Only Mode blocks desktop_window_control(${action}).` };
    }
    if (name === "desktop_clipboard" && (action === "write" || args?.text !== undefined || args?.image_path || args?.file_path)) {
      return { allowed: false, reason: "Blocked by policy: Read-Only Mode blocks desktop_clipboard write." };
    }
    if (name === "browser_cua" && MUTATING_BROWSER_CUA_ACTIONS.has(action)) {
      return { allowed: false, reason: `Blocked by policy: Read-Only Mode blocks browser_cua(${action}).` };
    }
    if (name === "browser_devtools" && (MUTATING_DEVTOOLS_ACTIONS.has(action) || Boolean(args?.reconnect) || Boolean(args?.browserUrl))) {
      return { allowed: false, reason: `Blocked by policy: Read-Only Mode blocks browser_devtools(${action || "reconnect"}).` };
    }
    if ((name === "mcp_hub" && SPAWNING_MCP_HUB_ACTIONS.has(action)) || name.startsWith("mcp_ext_")) {
      return { allowed: false, reason: `Blocked by policy: Read-Only Mode blocks external MCP tool execution (${name}).` };
    }
    if (name === "terminal_session" && MUTATING_TERMINAL_ACTIONS.has(action)) {
      return { allowed: false, reason: `Blocked by policy: Read-Only Mode blocks terminal_session(${action}).` };
    }
  }

  return { allowed: true, reason: null };
}

// ---- Structured JSONL Audit Logger (with Secret Shield + auto-rotation) ----

export function createAuditLogger({ dataDir, maxBytes = 5 * 1024 * 1024, flushIntervalMs = 25, getSecretShieldEnabled = () => true } = {}) {
  const jsonlPath = path.join(dataDir, "audit.jsonl");
  const legacyLogPath = path.join(dataDir, "audit.log");
  fs.mkdirSync(dataDir, { recursive: true });

  let jsonlBytes = -1;
  let legacyBytes = -1;
  let pendingJsonl = [];
  let pendingLegacy = [];
  let pendingBytes = 0;
  let flushTimer = null;
  let writeChain = Promise.resolve();
  const MAX_BATCH_BYTES = 64 * 1024;

  function initSizeSync(filePath) {
    try {
      return fs.statSync(filePath).size;
    } catch {
      return 0;
    }
  }

  function rotateSync(filePath) {
    try {
      const bak = `${filePath}.1`;
      try { fs.rmSync(bak, { force: true }); } catch {}
      fs.renameSync(filePath, bak);
    } catch {}
  }

  async function rotateAsync(filePath) {
    try {
      const bak = `${filePath}.1`;
      await fs.promises.rm(bak, { force: true }).catch(() => {});
      await fs.promises.rename(filePath, bak);
    } catch {}
  }

  function drainPending() {
    if (flushTimer) {
      clearTimeout(flushTimer);
      flushTimer = null;
    }
    if (pendingJsonl.length === 0 && pendingLegacy.length === 0) return null;
    const jsonlChunk = pendingJsonl.join("");
    const legacyChunk = pendingLegacy.join("");
    pendingJsonl = [];
    pendingLegacy = [];
    pendingBytes = 0;
    return { jsonlChunk, legacyChunk };
  }

  function flushSync() {
    const batch = drainPending();
    if (!batch) return;
    if (batch.jsonlChunk) {
      try {
        if (jsonlBytes < 0) jsonlBytes = initSizeSync(jsonlPath);
        if (jsonlBytes > maxBytes) {
          rotateSync(jsonlPath);
          jsonlBytes = 0;
        }
        fs.appendFileSync(jsonlPath, batch.jsonlChunk, "utf8");
        jsonlBytes += Buffer.byteLength(batch.jsonlChunk, "utf8");
      } catch {}
    }
    if (batch.legacyChunk) {
      try {
        if (legacyBytes < 0) legacyBytes = initSizeSync(legacyLogPath);
        if (legacyBytes > maxBytes) {
          rotateSync(legacyLogPath);
          legacyBytes = 0;
        }
        fs.appendFileSync(legacyLogPath, batch.legacyChunk, "utf8");
        legacyBytes += Buffer.byteLength(batch.legacyChunk, "utf8");
      } catch {}
    }
  }

  function flushAsync() {
    const batch = drainPending();
    if (!batch) return writeChain;
    writeChain = writeChain.then(async () => {
      if (batch.jsonlChunk) {
        try {
          if (jsonlBytes < 0) {
            jsonlBytes = await fs.promises.stat(jsonlPath).then((s) => s.size).catch(() => 0);
          }
          if (jsonlBytes > maxBytes) {
            await rotateAsync(jsonlPath);
            jsonlBytes = 0;
          }
          await fs.promises.appendFile(jsonlPath, batch.jsonlChunk, "utf8");
          jsonlBytes += Buffer.byteLength(batch.jsonlChunk, "utf8");
        } catch {}
      }
      if (batch.legacyChunk) {
        try {
          if (legacyBytes < 0) {
            legacyBytes = await fs.promises.stat(legacyLogPath).then((s) => s.size).catch(() => 0);
          }
          if (legacyBytes > maxBytes) {
            await rotateAsync(legacyLogPath);
            legacyBytes = 0;
          }
          await fs.promises.appendFile(legacyLogPath, batch.legacyChunk, "utf8");
          legacyBytes += Buffer.byteLength(batch.legacyChunk, "utf8");
        } catch {}
      }
    });
    return writeChain;
  }

  const onExitFlush = () => {
    try { flushSync(); } catch {}
  };
  process.once("beforeExit", onExitFlush);
  process.once("exit", onExitFlush);

  function log(tool, detail, meta = {}) {
    const shieldOn = Boolean(getSecretShieldEnabled());
    const safeDetail = typeof detail === "string"
      ? redactSecrets(detail.slice(0, 1200), { enabled: shieldOn }).text
      : redactDeep(detail ?? null, { enabled: shieldOn }).value;

    const entry = {
      ts: new Date().toISOString(),
      tool: String(tool || "unknown"),
      ok: meta.ok !== false,
      durationMs: typeof meta.durationMs === "number" ? meta.durationMs : undefined,
      principal: meta.principal || undefined,
      redactedCount: meta.redactedCount || 0,
      blockedBy: meta.blockedBy || undefined,
      detail: safeDetail
    };

    const jsonlLine = JSON.stringify(entry) + "\n";
    const legacyLine = `[${entry.ts}] ${entry.tool}: ${typeof safeDetail === "string" ? safeDetail : JSON.stringify(safeDetail)}\n`;
    pendingJsonl.push(jsonlLine);
    pendingLegacy.push(legacyLine);
    pendingBytes += jsonlLine.length + legacyLine.length;

    if (pendingBytes >= MAX_BATCH_BYTES) {
      flushAsync();
    } else if (!flushTimer) {
      flushTimer = setTimeout(flushAsync, flushIntervalMs);
      if (typeof flushTimer.unref === "function") flushTimer.unref();
    }

    return entry;
  }

  function readRecent({ limit = 100, tool = "", onlyErrors = false } = {}) {
    flushSync();
    const cap = Math.max(1, Math.min(500, Number(limit) || 100));
    if (!fs.existsSync(jsonlPath)) return [];
    try {
      const st = fs.statSync(jsonlPath);
      const readLen = Math.min(st.size, 512 * 1024);
      const start = Math.max(0, st.size - readLen);
      const fd = fs.openSync(jsonlPath, "r");
      const buf = Buffer.allocUnsafe(readLen);
      try {
        fs.readSync(fd, buf, 0, readLen, start);
      } finally {
        fs.closeSync(fd);
      }
      const raw = buf.toString("utf8");
      const lines = raw.split(/\r?\n/).filter(Boolean);
      if (start > 0 && lines.length > 0) lines.shift(); // drop partial first line

      const toolFilter = String(tool || "").trim().toLowerCase();
      const entries = [];
      for (let i = lines.length - 1; i >= 0 && entries.length < cap; i--) {
        try {
          const obj = JSON.parse(lines[i]);
          if (onlyErrors && obj.ok !== false) continue;
          if (toolFilter && !String(obj.tool || "").toLowerCase().includes(toolFilter)) continue;
          entries.push(obj);
        } catch {}
      }
      return entries;
    } catch {
      return [];
    }
  }

  return { jsonlPath, legacyLogPath, log, readRecent, flushSync, flushAsync };
}

// ---- Write Idempotency & File Receipts Ledger (guards cloud retries against double-appends) ----

function sha256Buffer(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

export function createFileReceiptLedger({ dataDir, maxBytes = 5 * 1024 * 1024, dedupeWindowMs = 60_000 } = {}) {
  const receiptsPath = path.join(dataDir, "file-receipts.jsonl");
  fs.mkdirSync(dataDir, { recursive: true });
  const recentByKey = new Map();
  const MAX_MEM_KEYS = 300;
  const maxWindowMs = Math.max(dedupeWindowMs, 300_000);

  try {
    if (fs.existsSync(receiptsPath)) {
      const lines = fs.readFileSync(receiptsPath, "utf8").split(/\r?\n/).filter(Boolean);
      const now = Date.now();
      for (const line of lines.slice(-MAX_MEM_KEYS)) {
        try {
          const rec = JSON.parse(line);
          const atMs = Date.parse(rec?.ts || "");
          if (rec?.key && Number.isFinite(atMs) && now - atMs <= maxWindowMs) {
            recentByKey.set(rec.key, { atMs, receipt: rec });
          }
        } catch {}
      }
    }
  } catch {}

  function pruneMem() {
    const now = Date.now();
    for (const [k, rec] of recentByKey) {
      if (now - rec.atMs > Math.max(dedupeWindowMs, 300_000)) recentByKey.delete(k);
    }
    while (recentByKey.size > MAX_MEM_KEYS) {
      const oldest = recentByKey.keys().next().value;
      if (oldest === undefined) break;
      recentByKey.delete(oldest);
    }
  }

  function computeFileSha256(filePath) {
    try {
      if (!fs.existsSync(filePath)) return null;
      return sha256Buffer(fs.readFileSync(filePath));
    } catch {
      return null;
    }
  }

  function makeDedupeKey({ op, filePath, payloadHash, idempotencyKey }) {
    const normFile = CASE_INSENSITIVE ? path.resolve(filePath).toLowerCase() : path.resolve(filePath);
    if (idempotencyKey) return `idem:${op}:${normFile}:${String(idempotencyKey).slice(0, 128)}`;
    return `auto:${op}:${normFile}:${payloadHash}`;
  }

  function checkDuplicate({ op, filePath, payload, idempotencyKey = "" }) {
    pruneMem();
    const payloadHash = sha256Buffer(Buffer.from(String(payload ?? ""), "utf8"));
    const key = makeDedupeKey({ op, filePath, payloadHash, idempotencyKey });
    const prev = recentByKey.get(key);
    if (!prev) return { duplicate: false, key, payloadHash };
    const windowLimit = idempotencyKey ? 300_000 : dedupeWindowMs;
    if (Date.now() - prev.atMs > windowLimit) return { duplicate: false, key, payloadHash };
    // Only deduplicate if the file still matches the post-write SHA-256 of the prior receipt
    const curSha = computeFileSha256(filePath);
    if (curSha && prev.receipt.sha256After && curSha === prev.receipt.sha256After) {
      return { duplicate: true, key, payloadHash, priorReceipt: prev.receipt };
    }
    return { duplicate: false, key, payloadHash };
  }

  function record({ op, filePath, sha256Before, sha256After, bytesBefore, bytesAfter, changed, key, payloadHash }) {
    const receipt = {
      id: `rcpt_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`,
      ts: new Date().toISOString(),
      op,
      filePath,
      sha256Before: sha256Before || null,
      sha256After: sha256After || null,
      bytesBefore: bytesBefore ?? 0,
      bytesAfter: bytesAfter ?? 0,
      changed: Boolean(changed),
      key: key || null,
      payloadHash
    };
    if (key) recentByKey.set(key, { atMs: Date.now(), receipt });
    try {
      if (fs.existsSync(receiptsPath) && fs.statSync(receiptsPath).size > maxBytes) {
        const bak = `${receiptsPath}.1`;
        try { fs.rmSync(bak, { force: true }); } catch {}
        fs.renameSync(receiptsPath, bak);
      }
      fs.appendFileSync(receiptsPath, JSON.stringify(receipt) + "\n", "utf8");
    } catch {}
    return receipt;
  }

  return { receiptsPath, computeFileSha256, checkDuplicate, record };
}

// ---- Multi-Client Resource Mutex (Desktop & Browser anti-collision lock) ----

const ALWAYS_DESKTOP_LOCK_TOOLS = new Set([
  "desktop_bring_to_front",
  "desktop_click",
  "desktop_drag",
  "desktop_type_text",
  "desktop_hotkey",
  "desktop_scroll",
  "desktop_run_steps"
]);

export function resolveResourceLockSlot(toolName, args = {}) {
  const name = String(toolName || "");
  const action = String(args?.action || "").toLowerCase();

  if (ALWAYS_DESKTOP_LOCK_TOOLS.has(name)) return "desktop";
  if (name === "desktop_clipboard" && (action === "write" || args?.text !== undefined || args?.image_path || args?.file_path)) {
    return "desktop";
  }
  if (name === "desktop_window_control" && MUTATING_DESKTOP_WINDOW_ACTIONS.has(action)) {
    return "desktop";
  }
  if (CLICK_CAPABLE_VISION_TOOLS.has(name) && args?.click === true) {
    return "desktop";
  }
  if (name === "browser_cua" && MUTATING_BROWSER_CUA_ACTIONS.has(action)) {
    return "browser";
  }
  if (name === "browser_devtools" && (MUTATING_DEVTOOLS_ACTIONS.has(action) || action === "select_page")) {
    return "browser";
  }
  return null;
}

export function createClientResourceLocker({ defaultStickyMs = 15000 } = {}) {
  const slots = new Map();

  function acquire(slot, clientId, toolName, { stickyMs = defaultStickyMs, force = false } = {}) {
    if (!slot) return { acquired: true, release: () => {} };
    const now = Date.now();
    const who = String(clientId || "anonymous");
    const holdMs = Math.max(0, Number(stickyMs) || 0);
    const existing = slots.get(slot);

    if (
      existing &&
      !force &&
      existing.clientId !== who &&
      (existing.inFlightCount > 0 || now < existing.stickyUntil)
    ) {
      const waitSec = existing.inFlightCount > 0
        ? Math.max(2, Math.ceil(holdMs / 1000))
        : Math.max(1, Math.ceil((existing.stickyUntil - now) / 1000));
      return {
        acquired: false,
        slot,
        owner: existing.clientId,
        ownerTool: existing.toolName,
        inFlight: existing.inFlightCount > 0,
        waitSec,
        message: `[Resource Lock] "${slot}" is currently held by client "${existing.clientId}" (tool: ${existing.toolName}${existing.inFlightCount > 0 ? ", running now" : `, idle grace ~${waitSec}s left`}). Retry shortly or coordinate before taking over ${slot}.`
      };
    }

    const entry = (existing && existing.clientId === who)
      ? existing
      : { clientId: who, toolName, inFlightCount: 0, acquiredAt: now, lastActivityAt: now, stickyUntil: now + holdMs };

    entry.toolName = toolName;
    entry.inFlightCount += 1;
    entry.lastActivityAt = now;
    entry.stickyUntil = now + holdMs;
    slots.set(slot, entry);

    let released = false;
    return {
      acquired: true,
      slot,
      release: () => {
        if (released) return;
        released = true;
        const cur = slots.get(slot);
        if (!cur || cur !== entry) return;
        cur.inFlightCount = Math.max(0, cur.inFlightCount - 1);
        const doneAt = Date.now();
        cur.lastActivityAt = doneAt;
        cur.stickyUntil = doneAt + holdMs;
      }
    };
  }

  function getLocks() {
    const now = Date.now();
    const out = {};
    for (const [slot, cur] of slots.entries()) {
      if (cur.inFlightCount > 0 || now < cur.stickyUntil) {
        out[slot] = {
          owner: cur.clientId,
          tool: cur.toolName,
          inFlight: cur.inFlightCount > 0,
          remainingSec: Math.max(0, Math.ceil((cur.stickyUntil - now) / 1000))
        };
      }
    }
    return out;
  }

  function forceRelease(slot) {
    if (!slot) {
      const count = slots.size;
      slots.clear();
      return { released: count };
    }
    const existed = slots.delete(String(slot));
    return { released: existed ? 1 : 0, slot: String(slot) };
  }

  return { acquire, getLocks, forceRelease };
}
