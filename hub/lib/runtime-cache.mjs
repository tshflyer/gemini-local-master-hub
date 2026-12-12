import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";

function setBoundedMap(map, key, value, maxSize) {
  if (map.has(key)) {
    map.delete(key);
  } else if (map.size >= maxSize) {
    const oldest = map.keys().next().value;
    if (oldest !== undefined) map.delete(oldest);
  }
  map.set(key, value);
}

/**
 * Read at most `maxBytes` from the beginning of a UTF-8 file without loading
 * the entire file into memory.
 */
export function readFileHeadUtf8(filePath, maxBytes = 4096) {
  const limit = Math.max(1, Number(maxBytes) || 4096);
  const fd = fs.openSync(filePath, "r");
  try {
    const buf = Buffer.allocUnsafe(limit);
    const bytesRead = fs.readSync(fd, buf, 0, limit, 0);
    return buf.subarray(0, bytesRead).toString("utf8").replace(/^\uFEFF/, "");
  } finally {
    try { fs.closeSync(fd); } catch {}
  }
}

/**
 * Stat-guarded config store.
 * - `sync({ force: false })` throttles fs.statSync to `minStatIntervalMs` (0 syscalls in hot path).
 * - `readFresh({ bypassStatCache: false })` runs 1 fs.statSync and skips readFileSync + JSON.parse
 *   whenever (mtimeMs, size, ino) are unchanged.
 * - `readFresh({ bypassStatCache: true })` reads directly from disk (used by read-modify-write paths).
 * - Increments a monotonic `version` whenever config changes so downstream caches can invalidate in O(1).
 */
export function createConfigStore({
  configPath,
  initialConfig = {},
  minStatIntervalMs = 2000,
  onChange = null
} = {}) {
  let current = initialConfig;
  let lastMtimeMs = -1;
  let lastSize = -1;
  let lastIno = -1;
  let lastStatAt = 0;
  let version = 1;

  function captureStat(st) {
    lastMtimeMs = st.mtimeMs;
    lastSize = st.size;
    lastIno = st.ino;
  }

  try {
    if (configPath) captureStat(fs.statSync(configPath));
  } catch {}

  function notifyChange() {
    version += 1;
    if (typeof onChange === "function") {
      try { onChange(current, version); } catch {}
    }
  }

  function parseConfigDisk() {
    const raw = fs.readFileSync(configPath, "utf8").replace(/^\uFEFF/, "");
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    return parsed;
  }

  function sync({ force = false } = {}) {
    if (!configPath) return current;
    const now = Date.now();
    if (!force && now - lastStatAt < minStatIntervalMs) return current;
    lastStatAt = now;
    try {
      const st = fs.statSync(configPath);
      if (st.mtimeMs === lastMtimeMs && st.size === lastSize && st.ino === lastIno) {
        return current;
      }
      const fresh = parseConfigDisk();
      if (!fresh) return current;
      current = fresh;
      captureStat(st);
      notifyChange();
    } catch {}
    return current;
  }

  function readFresh({ bypassStatCache = false } = {}) {
    if (!configPath) return current;
    if (!bypassStatCache) {
      return sync({ force: true });
    }
    try {
      if (fs.existsSync(configPath)) {
        const st = fs.statSync(configPath);
        const fresh = parseConfigDisk();
        if (fresh) {
          current = fresh;
          captureStat(st);
          lastStatAt = Date.now();
          notifyChange();
          return current;
        }
      }
    } catch {}
    return current;
  }

  function commit(nextConfig) {
    current = nextConfig;
    lastStatAt = Date.now();
    try {
      if (configPath) captureStat(fs.statSync(configPath));
    } catch {}
    notifyChange();
    return current;
  }

  return {
    get: () => current,
    getVersion: () => version,
    sync,
    readFresh,
    commit
  };
}

const WIN_EXT_RANK = new Map([
  [".exe", 0],
  [".cmd", 1],
  [".bat", 2],
  [".com", 3]
]);
const WIN_RUNNABLE_RE = /\.(exe|cmd|bat|com)$/i;

function isExistingFile(filePath) {
  try {
    return fs.statSync(filePath).isFile();
  } catch {
    return false;
  }
}

function isPosixExecutableFile(filePath) {
  try {
    const st = fs.statSync(filePath);
    if (!st.isFile()) return false;
    fs.accessSync(filePath, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function defaultReadWindowsFreshPathDirs(env = process.env) {
  const dirs = [];
  let sawEncodingReplacement = false;

  try {
    const readHive = (hive) => {
      const r = spawnSync("reg.exe", ["query", hive, "/v", "Path"], {
        windowsHide: true,
        encoding: "utf8",
        timeout: 2500
      });
      if (r.status !== 0 || !r.stdout) return [];
      if (r.stdout.includes("\uFFFD")) {
        sawEncodingReplacement = true;
        return [];
      }
      const out = [];
      for (const line of r.stdout.split(/\r?\n/)) {
        const m = line.match(/^\s*Path\s+REG_(?:EXPAND_)?SZ\s+(.*)$/i);
        if (m && m[1]) {
          for (const raw of m[1].split(";")) {
            const expanded = raw.trim().replace(/%([^%]+)%/g, (_, v) => env[v] ?? `%${v}%`);
            if (expanded && !expanded.includes("%")) out.push(expanded);
          }
        }
      }
      return out;
    };
    dirs.push(
      ...readHive("HKCU\\Environment"),
      ...readHive("HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment")
    );
  } catch {}

  // Fall back to PowerShell UTF-8 if reg.exe returned nothing or hit OEM codepage corruption (e.g. non-ASCII PATH on CJK Windows)
  if (sawEncodingReplacement || dirs.length === 0) {
    const psDirs = [];
    try {
      const ps = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; [Environment]::GetEnvironmentVariable('Path','User'); [Environment]::GetEnvironmentVariable('Path','Machine')";
      const r = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", ps], {
        encoding: "utf8",
        windowsHide: true,
        timeout: 6000
      });
      for (const line of (r.stdout || "").split(/\r?\n/)) {
        for (const raw of line.split(";")) {
          const expanded = raw.trim().replace(/%([^%]+)%/g, (_, v) => env[v] ?? `%${v}%`);
          if (expanded && !expanded.includes("%")) psDirs.push(expanded);
        }
      }
    } catch {}
    if (psDirs.length > 0) return [...new Set(psDirs)];
  }

  return [...new Set(dirs)];
}

/**
 * Pure Node.js executable & glob resolver with:
 * - In-memory PATH directory index (zero `where.exe` / `which` child process spawns)
 * - Exact dir-first + Windows extension-rank precedence (.exe > .cmd > .bat > .com)
 * - Bounded EXEC_RESOLVE_CACHE & GLOB_RESOLVE_CACHE with positive-hit re-verify debounce
 */
export function createExecutableResolver({
  platform = process.platform,
  env = process.env,
  userHome = "",
  freshPathTtlMs = 60_000,
  pathIndexTtlMs = 60_000,
  execCacheTtlMs = 60_000,
  verifyIntervalMs = 5_000,
  maxExecCacheSize = 256,
  maxGlobCacheSize = 128,
  readWindowsFreshPathDirs = null
} = {}) {
  const isWin = platform === "win32";
  const pathSep = isWin ? ";" : ":";
  const pathMod = isWin ? path.win32 : path.posix;

  let freshPathCache = { at: 0, dirs: [] };
  let pathIndexCache = { at: 0, envPath: "", byExact: new Map(), byStem: new Map(), dirs: [] };
  const execCache = new Map();
  const globCache = new Map();

  function getEnvPath() {
    return String(env?.PATH || env?.Path || "");
  }

  function getFreshPathDirs() {
    if (!isWin) return [];
    const now = Date.now();
    if (freshPathCache.at > 0 && now - freshPathCache.at < freshPathTtlMs) {
      return freshPathCache.dirs;
    }
    const reader = typeof readWindowsFreshPathDirs === "function"
      ? readWindowsFreshPathDirs
      : defaultReadWindowsFreshPathDirs;
    let dirs = [];
    try {
      const raw = reader(env);
      if (Array.isArray(raw)) dirs = [...new Set(raw.filter(Boolean))];
    } catch {}
    freshPathCache = { at: now, dirs };
    return freshPathCache.dirs;
  }

  function mergeFreshPath(envPath = "") {
    const cur = String(envPath || "").split(pathSep).filter(Boolean);
    const curLower = new Set(cur.map((d) => d.toLowerCase()));
    const extra = getFreshPathDirs().filter((d) => !curLower.has(d.toLowerCase()));
    return extra.length ? [...cur, ...extra].join(pathSep) : envPath;
  }

  function collectSearchDirs() {
    const rawDirs = getEnvPath().split(pathSep).map((d) => d.trim()).filter(Boolean);
    if (isWin) {
      rawDirs.push(...getFreshPathDirs());
    } else {
      rawDirs.push("/opt/homebrew/bin", "/usr/local/bin", "/usr/bin");
      if (userHome) {
        rawDirs.push(
          pathMod.join(userHome, ".local", "bin"),
          pathMod.join(userHome, ".npm-global", "bin"),
          pathMod.join(userHome, ".bun", "bin")
        );
      }
    }
    const seen = new Set();
    const out = [];
    for (const d of rawDirs) {
      const trimmed = d.replace(/^["']|["']$/g, "").trim();
      if (!trimmed) continue;
      const key = isWin ? trimmed.toLowerCase().replace(/[\\/]+$/, "") : trimmed.replace(/\/+$/, "") || "/";
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(trimmed);
    }
    return out;
  }

  function getPathIndex() {
    const now = Date.now();
    const envPath = getEnvPath();
    if (
      pathIndexCache.at > 0 &&
      pathIndexCache.envPath === envPath &&
      now - pathIndexCache.at < pathIndexTtlMs
    ) {
      return pathIndexCache;
    }

    const dirs = collectSearchDirs();
    const byExact = new Map();
    const byStem = new Map();

    for (const dir of dirs) {
      let names;
      try {
        names = fs.readdirSync(dir);
      } catch {
        continue;
      }

      if (isWin) {
        // Track best extension rank within THIS directory so dir-first, then ext-priority holds
        const dirBestStem = new Map();
        for (const name of names) {
          if (!WIN_RUNNABLE_RE.test(name)) continue;
          const lower = name.toLowerCase();
          const full = path.join(dir, name);
          if (!byExact.has(lower)) byExact.set(lower, full);

          const dot = lower.lastIndexOf(".");
          if (dot > 0) {
            const stem = lower.slice(0, dot);
            if (!byStem.has(stem)) {
              const ext = lower.slice(dot);
              const rank = WIN_EXT_RANK.get(ext) ?? 99;
              const prev = dirBestStem.get(stem);
              if (!prev || rank < prev.rank) {
                dirBestStem.set(stem, { rank, full });
              }
            }
          }
        }
        for (const [stem, best] of dirBestStem) {
          byStem.set(stem, best.full);
        }
      } else {
        for (const name of names) {
          if (!byExact.has(name)) {
            byExact.set(name, path.join(dir, name));
          }
        }
      }
    }

    pathIndexCache = { at: now, envPath, byExact, byStem, dirs };
    return pathIndexCache;
  }

  function resolveExecutablePathUncached(cmdOrPath) {
    const raw = String(cmdOrPath || "").trim();
    if (!raw) return null;
    if (/[\\/]/.test(raw)) {
      const abs = path.resolve(raw);
      return isExistingFile(abs) ? abs : null;
    }

    const index = getPathIndex();
    if (isWin) {
      const lower = raw.toLowerCase();
      const hasRunnableExt = WIN_RUNNABLE_RE.test(lower);
      const hit = hasRunnableExt
        ? index.byExact.get(lower)
        : (index.byStem.get(lower) || index.byExact.get(lower));
      if (hit && isExistingFile(hit)) return hit;
      return null;
    }

    const hit = index.byExact.get(raw);
    if (hit && isPosixExecutableFile(hit)) return hit;
    if (hit) {
      // Rare fallback: an earlier PATH dir had a non-executable entry with the same name
      for (const dir of index.dirs) {
        const candidate = path.join(dir, raw);
        if (isPosixExecutableFile(candidate)) return candidate;
      }
    }
    return null;
  }

  function resolveExecutablePath(cmdOrPath) {
    const raw = String(cmdOrPath || "").trim();
    if (!raw) return null;
    const key = isWin ? raw.toLowerCase() : raw;
    const now = Date.now();
    const hit = execCache.get(key);
    if (hit && now - hit.at < execCacheTtlMs) {
      if (hit.value === null) return null;
      if (now - hit.verifiedAt < verifyIntervalMs) return hit.value;
      if (fs.existsSync(hit.value)) {
        hit.verifiedAt = now;
        return hit.value;
      }
      // File disappeared since cached; clear path index and re-resolve
      pathIndexCache.at = 0;
    }
    const value = resolveExecutablePathUncached(raw);
    setBoundedMap(execCache, key, { at: now, verifiedAt: now, value }, maxExecCacheSize);
    return value;
  }

  function resolveGlobCandidateUncached(patterns) {
    if (!Array.isArray(patterns) || patterns.length === 0) return null;
    for (const pattern of patterns) {
      const parts = String(pattern || "").split(/[\\/]/);
      const starIdx = parts.indexOf("*");
      if (starIdx < 0) {
        if (pattern && fs.existsSync(pattern)) return pattern;
        continue;
      }
      const base = parts.slice(0, starIdx).join(path.sep);
      const rest = parts.slice(starIdx + 1).join(path.sep);
      try {
        let bestPath = null;
        let bestMtime = -Infinity;
        for (const d of fs.readdirSync(base, { withFileTypes: true })) {
          if (!d.isDirectory()) continue;
          const p = path.join(base, d.name, rest);
          try {
            const st = fs.statSync(p);
            if (st.mtimeMs > bestMtime) {
              bestMtime = st.mtimeMs;
              bestPath = p;
            }
          } catch {}
        }
        if (bestPath) return bestPath;
      } catch {}
    }
    return null;
  }

  function resolveGlobCandidate(patterns) {
    if (!Array.isArray(patterns) || patterns.length === 0) return null;
    const key = patterns.join("\0");
    const now = Date.now();
    const hit = globCache.get(key);
    if (hit && now - hit.at < execCacheTtlMs) {
      if (hit.value === null) return null;
      if (now - hit.verifiedAt < verifyIntervalMs) return hit.value;
      if (fs.existsSync(hit.value)) {
        hit.verifiedAt = now;
        return hit.value;
      }
    }
    const value = resolveGlobCandidateUncached(patterns);
    setBoundedMap(globCache, key, { at: now, verifiedAt: now, value }, maxGlobCacheSize);
    return value;
  }

  function invalidate() {
    freshPathCache = { at: 0, dirs: [] };
    pathIndexCache = { at: 0, envPath: "", byExact: new Map(), byStem: new Map(), dirs: [] };
    execCache.clear();
    globCache.clear();
  }

  return {
    getFreshPathDirs,
    mergeFreshPath,
    resolveExecutablePath,
    resolveGlobCandidate,
    invalidate,
    _stats: () => ({
      execCacheSize: execCache.size,
      globCacheSize: globCache.size,
      pathIndexEntries: pathIndexCache.byExact.size,
      pathIndexDirs: pathIndexCache.dirs.length
    })
  };
}
