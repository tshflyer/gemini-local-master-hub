import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { execFile, spawn, spawnSync } from "node:child_process";
import {
  execFileAsync,
  execPowershellAsync,
  formatLocalDate,
  formatLocalTimestamp,
  buildPowershellInvocation,
  configureEditBackupDir,
  getEditBackupDir,
  saveEditBackup,
  readAndVerifyEditBackup,
  preserveFileMode,
  atomicWriteFilePreserveMode
} from "./lib/exec-utils.mjs";

export {
  formatLocalTimestamp,
  buildPowershellInvocation,
  configureEditBackupDir,
  getEditBackupDir
} from "./lib/exec-utils.mjs";
export { detectProxyUrl, visionInspectGemini } from "./lib/vision.mjs";
import { localMemorySafe } from "./lib/storage-memory.mjs";
export {
  createCheckpointStore,
  notifyDesktop,
  localMemorySafe,
  pruneHubStorage,
  createSharedMemorySync
} from "./lib/storage-memory.mjs";
import {
  formatBytesHuman,
  detectFileEncoding,
  systemInspectSafe
} from "./lib/system-inspect.mjs";
export {
  formatBytesHuman,
  detectFileEncoding,
  systemInspectSafe
};

function decodeUtf8StrictOrThrow(filePath, buf) {
  const enc = detectFileEncoding(filePath);
  if (enc === "binary" || enc === "utf16le-bom" || enc === "utf16be-bom" || enc === "utf16le" || enc === "non-utf8-text") {
    throw new Error(
      `Refusing to edit non-UTF-8 file (${enc}): "${filePath}". Converting or editing it as UTF-8 would corrupt non-ASCII characters (e.g. GBK/UTF-16). Convert to UTF-8 explicitly or use a dedicated encoding-aware script.`
    );
  }
  const hasBom = buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf;
  const payload = hasBom ? buf.subarray(3) : buf;
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(payload);
    return { hasBom, text };
  } catch {
    throw new Error(
      `Refusing to edit non-UTF-8 file (invalid UTF-8 byte sequence): "${filePath}". Editing it as UTF-8 would corrupt characters into U+FFFD.`
    );
  }
}

const DEFAULT_EXCLUDES = new Set([
  ".git",
  "node_modules",
  "library",
  "temp",
  "build",
  "dist",
  ".next",
  "__pycache__",
  ".venv",
  "venv",
  "tmp_captures",
  "trash",
  "edit_backups",
  "checkpoints",
  "_backup"
]);

function isExcludedDirName(name, excludes) {
  const lower = String(name || "").toLowerCase();
  return excludes.has(lower) || lower.startsWith("_backup");
}

function shouldSkipHubAuditFile(name, fileGlob) {
  const lower = String(name || "").toLowerCase();
  if (lower !== "audit.log" && lower !== "audit.jsonl") return false;
  const g = String(fileGlob || "*").toLowerCase();
  return !g.includes("audit") && !g.includes(".log") && !g.includes(".jsonl");
}

function killTreeSyncOrAsync(pid, child) {
  if (pid && process.platform === "win32") {
    return new Promise((resolve) => {
      execFile("taskkill.exe", ["/PID", String(pid), "/T", "/F"], { windowsHide: true, timeout: 8000 }, () => {
        try { child?.kill("SIGKILL"); } catch {}
        resolve();
      });
    });
  }
  if (pid && process.platform !== "win32") {
    try { process.kill(-pid, "SIGKILL"); } catch {}
  }
  try { child?.kill("SIGKILL"); } catch {}
  return Promise.resolve();
}

function execManagedProcess(exe, args, { cwd, env, timeoutMs = 45000, maxOutputBytes = 4 * 1024 * 1024 } = {}) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let timedOut = false;
    let stdout = "";
    let stderr = "";
    let timer = null;

    const child = spawn(exe, args, {
      cwd,
      env: env || process.env,
      windowsHide: true,
      detached: process.platform !== "win32",
      stdio: ["ignore", "pipe", "pipe"]
    });

    const done = (err, code) => {
      if (settled) return;
      settled = true;
      if (timer) { clearTimeout(timer); timer = null; }
      if (timedOut) {
        const e = new Error(`Command timed out after ${Math.round(timeoutMs / 1000)}s`);
        e.code = 124;
        e.timedOut = true;
        e.stdout = stdout;
        e.stderr = `${stderr}\n[Timed out after ${Math.round(timeoutMs / 1000)}s; process tree terminated]`.trim();
        reject(e);
        return;
      }
      if (err) {
        err.stdout = stdout;
        err.stderr = stderr;
        reject(err);
        return;
      }
      if (code !== 0) {
        const e = new Error(`Process exited with code ${code}`);
        e.code = code;
        e.stdout = stdout;
        e.stderr = stderr;
        reject(e);
        return;
      }
      resolve({ stdout, stderr });
    };

    if (timeoutMs > 0) {
      timer = setTimeout(async () => {
        if (settled) return;
        timedOut = true;
        await killTreeSyncOrAsync(child.pid, child);
        try { child.stdout?.destroy(); child.stderr?.destroy(); } catch {}
        done(null, 124);
      }, timeoutMs);
      if (typeof timer.unref === "function") timer.unref();
    }

    child.stdout.on("data", (c) => {
      stdout += c.toString("utf8");
      if (stdout.length > maxOutputBytes) stdout = stdout.slice(-maxOutputBytes);
    });
    child.stderr.on("data", (c) => {
      stderr += c.toString("utf8");
      if (stderr.length > maxOutputBytes) stderr = stderr.slice(-maxOutputBytes);
    });
    child.on("error", (err) => done(err, 1));
    child.on("close", (code) => done(null, code ?? 0));
  });
}

function findUniqueTrimmedBlockMatch(normRaw, normTarget) {
  const rawLines = normRaw.split("\n");
  const targetLines = normTarget.split("\n");
  const trimmedTarget = targetLines.map((l) => l.trim());
  // Guard: require at least one meaningful non-empty line to avoid matching blank lines
  if (!trimmedTarget.some((l) => l.length > 0)) return { matches: [] };
  const matches = [];
  for (let i = 0; i <= rawLines.length - targetLines.length; i++) {
    let ok = true;
    for (let j = 0; j < targetLines.length; j++) {
      if (rawLines[i + j].trim() !== trimmedTarget[j]) {
        ok = false;
        break;
      }
    }
    if (ok) matches.push(i);
    if (matches.length > 1) break;
  }
  return { matches, rawLines, targetLines };
}

function applyIndentationShift(replacementText, fileFirstLine, targetFirstLine) {
  const fileIndent = (fileFirstLine.match(/^([ \t]*)/) || ["", ""])[1];
  const targetIndent = (targetFirstLine.match(/^([ \t]*)/) || ["", ""])[1];
  if (fileIndent === targetIndent) return replacementText;
  const lines = replacementText.split("\n");
  const nonEmptyIndents = lines.filter((l) => l.trim().length > 0).map((l) => (l.match(/^([ \t]*)/) || ["", ""])[1]);
  // Find longest common leading whitespace prefix across all non-empty replacement lines
  let commonRepIndent = nonEmptyIndents[0] || "";
  for (let i = 1; i < nonEmptyIndents.length; i++) {
    const cur = nonEmptyIndents[i];
    let k = 0;
    while (k < commonRepIndent.length && k < cur.length && commonRepIndent[k] === cur[k]) k++;
    commonRepIndent = commonRepIndent.slice(0, k);
  }
  const baseToStrip = (targetIndent && nonEmptyIndents.every((ind) => ind.startsWith(targetIndent)))
    ? targetIndent
    : commonRepIndent;
  return lines.map((line) => {
    if (!line.trim()) return line;
    const stripped = baseToStrip && line.startsWith(baseToStrip) ? line.slice(baseToStrip.length) : line;
    return fileIndent + stripped;
  }).join("\n");
}

function findClosestLineHint(normRaw, normTarget) {
  const rawLines = normRaw.split("\n");
  const firstMeaningful = normTarget.split("\n").map((l) => l.trim()).find((l) => l.length >= 4);
  if (!firstMeaningful) return null;
  const targetTokens = new Set(firstMeaningful.toLowerCase().split(/[^a-z0-9_]+/).filter((t) => t.length >= 2));
  if (targetTokens.size === 0) return null;
  let best = { line: 0, score: 0, preview: "" };
  for (let i = 0; i < rawLines.length; i++) {
    const trimmed = rawLines[i].trim();
    if (!trimmed) continue;
    const lineTokens = trimmed.toLowerCase().split(/[^a-z0-9_]+/).filter((t) => t.length >= 2);
    if (!lineTokens.length) continue;
    let overlap = 0;
    for (const tk of lineTokens) if (targetTokens.has(tk)) overlap++;
    const score = overlap / Math.max(targetTokens.size, lineTokens.length);
    if (score > best.score) {
      best = { line: i + 1, score: Number(score.toFixed(2)), preview: trimmed.slice(0, 140) };
    }
  }
  return best.score >= 0.35 ? best : null;
}

export function editFileSafe({ filePath, target, replacement, replaceAll = false, dryRun = false, fuzzyMatch = true, expectedSha256 = "" }) {
  if (!fs.existsSync(filePath)) {
    throw new Error(`File not found: ${filePath}`);
  }
  const buf = fs.readFileSync(filePath);
  const sha256Before = crypto.createHash("sha256").update(buf).digest("hex");
  if (expectedSha256 && sha256Before !== String(expectedSha256).trim().toLowerCase()) {
    return {
      ok: false,
      conflict: true,
      error: `SHA-256 conflict on ${filePath}: expected ${expectedSha256}, actual ${sha256Before}. Re-read the file before editing.`,
      actualSha256: sha256Before
    };
  }
  const { hasBom, text: raw } = decodeUtf8StrictOrThrow(filePath, buf);
  const isCrlf = raw.includes("\r\n");

  // Normalize to LF for matching so callers never trip over CRLF vs LF
  const normRaw = raw.replace(/\r\n/g, "\n");
  const normTarget = target.replace(/\r\n/g, "\n");
  const normReplacement = replacement.replace(/\r\n/g, "\n");

  if (!normTarget) throw new Error("target must be a non-empty string.");

  let count = 0;
  let pos = 0;
  while (true) {
    const idx = normRaw.indexOf(normTarget, pos);
    if (idx === -1) break;
    count++;
    pos = idx + normTarget.length;
  }

  let matchMode = "exact";
  let nextNorm = null;
  let replacedCount = 0;

  if (count === 0) {
    if (fuzzyMatch && !replaceAll) {
      const fz = findUniqueTrimmedBlockMatch(normRaw, normTarget);
      if (fz.matches.length === 1) {
        const startIdx = fz.matches[0];
        const nonEmptyOffset = fz.targetLines.findIndex((l) => l.trim().length > 0);
        const refIdx = nonEmptyOffset >= 0 ? nonEmptyOffset : 0;
        const shiftedRep = applyIndentationShift(
          normReplacement,
          fz.rawLines[startIdx + refIdx] || "",
          fz.targetLines[refIdx] || ""
        );
        const updatedLines = [
          ...fz.rawLines.slice(0, startIdx),
          ...shiftedRep.split("\n"),
          ...fz.rawLines.slice(startIdx + fz.targetLines.length)
        ];
        nextNorm = updatedLines.join("\n");
        matchMode = "fuzzy-whitespace";
        replacedCount = 1;
      } else if (fz.matches.length > 1) {
        return {
          ok: false,
          error: "Target not found verbatim, and whitespace-tolerant match was ambiguous (>1 locations). Provide more surrounding context.",
          matchCount: 0
        };
      }
    }
    if (nextNorm === null) {
      const hint = findClosestLineHint(normRaw, normTarget);
      return {
        ok: false,
        error: "Target text not found in file.",
        matchCount: 0,
        ...(hint ? { closestMatchHint: hint } : {})
      };
    }
  } else if (count > 1 && !replaceAll) {
    return {
      ok: false,
      error: `Target matched ${count} times. Provide more surrounding context or set replaceAll=true.`,
      matchCount: count
    };
  } else {
    nextNorm = replaceAll
      ? normRaw.split(normTarget).join(normReplacement)
      : normRaw.replace(normTarget, () => normReplacement);
    replacedCount = replaceAll ? count : 1;
  }

  const restored = isCrlf ? nextNorm.replace(/\n/g, "\r\n") : nextNorm;
  const outBuf = hasBom
    ? Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(restored, "utf8")])
    : Buffer.from(restored, "utf8");

  let backupPath = null;
  if (!dryRun) {
    let origMode = null;
    try { origMode = fs.statSync(filePath).mode & 0o777; } catch {}
    backupPath = saveEditBackup(filePath, buf);
    atomicWriteFilePreserveMode(filePath, outBuf, origMode);
  }
  const sha256After = crypto.createHash("sha256").update(outBuf).digest("hex");
  return {
    ok: true,
    dryRun,
    filePath,
    matchMode,
    replacedCount,
    preservedEol: isCrlf ? "CRLF" : "LF",
    preservedBom: hasBom,
    bytesBefore: buf.length,
    bytesAfter: outBuf.length,
    sha256Before,
    sha256After,
    ...(backupPath ? { backupPath, undoHint: "Restore with fs_manage(action='restore_backup', sourcePath=backupPath)." } : {})
  };
}

function normalizeGlobPattern(pattern) {
  let s = String(pattern || "*");
  if (process.platform === "win32") {
    s = s.replace(/\\/g, "/");
  }
  s = s.replace(/^\.\//, "");
  return s || "*";
}

// Simple wildcard (* and ?) matcher
function globToRegex(pattern) {
  const norm = normalizeGlobPattern(pattern);
  const esc = norm.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".");
  return new RegExp(`^${esc}$`, "i");
}

// 2. Pure Node recursive find_files
export function findFilesSafe({ rootDir, pattern = "*", maxResults = 100, excludeDirs = [], maxDirsScanned = 15000, maxScanMs = 15000 }) {
  if (!fs.existsSync(rootDir)) {
    throw new Error(`Directory not found: ${rootDir}`);
  }
  const excludes = new Set([...DEFAULT_EXCLUDES, ...excludeDirs.map((d) => d.toLowerCase())]);
  const re = globToRegex(pattern);
  const results = [];
  let scannedDirs = 0;
  let truncated = false;
  let limitReason = null;
  const deadline = Date.now() + maxScanMs;

  function walk(dir) {
    if (truncated) return;
    if (scannedDirs >= maxDirsScanned) {
      truncated = true;
      limitReason = limitReason || "maxDirsScanned";
      return;
    }
    if (scannedDirs > 0 && scannedDirs % 200 === 0 && Date.now() > deadline) {
      truncated = true;
      limitReason = limitReason || "maxScanMs";
      return;
    }
    scannedDirs++;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (truncated) return;
      const full = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (!isExcludedDirName(e.name, excludes)) {
          walk(full);
          if (truncated) return;
        }
      } else if (e.isFile()) {
        const rel = path.relative(rootDir, full).replace(/\\/g, "/");
        if (re.test(e.name) || re.test(rel)) {
          if (results.length >= maxResults) {
            truncated = true;
            limitReason = limitReason || "maxResults";
            return;
          }
          results.push(rel);
        }
      }
    }
  }

  walk(rootDir);
  return { rootDir, pattern, count: results.length, truncated, ...(limitReason ? { limitReason } : {}), scannedDirs, files: results };
}

// 3. Pure Node zero-dependency grep_search (supports contextLines, path-aware fileGlob & filesOnly)
export function grepSearchSafe({
  rootDir,
  query,
  isRegex = false,
  caseSensitive = false,
  fileGlob = "*",
  maxResults = 80,
  excludeDirs = [],
  contextLines = 0,
  filesOnly = false,
  maxFilesScanned = 8000,
  maxScanMs = 15000
}) {
  if (!fs.existsSync(rootDir)) {
    throw new Error(`Directory not found: ${rootDir}`);
  }
  if (typeof query !== "string" || query.length === 0) {
    throw new Error("query must be a non-empty string.");
  }
  const ctx = Math.max(0, Math.min(5, Number(contextLines) || 0));
  const excludes = new Set([...DEFAULT_EXCLUDES, ...excludeDirs.map((d) => d.toLowerCase())]);
  const fileRe = globToRegex(fileGlob);
  const searchRe = isRegex
    ? new RegExp(query, caseSensitive ? "" : "i")
    : new RegExp(query.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), caseSensitive ? "" : "i");
  const wholeFilePreRe = isRegex
    ? new RegExp(query, `${caseSensitive ? "" : "i"}m`)
    : searchRe;
  const exactQueryBuf = (!isRegex && caseSensitive) ? Buffer.from(query, "utf8") : null;

  const matches = [];
  let realMatchCount = 0;
  let filesSearched = 0;
  let truncated = false;
  let limitReason = null;
  const MAX_FILE_BYTES = 2 * 1024 * 1024;
  const MAX_EMITTED_LINES = ctx > 0 ? Math.max(maxResults * (ctx * 2 + 2), 200) : maxResults;
  const deadline = Date.now() + maxScanMs;

  function walk(dir) {
    if (truncated) return;
    if (filesSearched >= maxFilesScanned) {
      truncated = true;
      limitReason = limitReason || "maxFilesScanned";
      return;
    }
    if (Date.now() > deadline) {
      truncated = true;
      limitReason = limitReason || "maxScanMs";
      return;
    }
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (truncated) return;
      if (filesSearched >= maxFilesScanned) {
        truncated = true;
        limitReason = limitReason || "maxFilesScanned";
        return;
      }
      const full = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (!isExcludedDirName(e.name, excludes)) {
          walk(full);
          if (truncated) return;
        }
        continue;
      }
      if (!e.isFile()) continue;
      if (shouldSkipHubAuditFile(e.name, fileGlob)) continue;
      const rel = path.relative(rootDir, full).replace(/\\/g, "/");
      if (!fileRe.test(e.name) && !fileRe.test(rel)) continue;

      let stat;
      try {
        stat = fs.statSync(full);
      } catch {
        continue;
      }
      if (stat.size === 0 || stat.size > MAX_FILE_BYTES) continue;

      let buf;
      try {
        buf = fs.readFileSync(full);
      } catch {
        continue;
      }
      // Skip binary files (NUL byte in first 4KB via native Buffer.includes)
      const probeLen = Math.min(buf.length, 4096);
      if (buf.subarray(0, probeLen).includes(0)) continue;

      filesSearched++;
      if (exactQueryBuf && buf.indexOf(exactQueryBuf) === -1) continue;
      const text = buf.toString("utf8");
      if (!exactQueryBuf && !wholeFilePreRe.test(text)) continue;

      if (filesOnly) {
        if (realMatchCount >= maxResults) {
          truncated = true;
          limitReason = limitReason || "maxResults";
          return;
        }
        matches.push(rel);
        realMatchCount++;
        continue;
      }

      const lines = text.split(/\r?\n/);
      const hitIndices = [];
      for (let i = 0; i < lines.length; i++) {
        if (searchRe.test(lines[i])) hitIndices.push(i);
      }
      if (hitIndices.length === 0) continue;
      const hitSet = ctx > 0 ? new Set(hitIndices) : null;
      const emittedLines = ctx > 0 ? new Set() : null;
      for (const i of hitIndices) {
        if (ctx > 0) {
          if (realMatchCount >= maxResults) {
            truncated = true;
            limitReason = limitReason || "maxResults";
            return;
          }
          const lo = Math.max(0, i - ctx);
          const hi = Math.min(lines.length - 1, i + ctx);
          for (let j = lo; j <= hi; j++) {
            if (emittedLines.has(j)) continue;
            const isHit = hitSet.has(j);
            if (isHit && realMatchCount >= maxResults) {
              truncated = true;
              limitReason = limitReason || "maxResults";
              return;
            }
            if (matches.length >= MAX_EMITTED_LINES) {
              truncated = true;
              limitReason = limitReason || "maxResults";
              return;
            }
            emittedLines.add(j);
            const mark = isHit ? ":" : "-";
            matches.push(`${rel}${mark}${j + 1}${mark} ${lines[j].trim().slice(0, 220)}`);
            if (isHit) realMatchCount++;
          }
        } else {
          if (realMatchCount >= maxResults) {
            truncated = true;
            limitReason = limitReason || "maxResults";
            return;
          }
          matches.push(`${rel}:${i + 1}: ${lines[i].trim().slice(0, 220)}`);
          realMatchCount++;
        }
      }
    }
  }

  walk(rootDir);
  return {
    rootDir,
    query,
    matchCount: realMatchCount,
    ...(ctx > 0 ? { returnedLines: matches.length } : {}),
    filesSearched,
    truncated,
    ...(limitReason ? { limitReason } : {}),
    matches
  };
}

export function codeOutlineSafe(filePath, { maxItems = 200, maxChars = 12000 } = {}) {
  const st = fs.statSync(filePath);
  if (!st.isFile()) throw new Error(`Not a regular file: ${filePath}`);
  if (st.size > 5 * 1024 * 1024) {
    throw new Error(`File too large for code_outline (${(st.size / (1024 * 1024)).toFixed(1)} MB > 5 MB limit). Use read_file with line ranges.`);
  }
  const raw = fs.readFileSync(filePath, "utf8").replace(/^\uFEFF/, "");
  const lines = raw.length === 0 ? [] : raw.split(/\r?\n/);
  if (lines.length > 1 && lines[lines.length - 1] === "") lines.pop();
  const ext = path.extname(filePath).toLowerCase();
  const items = [];
  let hitMaxItems = false;

  if (ext === ".json") {
    try {
      const obj = JSON.parse(raw);
      if (obj && typeof obj === "object" && !Array.isArray(obj)) {
        const keys = Object.keys(obj);
        if (keys.length > maxItems) hitMaxItems = true;
        for (const key of keys.slice(0, maxItems)) {
          const val = obj[key];
          const kind = Array.isArray(val) ? `array(${val.length})` : (val === null ? "null" : typeof val);
          const idx = lines.findIndex((l) => l.includes(`"${key}"`));
          items.push({ line: idx >= 0 ? idx + 1 : 1, kind: "key", text: `${key}: ${kind}` });
        }
      }
    } catch {}
  } else if (ext === ".md" || ext === ".markdown") {
    for (let i = 0; i < lines.length; i++) {
      const m = lines[i].match(/^(#{1,4})\s+(.+?)\s*$/);
      if (m) {
        if (items.length >= maxItems) {
          hitMaxItems = true;
          break;
        }
        items.push({ line: i + 1, kind: `h${m[1].length}`, text: m[0].slice(0, 120) });
      }
    }
  } else {
    const patterns = [
      { kind: "class", re: /^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?(?:public\s+|private\s+|internal\s+)?class\s+([A-Za-z_$][\w$]*)/ },
      { kind: "interface", re: /^\s*(?:export\s+)?(?:interface|type|enum|struct|trait)\s+([A-Za-z_$][\w$]*)/ },
      { kind: "function", re: /^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s+([A-Za-z_$][\w$]*)\s*\(/ },
      { kind: "def", re: /^\s*(?:async\s+)?def\s+([A-Za-z_][\w]*)\s*\(/ },
      { kind: "func", re: /^\s*func\s+(?:\([^)]+\)\s+)?([A-Za-z_][\w]*)\s*\(/ },
      { kind: "const_fn", re: /^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>/ },
      { kind: "method", re: /^\s*(?:public|private|protected|static|async|override|readonly|\s){0,3}(?:get\s+|set\s+)?([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*(?::\s*[^={]+)?\s*\{/ },
      { kind: "ps_fn", re: /^\s*function\s+([A-Za-z_-][\w-]*)/i },
      { kind: "mcp_tool", re: /^\s*server\.tool\(\s*["']([^"']+)["']/ }
    ];
    const skipNames = new Set(["if", "for", "while", "switch", "catch", "constructor", "return", "else", "try"]);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (!line.trim() || line.trim().startsWith("//") || line.trim().startsWith("*")) continue;
      for (const p of patterns) {
        const m = line.match(p.re);
        if (m) {
          if (p.kind === "method" && skipNames.has(m[1])) break;
          if (items.length >= maxItems) {
            hitMaxItems = true;
            break;
          }
          items.push({ line: i + 1, kind: p.kind, text: line.trim().slice(0, 120) });
          break;
        }
      }
      if (hitMaxItems) break;
    }
  }

  const outLines = items.map((it) => `L${it.line} [${it.kind}] ${it.text}`);
  let outline = outLines.join("\n");
  let truncated = hitMaxItems;
  if (outline.length > maxChars) {
    outline = outline.slice(0, maxChars) + "\n... [outline truncated]";
    truncated = true;
  }

  return {
    filePath,
    totalLines: lines.length,
    symbolCount: items.length,
    truncated,
    outline: outline || "(no structural symbols detected; use read_file with line ranges)"
  };
}

// 6. Batch read multiple files / line ranges in a single MCP round-trip (fair water-filling budget)
export function batchReadSafe(items, resolvePathSafe, { maxTotalChars = 16000 } = {}) {
  const prepared = [];

  for (const item of items.slice(0, 10)) {
    try {
      const startLine = item.startLine !== undefined && item.startLine !== null ? Number(item.startLine) : 1;
      const endLine = item.endLine !== undefined && item.endLine !== null ? Number(item.endLine) : (startLine + 120);
      if (!Number.isInteger(startLine) || startLine < 1) {
        throw new Error(`Invalid line range: startLine (${item.startLine}) must be an integer >= 1.`);
      }
      if (!Number.isInteger(endLine) || endLine < 1) {
        throw new Error(`Invalid line range: endLine (${item.endLine}) must be an integer >= 1.`);
      }
      if (endLine < startLine) {
        throw new Error(`Invalid line range: endLine (${endLine}) is less than startLine (${startLine}).`);
      }
      const resolved = resolvePathSafe(item.filePath);
      const st = fs.statSync(resolved);
      if (!st.isFile()) throw new Error(`Not a regular file: ${resolved}`);
      if (st.size > 10 * 1024 * 1024) {
        throw new Error(`File too large for batch_read (${(st.size / (1024 * 1024)).toFixed(1)} MB > 10 MB limit); use read_file with line ranges.`);
      }
      const rawBuf = fs.readFileSync(resolved);
      const probeLen = Math.min(rawBuf.length, 4096);
      for (let b = 0; b < probeLen; b++) {
        if (rawBuf[b] === 0) throw new Error("Binary file skipped in batch_read; use system_inspect(file_stat) or vision_inspect.");
      }
      const lines = rawBuf.length === 0 ? [] : rawBuf.toString("utf8").split(/\r?\n/);
      if (lines.length > 1 && lines[lines.length - 1] === "") lines.pop();
      if (lines.length === 0) {
        if (startLine > 1) {
          throw new Error(`Line range out of bounds: startLine (${startLine}) exceeds file length (0 lines).`);
        }
      } else if (startLine > lines.length) {
        throw new Error(`Line range out of bounds: startLine (${startLine}) exceeds file length (${lines.length} lines).`);
      }
      const slice = lines.slice(startLine - 1, endLine);
      const body = slice.map((l, idx) => `${startLine + idx}: ${l}`).join("\n");
      prepared.push({
        ok: true,
        filePath: resolved,
        startLine,
        endLine: lines.length === 0 ? 0 : Math.min(endLine, lines.length),
        totalLines: lines.length,
        body
      });
    } catch (err) {
      prepared.push({
        ok: false,
        filePath: item.filePath,
        error: err.message
      });
    }
  }

  // Max-min fairness (water-filling) so early large files never starve later entries
  const okEntries = prepared.filter((p) => p.ok);
  const totalRawChars = okEntries.reduce((sum, p) => sum + p.body.length, 0);
  const allocations = new Map();

  if (totalRawChars <= maxTotalChars) {
    for (const entry of okEntries) {
      allocations.set(entry, entry.body.length);
    }
  } else {
    const sorted = [...okEntries].sort((a, b) => a.body.length - b.body.length);
    let remaining = maxTotalChars;
    for (let i = 0; i < sorted.length; i++) {
      const entry = sorted[i];
      const remCount = sorted.length - i;
      const quota = Math.max(0, Math.floor(remaining / remCount));
      if (entry.body.length <= quota) {
        allocations.set(entry, entry.body.length);
        remaining -= entry.body.length;
      } else {
        allocations.set(entry, quota);
        remaining -= quota;
      }
    }
  }

  let totalReturnedChars = 0;
  const results = prepared.map((entry) => {
    if (!entry.ok) {
      return { ok: false, filePath: entry.filePath, error: entry.error };
    }
    const quota = allocations.get(entry) ?? 0;
    let content = entry.body;
    let truncated = false;
    if (entry.body.length > quota) {
      truncated = true;
      const maxSuffix = `\n... [fair-quota truncated: kept ${quota}/${entry.body.length} chars]`;
      if (quota <= maxSuffix.length) {
        content = entry.body.slice(0, Math.max(0, quota));
      } else {
        const sliceLimit = quota - maxSuffix.length;
        let cut = entry.body.slice(0, sliceLimit);
        const lastNl = cut.lastIndexOf("\n");
        if (lastNl > Math.floor(sliceLimit * 0.75)) {
          cut = cut.slice(0, lastNl);
        }
        content = `${cut}\n... [fair-quota truncated: kept ${cut.length}/${entry.body.length} chars]`;
        if (content.length > quota) {
          content = content.slice(0, quota);
        }
      }
    }
    totalReturnedChars += content.length;
    return {
      ok: true,
      filePath: entry.filePath,
      startLine: entry.startLine,
      endLine: entry.endLine,
      totalLines: entry.totalLines,
      truncated,
      content
    };
  });

  return { count: results.length, maxTotalChars, totalReturnedChars, results };
}

// 7. Atomic multi-file / multi-hunk surgical edit (preserves CRLF/LF & UTF-8 BOM, case-normalized on Windows, rollback on write failure)
export function batchEditSafe(edits, resolvePathSafe, { dryRun = false } = {}) {
  if (!Array.isArray(edits) || edits.length === 0) {
    throw new Error("edits array must be non-empty.");
  }
  if (edits.length > 20) {
    throw new Error("Maximum 20 edits per batch_edit call.");
  }

  // Stage 1: in-memory simulation across all files (atomic validation)
  const isWin = process.platform === "win32";
  const fileStates = new Map();
  const plan = [];

  for (let i = 0; i < edits.length; i++) {
    const e = edits[i];
    if (!e || typeof e.target !== "string" || !e.target.length) {
      throw new Error(`Edit #${i + 1}: target must be a non-empty string.`);
    }
    const resolved = resolvePathSafe(e.filePath);
    const stateKey = isWin ? resolved.toLowerCase() : resolved;
    if (!fileStates.has(stateKey)) {
      const rawBuf = fs.readFileSync(resolved);
      let origMode = null;
      try { origMode = fs.statSync(resolved).mode & 0o777; } catch {}
      const { hasBom, text: rawText } = decodeUtf8StrictOrThrow(resolved, rawBuf);
      const usesCrlf = rawText.includes("\r\n");
      const norm = rawText.replace(/\r\n/g, "\n");
      const sha256Before = crypto.createHash("sha256").update(rawBuf).digest("hex");
      fileStates.set(stateKey, { filePath: resolved, origBuf: rawBuf, origMode, sha256Before, hasBom, usesCrlf, norm, bytesBefore: rawBuf.length, editCount: 0 });
    }

    const st = fileStates.get(stateKey);
    if (e.expectedSha256 && st.sha256Before !== String(e.expectedSha256).trim().toLowerCase()) {
      throw new Error(`Edit #${i + 1} (${st.filePath}): SHA-256 conflict (expected ${e.expectedSha256}, actual ${st.sha256Before}).`);
    }
    const normTarget = e.target.replace(/\r\n/g, "\n");
    const normRep = (e.replacement ?? "").replace(/\r\n/g, "\n");
    const parts = st.norm.split(normTarget);
    const matchCount = parts.length - 1;
    let matchMode = "exact";

    if (matchCount === 0) {
      if (e.fuzzyMatch !== false && !e.replaceAll) {
        const fz = findUniqueTrimmedBlockMatch(st.norm, normTarget);
        if (fz.matches.length === 1) {
          const startIdx = fz.matches[0];
          const nonEmptyOffset = fz.targetLines.findIndex((l) => l.trim().length > 0);
          const refIdx = nonEmptyOffset >= 0 ? nonEmptyOffset : 0;
          const shiftedRep = applyIndentationShift(
            normRep,
            fz.rawLines[startIdx + refIdx] || "",
            fz.targetLines[refIdx] || ""
          );
          st.norm = [
            ...fz.rawLines.slice(0, startIdx),
            ...shiftedRep.split("\n"),
            ...fz.rawLines.slice(startIdx + fz.targetLines.length)
          ].join("\n");
          matchMode = "fuzzy-whitespace";
        } else {
          const hint = findClosestLineHint(st.norm, normTarget);
          const hintMsg = hint ? ` Closest line #${hint.line} (${Math.round(hint.score * 100)}%): ${hint.preview}` : "";
          throw new Error(`Edit #${i + 1} (${st.filePath}): target text not found.${hintMsg} Atomic batch aborted (no files modified).`);
        }
      } else {
        throw new Error(`Edit #${i + 1} (${st.filePath}): target text not found. Atomic batch aborted (no files modified).`);
      }
    } else if (matchCount > 1 && !e.replaceAll) {
      throw new Error(`Edit #${i + 1} (${st.filePath}): target matched ${matchCount} times; set replaceAll=true or provide more context. Atomic batch aborted.`);
    } else {
      st.norm = e.replaceAll ? parts.join(normRep) : (parts[0] + normRep + parts.slice(1).join(normTarget));
    }
    st.editCount += 1;
    plan.push({ index: i + 1, filePath: st.filePath, matchMode, replacedCount: e.replaceAll ? matchCount : 1 });
  }

  // Stage 2: prepare all outputs and create all backups BEFORE modifying any target file
  const preparedCommits = [];
  for (const st of fileStates.values()) {
    const outText = st.usesCrlf ? st.norm.replace(/\n/g, "\r\n") : st.norm;
    const outBuf = st.hasBom ? Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(outText, "utf8")]) : Buffer.from(outText, "utf8");
    const sha256After = crypto.createHash("sha256").update(outBuf).digest("hex");
    preparedCommits.push({ st, outBuf, sha256After, backupPath: null });
  }
  if (!dryRun) {
    for (const item of preparedCommits) {
      item.backupPath = saveEditBackup(item.st.filePath, item.st.origBuf);
    }
  }

  const filesSummary = [];
  const writtenBackups = [];
  try {
    for (const item of preparedCommits) {
      const { st, outBuf, sha256After, backupPath } = item;
      if (!dryRun) {
        atomicWriteFilePreserveMode(st.filePath, outBuf, st.origMode);
        writtenBackups.push({ filePath: st.filePath, origBuf: st.origBuf, origMode: st.origMode, backupPath });
      }
      filesSummary.push({
        filePath: st.filePath,
        editsApplied: st.editCount,
        preservedEol: st.usesCrlf ? "CRLF" : "LF",
        preservedBom: st.hasBom,
        bytesBefore: st.bytesBefore,
        bytesAfter: outBuf.length,
        sha256Before: st.sha256Before,
        sha256After,
        ...(!dryRun && backupPath ? { backupPath } : {})
      });
    }
  } catch (writeErr) {
    let rolledBack = 0;
    for (let i = writtenBackups.length - 1; i >= 0; i--) {
      try {
        atomicWriteFilePreserveMode(writtenBackups[i].filePath, writtenBackups[i].origBuf, writtenBackups[i].origMode);
        rolledBack++;
      } catch {}
    }
    throw new Error(`Batch write failed (${writeErr?.message || writeErr}); rolled back ${rolledBack}/${writtenBackups.length} previously written file(s).`);
  }

  return { ok: true, dryRun, totalEdits: plan.length, files: filesSummary, details: plan };
}

// 8. Zero-API-cost smart log compaction (preserves head + error/warning lines + tail)
export function compactLogSafe(rawText, { maxChars = 6000, headLines = 30, tailLines = 45 } = {}) {
  if (!rawText || typeof rawText !== "string") {
    return { compacted: false, originalChars: 0, text: "" };
  }
  if (rawText.length <= maxChars) {
    return { compacted: false, originalChars: rawText.length, text: rawText };
  }

  const lines = rawText.split(/\r?\n/);
  const total = lines.length;
  const keepIdx = new Set();

  for (let i = 0; i < Math.min(headLines, total); i++) keepIdx.add(i);
  for (let i = Math.max(0, total - tailLines); i < total; i++) keepIdx.add(i);

  const errRe = /\b(error|err!|exception|fatal|failed|failure|traceback|syntaxerror|typeerror|referenceerror|enoent|econnrefused|unhandled|exit code [1-9])\b|^--- FAIL:|^error\[E\d+\]:|error TS\d+:|^not ok \d+|^\s*FAILED\b|报错|失败|异常/i;
  let framework = "generic";
  if (/=== test session starts ===|^\d+\s+(?:passed|failed)\b.*\bin\s+[0-9.]+s\b/m.test(rawText)) framework = "pytest";
  else if (/^TAP version \d+|^# tests \d+|^not ok \d+/m.test(rawText)) framework = "node-test";
  else if (/error TS\d+:/m.test(rawText)) framework = "tsc";
  else if (/^--- FAIL:|^(?:ok|\?|FAIL)\s+\S+/m.test(rawText)) framework = "go-test";
  else if (/^error\[E\d+\]:/m.test(rawText)) framework = "cargo";
  else if (/^\s*(?:FAIL|PASS)\s+\S+/m.test(rawText)) framework = "vitest-jest";
  let errHits = 0;
  for (let i = headLines; i < Math.max(headLines, total - tailLines); i++) {
    if (errRe.test(lines[i])) {
      errHits++;
      if (i > 0) keepIdx.add(i - 1);
      keepIdx.add(i);
      if (i + 1 < total) keepIdx.add(i + 1);
      if (errHits >= 40) break;
    }
  }

  const sorted = [...keepIdx].sort((a, b) => a - b);
  const out = [];
  let prev = -1;
  for (const idx of sorted) {
    if (prev !== -1 && idx > prev + 1) {
      out.push(`... [omitted ${idx - prev - 1} lines] ...`);
    }
    out.push(`${idx + 1}: ${lines[idx]}`);
    prev = idx;
  }

  let text = out.join("\n");
  if (text.length > maxChars) {
    const half = Math.floor(maxChars / 2) - 40;
    if (half <= 0) {
      text = text.slice(0, Math.max(0, maxChars));
    } else {
      text = text.slice(0, half) + `\n... [trimmed ${text.length - maxChars} chars; set raw=true to inspect full log] ...\n` + text.slice(-half);
    }
  }

  return {
    compacted: true,
    framework,
    originalChars: rawText.length,
    originalLines: total,
    errorLinesMatched: errHits,
    text
  };
}

export function batchOutlineSafe(filePaths, resolvePathSafe, { maxItemsPerFile = 60, maxTotalChars = 16000 } = {}) {
  const prepared = [];
  for (const rawPath of filePaths) {
    try {
      const resolved = resolvePathSafe(rawPath);
      const res = codeOutlineSafe(resolved, { maxItems: maxItemsPerFile, maxChars: maxTotalChars });
      prepared.push({ ok: true, res });
    } catch (err) {
      prepared.push({ ok: false, filePath: rawPath, error: err?.message || String(err) });
    }
  }

  // Max-min fair water-filling quota so early large files never starve later files
  const okEntries = prepared.filter((p) => p.ok);
  const totalRaw = okEntries.reduce((sum, p) => sum + (p.res.outline || "").length, 0);
  const allocations = new Map();
  if (totalRaw <= maxTotalChars) {
    for (const p of okEntries) allocations.set(p, (p.res.outline || "").length);
  } else {
    const sorted = [...okEntries].sort((a, b) => (a.res.outline || "").length - (b.res.outline || "").length);
    let remaining = maxTotalChars;
    for (let i = 0; i < sorted.length; i++) {
      const p = sorted[i];
      const len = (p.res.outline || "").length;
      const quota = Math.max(0, Math.floor(remaining / (sorted.length - i)));
      if (len <= quota) {
        allocations.set(p, len);
        remaining -= len;
      } else {
        allocations.set(p, quota);
        remaining -= quota;
      }
    }
  }

  let usedChars = 0;
  let truncatedCount = 0;
  const suffix = "\n... [fair-quota outline truncated]";
  const results = prepared.map((p) => {
    if (!p.ok) return { filePath: p.filePath, ok: false, error: p.error };
    const quota = allocations.get(p) ?? 0;
    let outline = p.res.outline || "";
    let truncated = Boolean(p.res.truncated);
    if (outline.length > quota) {
      truncated = true;
      if (quota <= suffix.length) {
        outline = outline.slice(0, Math.max(0, quota));
      } else {
        const sliceLimit = quota - suffix.length;
        let cut = outline.slice(0, sliceLimit);
        const lastNl = cut.lastIndexOf("\n");
        if (lastNl > Math.floor(sliceLimit * 0.7)) cut = cut.slice(0, lastNl);
        outline = `${cut}${suffix}`;
        if (outline.length > quota) outline = outline.slice(0, quota);
      }
    }
    if (truncated) truncatedCount++;
    usedChars += outline.length;
    return { ok: true, ...p.res, truncated, outline };
  });

  return { count: results.length, usedChars, maxTotalChars, truncatedCount, results };
}

export function fsManageSafe({
  action,
  sourcePath,
  destPath,
  overwrite = false,
  backupOnDelete = true,
  trashDir,
  resolvePathSafe
}) {
  if (action === "restore_backup") {
    const backupDir = getEditBackupDir();
    const isWin = process.platform === "win32";
    const normCmp = (p) => (isWin ? p.toLowerCase() : p);
    let realBackupDir = path.resolve(backupDir);
    try { realBackupDir = fs.realpathSync(realBackupDir); } catch {}
    const backupRoot = normCmp(realBackupDir) + path.sep;
    const bk = path.resolve(String(sourcePath || ""));
    let realBk = bk;
    if (fs.existsSync(bk)) {
      try { realBk = fs.realpathSync(bk); } catch {}
    }
    if (!normCmp(realBk).startsWith(backupRoot) || !bk.toLowerCase().endsWith(".bak")) {
      throw new Error(`restore_backup only accepts .bak files inside the hub edit backup directory (${backupDir}).`);
    }
    if (!fs.existsSync(bk)) throw new Error(`Backup not found: ${bk}`);
    const verified = readAndVerifyEditBackup(bk);
    const originalPath = verified.originalPath;
    let originalMode = verified.originalMode;
    const target = resolvePathSafe(destPath || originalPath);
    if (!target) throw new Error("Unable to determine restore target; pass destPath.");
    if (originalMode === null && fs.existsSync(target)) {
      try { originalMode = fs.statSync(target).mode & 0o777; } catch {}
    }
    const preRestore = fs.existsSync(target) ? saveEditBackup(target, fs.readFileSync(target)) : null;
    atomicWriteFilePreserveMode(target, verified.buf, originalMode);
    return { ok: true, action, restoredFrom: bk, restoredTo: target, ...(preRestore ? { preRestoreBackup: preRestore } : {}) };
  }

  const src = resolvePathSafe(sourcePath);

  if (action === "mkdir") {
    fs.mkdirSync(src, { recursive: true });
    return { ok: true, action, path: src };
  }

  if (!fs.existsSync(src)) {
    throw new Error(`Source not found: ${src}`);
  }

  if (action === "delete") {
    if (backupOnDelete && trashDir) {
      const isWin = process.platform === "win32";
      const normCmp = (p) => (isWin ? p.toLowerCase() : p);
      const normSrc = normCmp(path.resolve(src));
      const normTrash = normCmp(path.resolve(trashDir));
      const normSrcWithSep = normSrc.endsWith(path.sep) ? normSrc : normSrc + path.sep;
      if (normTrash === normSrc || normTrash.startsWith(normSrcWithSep)) {
        throw new Error(`Refusing to backup-delete a directory containing trashDir (${trashDir}).`);
      }
      fs.mkdirSync(trashDir, { recursive: true });
      const baseName = path.basename(src);
      const trashTarget = path.join(trashDir, `${Date.now()}_${crypto.randomBytes(3).toString("hex")}_${baseName}`);
      try {
        fs.renameSync(src, trashTarget);
      } catch (err) {
        if (err?.code === "EXDEV") {
          fs.cpSync(src, trashTarget, { recursive: true });
          fs.rmSync(src, { recursive: true, force: true });
        } else {
          throw err;
        }
      }
      try {
        const now = new Date();
        fs.utimesSync(trashTarget, now, now);
      } catch {}
      return { ok: true, action, deleted: src, trashBackup: trashTarget };
    }
    fs.rmSync(src, { recursive: true, force: true });
    return { ok: true, action, deleted: src, permanent: true };
  }

  if (!destPath) {
    throw new Error(`destPath is required for action='${action}'`);
  }
  const dst = resolvePathSafe(destPath);
  const isWin = process.platform === "win32";
  const samePathExact = src === dst;
  const samePathFolded = isWin ? src.toLowerCase() === dst.toLowerCase() : samePathExact;

  if (samePathExact) {
    return { ok: true, action, source: src, destination: dst, noop: true };
  }
  const normSrcForNest = isWin ? path.resolve(src).toLowerCase() : path.resolve(src);
  const normDstForNest = isWin ? path.resolve(dst).toLowerCase() : path.resolve(dst);
  const normSrcPrefix = normSrcForNest.endsWith(path.sep) ? normSrcForNest : normSrcForNest + path.sep;
  if (normDstForNest.startsWith(normSrcPrefix)) {
    throw new Error(`Cannot ${action} a directory into its own subdirectory: ${src} -> ${dst}`);
  }
  if (!samePathFolded && fs.existsSync(dst) && !overwrite) {
    throw new Error(`Destination already exists (set overwrite=true to replace): ${dst}`);
  }
  fs.mkdirSync(path.dirname(dst), { recursive: true });

  if (action === "copy") {
    if (samePathFolded) {
      throw new Error(`Cannot copy a file onto itself: ${src}`);
    }
    fs.cpSync(src, dst, { recursive: true, force: overwrite });
    return { ok: true, action, source: src, destination: dst };
  }

  if (action === "move") {
    let backupDst = null;
    if (!samePathFolded && fs.existsSync(dst) && overwrite) {
      backupDst = `${dst}.hub_move_bak_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`;
      fs.renameSync(dst, backupDst);
    }
    try {
      try {
        fs.renameSync(src, dst);
      } catch (err) {
        if (err?.code === "EXDEV") {
          fs.cpSync(src, dst, { recursive: true, force: true });
          fs.rmSync(src, { recursive: true, force: true });
        } else {
          throw err;
        }
      }
      if (backupDst) {
        try { fs.rmSync(backupDst, { recursive: true, force: true }); } catch {}
      }
    } catch (moveErr) {
      if (backupDst && fs.existsSync(backupDst) && !fs.existsSync(dst)) {
        try { fs.renameSync(backupDst, dst); } catch {}
      }
      throw moveErr;
    }
    return { ok: true, action, source: src, destination: dst };
  }

  throw new Error(`Unsupported fs_manage action: ${action}`);
}

export async function runProjectDiagnostics({ projectDir, kind = "auto", timeoutMs = 45000 }) {
  if (!fs.existsSync(projectDir)) {
    throw new Error(`Project directory not found: ${projectDir}`);
  }

  const hasTsConfig = fs.existsSync(path.join(projectDir, "tsconfig.json"));
  const hasPkgJson = fs.existsSync(path.join(projectDir, "package.json"));
  let resolvedKind = kind;
  if (kind === "auto") {
    if (hasTsConfig) resolvedKind = "tsc";
    else if (hasPkgJson) resolvedKind = "node_syntax";
    else resolvedKind = "node_syntax";
  }

  const isWin = process.platform === "win32";
  const runNpxTool = async (toolName, toolArgs) => {
    const localBin = path.join(projectDir, "node_modules", ".bin", isWin ? `${toolName}.cmd` : toolName);
    if (isWin) {
      const binToRun = fs.existsSync(localBin) ? localBin : "npx";
      const argsToRun = fs.existsSync(localBin) ? toolArgs : ["--no-install", toolName, ...toolArgs];
      const psScript = "$a = @(); if ($env:HUB_DIAG_ARGS_JSON) { $a = @(ConvertFrom-Json $env:HUB_DIAG_ARGS_JSON) }; & $env:HUB_DIAG_BIN @a";
      const enc = Buffer.from(psScript, "utf16le").toString("base64");
      return await execPowershellAsync(
        ["-NoProfile", "-NonInteractive", "-EncodedCommand", enc],
        {
          cwd: projectDir,
          timeout: timeoutMs,
          env: { ...process.env, HUB_DIAG_BIN: binToRun, HUB_DIAG_ARGS_JSON: JSON.stringify(argsToRun) }
        }
      );
    }
    if (fs.existsSync(localBin)) {
      return await execManagedProcess(localBin, toolArgs, { cwd: projectDir, timeoutMs });
    }
    return await execManagedProcess("npx", ["--no-install", toolName, ...toolArgs], { cwd: projectDir, timeoutMs });
  };

  if (resolvedKind === "tsc") {
    try {
      const { stdout, stderr } = await runNpxTool("tsc", ["--noEmit", "--pretty", "false"]);
      return { ok: true, kind: "tsc", projectDir, errorCount: 0, output: (stdout || stderr || "0 errors").trim().slice(0, 6000) };
    } catch (err) {
      const combined = `${err.stdout || ""}\n${err.stderr || ""}`.trim();
      const errLines = combined.split(/\r?\n/).filter((l) => /error TS\d+:/i.test(l));
      return {
        ok: false,
        kind: "tsc",
        projectDir,
        errorCount: errLines.length || 1,
        diagnostics: errLines.slice(0, 60),
        rawTail: combined.slice(-4000)
      };
    }
  }

  if (resolvedKind === "eslint") {
    try {
      const { stdout, stderr } = await runNpxTool("eslint", [".", "--format", "compact"]);
      return { ok: true, kind: "eslint", projectDir, errorCount: 0, output: (stdout || stderr || "0 issues").trim().slice(0, 6000) };
    } catch (err) {
      const combined = `${err.stdout || ""}\n${err.stderr || ""}`.trim();
      const lines = combined.split(/\r?\n/).filter(Boolean);
      return {
        ok: false,
        kind: "eslint",
        projectDir,
        errorCount: lines.filter((l) => /Error -/i.test(l)).length || 1,
        diagnostics: lines.slice(0, 60)
      };
    }
  }

  if (resolvedKind === "node_syntax") {
    const found = findFilesSafe({ rootDir: projectDir, pattern: "*.*js", maxResults: 120 });
    const jsFiles = found.files.filter((f) => /\.(m?js|cjs)$/i.test(f)).slice(0, 80);
    const errors = [];
    const deadline = Date.now() + Math.max(5000, timeoutMs);
    for (const rel of jsFiles) {
      const remaining = deadline - Date.now();
      if (remaining <= 500) {
        errors.push({ file: rel, error: `Diagnostics timeout exceeded (${timeoutMs}ms)` });
        break;
      }
      const abs = path.join(projectDir, rel);
      try {
        await execFileAsync(process.execPath, ["--check", abs], { cwd: projectDir, timeout: Math.min(10000, remaining) });
      } catch (err) {
        errors.push({ file: rel, error: (err.stderr || err.message || "").trim().slice(0, 400) });
      }
    }
    return {
      ok: errors.length === 0,
      kind: "node_syntax",
      projectDir,
      filesChecked: jsFiles.length,
      errorCount: errors.length,
      diagnostics: errors.slice(0, 40)
    };
  }

  throw new Error(`Unsupported diagnostics kind: ${kind}`);
}

// =========================================================================
// v2.7.0 Batch Search, Parallel Checks, Project Bootstrap & Storage Hygiene
// =========================================================================

function trimStructuredSearchResult(kind, data, quota) {
  const fullJson = JSON.stringify({ kind, ok: true, ...data });
  if (fullJson.length <= quota) {
    return { item: { kind, ok: true, ...data }, size: fullJson.length };
  }
  const clone = { ...data, truncated: true };
  if (kind === "grep" && Array.isArray(data.matches)) {
    const kept = [];
    let used = 220;
    for (const m of data.matches) {
      if (used + m.length + 4 > quota && kept.length > 0) break;
      kept.push(m);
      used += m.length + 4;
    }
    clone.matches = kept;
    clone.matchCount = kept.length;
    clone.totalMatchesBeforeQuota = data.matches.length;
  } else if (kind === "find" && Array.isArray(data.files)) {
    const kept = [];
    let used = 220;
    for (const f of data.files) {
      if (used + f.length + 4 > quota && kept.length > 0) break;
      kept.push(f);
      used += f.length + 4;
    }
    clone.files = kept;
    clone.count = kept.length;
    clone.totalFilesBeforeQuota = data.files.length;
  } else if (kind === "git" && typeof data.output === "string") {
    const lim = Math.max(120, quota - 180);
    clone.output = data.output.slice(0, lim) + "\n... [fair-quota truncated]";
  }
  const outItem = { kind, ok: true, ...clone };
  return { item: outItem, size: JSON.stringify(outItem).length };
}

export async function batchSearchSafe(queries, resolvePathSafe, { maxTotalChars = 16000, rgPath = null } = {}) {
  const prepared = [];

  for (const q of queries) {
    try {
      const rootDir = resolvePathSafe(q.rootDir);
      let data;
      if (q.kind === "grep") {
        if (!q.query) throw new Error("query is required for kind='grep'");
        const grepArgs = {
          rgPath,
          rootDir,
          query: q.query,
          isRegex: typeof q.isRegex === "boolean" ? q.isRegex : undefined,
          caseSensitive: Boolean(q.caseSensitive),
          fileGlob: q.fileGlob || "*",
          maxResults: q.maxResults || 40,
          contextLines: q.contextLines || 0,
          filesOnly: Boolean(q.filesOnly)
        };
        data = grepSearchSmart(grepArgs);
      } else if (q.kind === "find") {
        data = findFilesSafe({
          rootDir,
          pattern: q.pattern || "*",
          maxResults: q.maxResults || 60
        });
      } else if (q.kind === "git") {
        const mode = q.mode || "status";
        const gitEnv = { ...process.env, GIT_TERMINAL_PROMPT: "0" };
        try {
          await execFileAsync("git", ["-C", rootDir, "rev-parse", "--is-inside-work-tree"], { cwd: rootDir, timeout: 4000, env: gitEnv });
        } catch {
          throw new Error(`not a git repository: ${rootDir}`);
        }
        let args = ["-C", rootDir];
        if (mode === "status") args.push("status", "--short", "-b");
        else if (mode === "diff_stat") args.push("diff", "--stat");
        else if (mode === "log") args.push("log", `-n${Math.min(20, q.maxResults || 10)}`, "--oneline");
        else throw new Error(`Unsupported git mode in batch_search: ${mode}`);
        const { stdout } = await execFileAsync("git", args, { cwd: rootDir, timeout: 10000, env: gitEnv });
        data = { rootDir, mode, output: (stdout || "").trim() };
      } else {
        throw new Error(`Unsupported batch_search kind: ${q.kind}`);
      }
      const rawSize = JSON.stringify({ kind: q.kind, ok: true, ...data }).length;
      prepared.push({ ok: true, kind: q.kind, data, rawSize });
    } catch (err) {
      const rawErr = String(err?.message || err || "Unknown error").replace(/\s+/g, " ").trim();
      const shortErr = rawErr.length > 500 ? rawErr.slice(0, 500) + "... [truncated]" : rawErr;
      const errObj = { kind: q.kind, ok: false, error: shortErr };
      prepared.push({ ok: false, kind: q.kind, errObj, rawSize: JSON.stringify(errObj).length });
    }
  }

  // Water-filling fair budget across all ok queries (never starves later queries or cuts invalid JSON)
  const okEntries = prepared.filter((p) => p.ok);
  const totalOkSize = okEntries.reduce((s, p) => s + p.rawSize, 0);
  const quotas = new Map();
  if (totalOkSize <= maxTotalChars) {
    for (const p of okEntries) quotas.set(p, p.rawSize);
  } else {
    const sorted = [...okEntries].sort((a, b) => a.rawSize - b.rawSize);
    let remaining = maxTotalChars;
    for (let i = 0; i < sorted.length; i++) {
      const p = sorted[i];
      const quota = Math.max(300, Math.floor(remaining / (sorted.length - i)));
      if (p.rawSize <= quota) {
        quotas.set(p, p.rawSize);
        remaining -= p.rawSize;
      } else {
        quotas.set(p, quota);
        remaining -= quota;
      }
    }
  }

  let usedChars = 0;
  const results = prepared.map((p) => {
    if (!p.ok) {
      usedChars += p.rawSize;
      return p.errObj;
    }
    const { item, size } = trimStructuredSearchResult(p.kind, p.data, quotas.get(p) ?? maxTotalChars);
    usedChars += size;
    return item;
  });

  return { count: results.length, usedChars, maxTotalChars, results };
}

export function buildShellInvocation(command, { tmpDir, prefix = "hub_sh" } = {}) {
  if (process.platform === "win32") {
    const ps = buildPowershellInvocation(command, { tmpDir, prefix });
    return { exe: "powershell.exe", ...ps };
  }
  const shellExe = fs.existsSync("/bin/bash") ? "/bin/bash" : "/bin/sh";
  const cmdStr = String(command || "");
  if (cmdStr.length <= 24000) {
    return {
      exe: shellExe,
      args: ["-c", cmdStr],
      tmpFile: null,
      mode: "posix-inline",
      cleanup: () => {}
    };
  }
  const dir = tmpDir || os.tmpdir();
  fs.mkdirSync(dir, { recursive: true });
  const tmpFile = path.join(dir, `${prefix}_${Date.now()}_${crypto.randomBytes(4).toString("hex")}.sh`);
  fs.writeFileSync(tmpFile, cmdStr, "utf8");
  return {
    exe: shellExe,
    args: [tmpFile],
    tmpFile,
    mode: "posix-file",
    cleanup: () => {
      try { fs.rmSync(tmpFile, { force: true }); } catch {}
    }
  };
}

export function prepareTempScriptFile({ runtime, code, esm = false, tmpDir }) {
  const dir = tmpDir || os.tmpdir();
  fs.mkdirSync(dir, { recursive: true });
  const ext = runtime === "python" ? ".py" : (esm ? ".mjs" : ".cjs");
  const filePath = path.join(dir, `hub_script_${Date.now()}_${crypto.randomBytes(4).toString("hex")}${ext}`);
  fs.writeFileSync(filePath, String(code || ""), "utf8");
  return {
    filePath,
    cleanup: () => {
      try { fs.rmSync(filePath, { force: true }); } catch {}
    }
  };
}

export async function runChecksSafe(checks, resolvePathSafe, { timeoutSec = 45, defaultCwd } = {}) {
  // Pre-validate all cwd paths before spawning any child process so an invalid cwd never orphans sibling checks
  const resolvedChecks = checks.map((chk, idx) => ({
    chk,
    idx,
    name: chk.name || `check_${idx + 1}`,
    cwd: resolvePathSafe(chk.cwd || defaultCwd || process.cwd())
  }));
  const settled = await Promise.all(
    resolvedChecks.map(async ({ chk, idx, name, cwd }) => {
      const t0 = Date.now();
      const inv = buildShellInvocation(chk.command, { prefix: `hub_chk_${idx}` });
      try {
        const { stdout, stderr } = await execManagedProcess(
          inv.exe,
          inv.args,
          { cwd, timeoutMs: (chk.timeoutSec || timeoutSec) * 1000, maxOutputBytes: 2 * 1024 * 1024 }
        );
        const combined = `${stdout || ""}\n${stderr || ""}`.trim();
        const compact = compactLogSafe(combined, { maxChars: 2000, headLines: 12, tailLines: 20 });
        return { name, ok: true, exitCode: 0, durationMs: Date.now() - t0, output: compact.text };
      } catch (err) {
        const combined = `${err.stdout || ""}\n${err.stderr || ""}\n${err.message || ""}`.trim();
        const compact = compactLogSafe(combined, { maxChars: 2500, headLines: 12, tailLines: 25 });
        return { name, ok: false, exitCode: err.code ?? 1, timedOut: Boolean(err.timedOut), durationMs: Date.now() - t0, output: compact.text };
      } finally {
        inv.cleanup();
      }
    })
  );
  const passedCount = settled.filter((r) => r.ok).length;
  return {
    allPassed: passedCount === settled.length,
    passedCount,
    failedCount: settled.length - passedCount,
    results: settled
  };
}

export async function projectBootstrapSafe(projectDir, { memoryPath, sidecarPath, maxChars = 14000 } = {}) {
  if (!fs.existsSync(projectDir)) {
    throw new Error(`Project directory not found: ${projectDir}`);
  }
  const projectName = path.basename(projectDir);
  const entries = fs.readdirSync(projectDir, { withFileTypes: true })
    .slice(0, 50)
    .map((e) => (e.isDirectory() ? `${e.name}/` : e.name));

  let git = null;
  if (fs.existsSync(path.join(projectDir, ".git"))) {
    try {
      const [st, lg] = await Promise.all([
        execFileAsync("git", ["-C", projectDir, "status", "--short", "-b"], { timeout: 5000 }),
        execFileAsync("git", ["-C", projectDir, "log", "-n5", "--oneline"], { timeout: 5000 })
      ]);
      git = {
        status: (st.stdout || "").trim().split(/\r?\n/).slice(0, 25),
        recentCommits: (lg.stdout || "").trim().split(/\r?\n/).filter(Boolean)
      };
    } catch {}
  }

  let pkg = null;
  const subPackageJsons = [];
  const pkgPath = path.join(projectDir, "package.json");
  if (fs.existsSync(pkgPath)) {
    try {
      const j = JSON.parse(fs.readFileSync(pkgPath, "utf8").replace(/^\uFEFF/, ""));
      pkg = { name: j.name, version: j.version, type: j.type, scripts: j.scripts || {} };
    } catch {}
  } else {
    // Scan 1st-level non-excluded subdirectories so monorepo / nested-hub layouts are visible without misrepresenting root packageJson
    try {
      for (const e of fs.readdirSync(projectDir, { withFileTypes: true })) {
        if (!e.isDirectory() || e.name.startsWith(".") || DEFAULT_EXCLUDES.has(e.name.toLowerCase())) continue;
        const subPkg = path.join(projectDir, e.name, "package.json");
        if (!fs.existsSync(subPkg)) continue;
        try {
          const j = JSON.parse(fs.readFileSync(subPkg, "utf8").replace(/^\uFEFF/, ""));
          subPackageJsons.push({ dir: e.name, name: j.name, version: j.version, type: j.type, scripts: j.scripts || {} });
          if (subPackageJsons.length >= 6) break;
        } catch {}
      }
    } catch {}
  }

  const readExcerpt = (filename, maxLines = 50) => {
    const p = path.join(projectDir, filename);
    if (!fs.existsSync(p)) return null;
    try {
      const lines = fs.readFileSync(p, "utf8").split(/\r?\n/);
      return lines.slice(0, maxLines).join("\n").slice(0, 2500);
    } catch {
      return null;
    }
  };

  const docs = {};
  for (const docName of ["AGENTS.md", "README.md", "CLAUDE.md"]) {
    const ex = readExcerpt(docName, 45);
    if (ex) docs[docName] = ex;
  }

  let memoryHits = [];
  try {
    const mem = localMemorySafe({ action: "search", query: projectName, memoryPath, sidecarPath });
    memoryHits = (mem.matches || []).slice(0, 15);
  } catch {}

  const out = {
    projectDir,
    projectName,
    topLevel: entries,
    git,
    packageJson: pkg,
    ...(subPackageJsons.length ? { subPackageJsons } : {}),
    docs,
    memoryHits
  };
  const raw = JSON.stringify(out);
  if (raw.length > maxChars) {
    out.docs = Object.fromEntries(Object.entries(docs).map(([k, v]) => [k, v.slice(0, 800)]));
  }
  return out;
}

// ---- Optional ripgrep fast path for grep_search (falls back to pure Node when unavailable) ----
let RG_PATH_CACHE;
export function resolveRipgrepPath(configured = "") {
  if (configured && fs.existsSync(configured)) return configured;
  if (RG_PATH_CACHE !== undefined) return RG_PATH_CACHE;
  RG_PATH_CACHE = null;
  try {
    const locator = process.platform === "win32" ? "where.exe" : "which";
    const r = spawnSync(locator, ["rg"], { encoding: "utf8", windowsHide: true, timeout: 3000 });
    if (r.status === 0) {
      const hit = r.stdout.split(/\r?\n/).map((s) => s.trim()).find((p) => p && fs.existsSync(p));
      if (hit) RG_PATH_CACHE = hit;
    }
  } catch {}
  if (!RG_PATH_CACHE && process.platform !== "win32") {
    for (const p of ["/opt/homebrew/bin/rg", "/usr/local/bin/rg", "/usr/bin/rg"]) {
      if (fs.existsSync(p)) { RG_PATH_CACHE = p; break; }
    }
  }
  return RG_PATH_CACHE;
}

export function grepSearchRipgrep({ rgPath, rootDir, query, isRegex = false, caseSensitive = false, fileGlob = "*", maxResults = 80, excludeDirs = [], filesOnly = false, maxScanMs = 15000 }) {
  if (!rgPath || !fs.existsSync(rootDir)) return null;
  const args = ["--no-heading", "--color", "never", "--no-ignore", "--encoding", "auto", "--max-filesize", "2M", "--max-columns", "400", "--max-columns-preview"];
  if (!caseSensitive) args.push("-i");
  if (!isRegex) args.push("-F");
  if (filesOnly) args.push("-l");
  else args.push("-n", "-m", String(Math.max(1, maxResults + 1)));
  for (const d of [...DEFAULT_EXCLUDES, ...excludeDirs]) args.push("--iglob", `!**/${d}/**`);
  args.push("--iglob", "!**/_backup*/**");
  const gLower = String(fileGlob || "*").toLowerCase();
  if (!gLower.includes("audit") && !gLower.includes(".log") && !gLower.includes(".jsonl")) {
    args.push("-g", "!audit.log", "-g", "!audit.jsonl");
  }
  const normGlob = normalizeGlobPattern(fileGlob);
  if (normGlob && normGlob !== "*") args.push("-g", normGlob);
  args.push("-e", query, "--", ".");
  const r = spawnSync(rgPath, args, { cwd: rootDir, encoding: "utf8", windowsHide: true, timeout: maxScanMs, maxBuffer: 16 * 1024 * 1024 });
  if (r.error || (r.status !== 0 && r.status !== 1)) return null;
  const lines = (r.stdout || "").split(/\r?\n/).filter(Boolean);
  const normRel = (p) => p.replace(/^\.[\\/]/, "").replace(/\\/g, "/");
  const matches = [];
  for (const line of lines) {
    if (matches.length >= maxResults) break;
    if (filesOnly) {
      matches.push(normRel(line));
      continue;
    }
    const m = line.match(/^(.*?):(\d+):(.*)$/);
    if (!m) continue;
    matches.push(`${normRel(m[1])}:${m[2]}: ${m[3].trim().slice(0, 220)}`);
  }
  const truncated = lines.length > matches.length;
  return { rootDir, query, matchCount: matches.length, engine: "ripgrep", truncated, ...(truncated ? { limitReason: "maxResults" } : {}), matches };
}

export function looksLikeRegexPattern(query) {
  const q = String(query || "");
  if (q.length < 2) return false;
  const hasAlternation = /[^\\|]\|[^|]/.test(q);
  const hasEscapedMeta = /\\[.sdwbSDWB()[\]+*?^$]/.test(q);
  const hasCharClass = /(^|[^\\])\[[^\]\s]{2,}\]/.test(q);
  let hasGroup = false;
  let inGroup = false;
  let sawPipeInGroup = false;
  for (let i = 0; i < q.length; i++) {
    const ch = q[i];
    if (ch === "\\") {
      i++;
      continue;
    }
    if (ch === "(") {
      inGroup = true;
      sawPipeInGroup = false;
    } else if (ch === "|" && inGroup) {
      sawPipeInGroup = true;
    } else if (ch === ")" && inGroup) {
      if (sawPipeInGroup) {
        hasGroup = true;
        break;
      }
      inGroup = false;
    }
  }
  if (!hasAlternation && !hasEscapedMeta && !hasCharClass && !hasGroup) return false;
  try {
    new RegExp(q);
    return true;
  } catch {
    return false;
  }
}

export function grepSearchSmart({
  rgPath = null,
  rootDir,
  query,
  isRegex,
  caseSensitive = false,
  fileGlob = "*",
  maxResults = 80,
  excludeDirs = [],
  contextLines = 0,
  filesOnly = false,
  maxScanMs = 15000
}) {
  const runOnce = (regexFlag) => {
    let res = null;
    if (rgPath && (!contextLines || contextLines === 0)) {
      res = grepSearchRipgrep({
        rgPath,
        rootDir,
        query,
        isRegex: regexFlag,
        caseSensitive,
        fileGlob,
        maxResults,
        excludeDirs,
        filesOnly,
        maxScanMs
      });
    }
    if (!res) {
      res = grepSearchSafe({
        rootDir,
        query,
        isRegex: regexFlag,
        caseSensitive,
        fileGlob,
        maxResults,
        excludeDirs,
        contextLines,
        filesOnly,
        maxScanMs
      });
    }
    return res;
  };

  if (typeof isRegex === "boolean") {
    return runOnce(isRegex);
  }

  const literalRes = runOnce(false);
  if (literalRes && literalRes.matchCount === 0 && looksLikeRegexPattern(query)) {
    try {
      const regexRes = runOnce(true);
      if (regexRes && regexRes.matchCount > 0) {
        return { ...regexRes, isRegex: true, autoRegexFallback: true };
      }
    } catch {}
  }
  return literalRes;
}

// =========================================================================
// Cross-Client Shared Memory Delta Sync & Auto Rolling Handoff Log
