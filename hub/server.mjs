#!/usr/bin/env node
import { StringDecoder } from "node:string_decoder";
import { fileURLToPath } from "node:url";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { AsyncLocalStorage } from "node:async_hooks";
import { spawn, spawnSync, execFile } from "node:child_process";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { configureCuaBridge, callCuaTool, getCuaStatus, closeCuaBridge } from "./cua-bridge.mjs";
import { configureDevtoolsBridge, callDevtoolsTool, getDevtoolsStatus, closeDevtoolsBridge, reconnectDevtoolsBridge } from "./devtools-bridge.mjs";
import {
  editFileSafe,
  findFilesSafe,
  grepSearchSafe,
  visionInspectGemini,
  detectProxyUrl,
  codeOutlineSafe,
  batchReadSafe,
  batchEditSafe,
  compactLogSafe,
  localMemorySafe,
  batchOutlineSafe,
  fsManageSafe,
  runProjectDiagnostics,
  batchSearchSafe,
  runChecksSafe,
  projectBootstrapSafe,
  pruneHubStorage,
  buildPowershellInvocation,
  buildShellInvocation,
  prepareTempScriptFile,
  configureEditBackupDir,
  resolveRipgrepPath,
  grepSearchRipgrep,
  grepSearchSmart,
  createSharedMemorySync,
  systemInspectSafe,
  formatBytesHuman,
  detectFileEncoding,
  formatLocalTimestamp,
  createCheckpointStore,
  notifyDesktop
} from "./local-tools.mjs";
import { createMcpHubManager, scanLocalMcpConfigs } from "./mcp-hub.mjs";
import {
  redactSecrets,
  redactMcpToolResult,
  resolvePathWithSecurity,
  evaluateToolPolicy,
  mergeSecurityProfile,
  createAuditLogger,
  createFileReceiptLedger,
  resolveResourceLockSlot,
  createClientResourceLocker
} from "./security-core.mjs";
import { runPreflight, maskUrl, DEFAULT_METRICS_PORT } from "./preflight.mjs";
import { ALL_TOOL_GROUP_NAMES, TOOL_GROUPS, normalizeToolGroups, isToolEnabledForGroups } from "./tools/tool-groups.mjs";
import { registerDesktopTools } from "./tools/desktop-tools.mjs";
import { registerBrowserTools } from "./tools/browser-tools.mjs";
import { registerSystemTools } from "./tools/system-tools.mjs";
import { registerAgentTaskTools } from "./tools/agent-task-tools.mjs";
import { registerPipelineTools } from "./tools/pipeline-tools.mjs";
import { registerTerminalTools } from "./tools/terminal-tools.mjs";
import { execPowershellAsync, atomicWriteFilePreserveMode, readAndVerifyEditBackup } from "./lib/exec-utils.mjs";
import { createTerminalSessionManager } from "./lib/terminal-sessions.mjs";
import {
  suggestClosestTools,
  computeToolMetrics,
  validatePolicyPatch,
  applyCorsHeaders,
  buildOpenApiSpec
} from "./lib/openapi-bridge.mjs";
import {
  createConfigStore,
  createExecutableResolver,
  readFileHeadUtf8
} from "./lib/runtime-cache.mjs";

const IS_WIN = process.platform === "win32";
const ROOT_DIR = path.dirname(fileURLToPath(import.meta.url));
let HUB_VERSION = "2.0.9";
try {
  const pkgJson = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, "package.json"), "utf8").replace(/^\uFEFF/, ""));
  if (pkgJson?.version) HUB_VERSION = String(pkgJson.version);
} catch {}

const IS_STDIO_MODE = process.argv.includes("--stdio") || process.env.MCP_TRANSPORT === "stdio";
const [
  { StdioServerTransport },
  { StreamableHTTPServerTransport },
  { createOAuth2Manager },
  { startAdminConsole }
] = IS_STDIO_MODE
  ? [await import("@modelcontextprotocol/sdk/server/stdio.js"), {}, {}, {}]
  : await Promise.all([
      Promise.resolve({}),
      import("@modelcontextprotocol/sdk/server/streamableHttp.js"),
      import("./oauth2.mjs"),
      import("./admin-console.mjs")
    ]);
const GITHUB_REPO = "441777523/gemini-local-master-hub";
const USER_HOME = process.env.USERPROFILE || process.env.HOME || "";
const LOCAL_APPDATA = process.env.LOCALAPPDATA || path.join(USER_HOME, "AppData", "Local");
const IS_NPM_PKG = ROOT_DIR.split(path.sep).includes("node_modules");
const DATA_DIR = path.resolve(
  process.env.GEMINI_HUB_DATA_DIR ||
  (IS_NPM_PKG && USER_HOME ? path.join(USER_HOME, ".gemini-local-master-hub") : ROOT_DIR)
);
const CONFIG_PATH = path.join(DATA_DIR, "config.json");
const TASKS_DIR = path.join(DATA_DIR, "tasks");
const TMP_CAPTURES_DIR = path.join(DATA_DIR, "tmp_captures");
const TRASH_DIR = path.join(DATA_DIR, "trash");
const AUDIT_LOG = path.join(DATA_DIR, "audit.log");
const BRAIN_DIR = path.join(USER_HOME, ".gemini", "antigravity", "brain");

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(TASKS_DIR, { recursive: true });
fs.mkdirSync(TMP_CAPTURES_DIR, { recursive: true });
const SPILL_DIR = path.join(DATA_DIR, "tmp_captures", "spills");
configureEditBackupDir(path.join(DATA_DIR, "edit_backups"));

function execFileAsync(exe, args, opts = {}) {
  const execOpts = {
    maxBuffer: opts?.maxBuffer ?? 8 * 1024 * 1024,
    windowsHide: true,
    shell: false
  };
  if (opts?.timeout !== undefined) execOpts.timeout = opts.timeout;
  if (opts?.cwd !== undefined) execOpts.cwd = opts.cwd;
  if (opts?.env !== undefined) execOpts.env = opts.env;
  if (opts?.encoding !== undefined) execOpts.encoding = opts.encoding;
  if (opts?.signal !== undefined) execOpts.signal = opts.signal;
  return new Promise((resolve, reject) => {
    execFile(exe, args, execOpts, (err, stdout, stderr) => {
      if (err) {
        err.stdout = stdout;
        err.stderr = stderr;
        reject(err);
      } else {
        resolve({ stdout, stderr });
      }
    });
  });
}

async function captureToTempPng({ pid, window_id }) {
  const file = path.join(TMP_CAPTURES_DIR, `cap_${Date.now()}_${crypto.randomBytes(3).toString("hex")}.png`);
  let res;
  if (pid && window_id) {
    res = await callCuaTool("get_window_state", {
      pid,
      window_id,
      include_accessibility_tree: false,
      include_screenshot: true,
      max_image_dimension: 0,
      screenshot_out_file: file
    });
  } else {
    res = await callCuaTool("get_desktop_state", {
      max_image_dimension: 0,
      screenshot_out_file: file
    });
  }
  if (res.isError || !fs.existsSync(file)) {
    const errText = res.content?.map((c) => c.text).filter(Boolean).join(" ") || "Screenshot capture failed";
    throw new Error(errText);
  }
  return file;
}

async function clickWithFallback({ pid, window_id, x, y, delivery_mode }) {
  const isWindow = Boolean(pid && window_id);
  const baseArgs = isWindow
    ? { pid, window_id, x, y, scope: "window", delivery_mode: delivery_mode || "background" }
    : { x, y, scope: "desktop", delivery_mode: delivery_mode || "foreground" };

  let clickRes = await callCuaTool("click", baseArgs);
  const msg = clickRes.content?.map((c) => c.text).filter(Boolean).join(" ") || "";
  if (clickRes.isError && !delivery_mode && /background_unavailable/i.test(msg)) {
    clickRes = await callCuaTool("click", { ...baseArgs, delivery_mode: "foreground" });
  }
  return clickRes;
}

function loadOrCreateConfig() {
  if (fs.existsSync(CONFIG_PATH)) {
    return JSON.parse(fs.readFileSync(CONFIG_PATH, "utf8").replace(/^\uFEFF/, ""));
  }
  const cfg = {
    host: "127.0.0.1",
    port: 28790,
    adminPort: 28791,
    disableAdminConsole: false,
    secretPath: `/mcp-${crypto.randomBytes(16).toString("hex")}`,
    bearerToken: crypto.randomBytes(24).toString("hex"),
    requireBearerHeader: false,
    authMode: "legacy",
    secretShield: true,
    sensitivePathGuard: true,
    readOnlyMode: false,
    disableShell: false,
    allowAllPaths: false,
    allowedRoots: [USER_HOME || process.cwd()],
    defaultWorkspaceDir: USER_HOME || process.cwd(),
    defaultCwd: USER_HOME || process.cwd(),
    tunnelMode: "",
    publicDomain: "",
    tunnelName: "gemini-hub",
    agyPath: IS_WIN ? path.join(LOCAL_APPDATA, "agy", "bin", "agy.exe") : "agy",
    agyStandardModel: "",
    agyHeavyModel: "",
    geminiCliPath: IS_WIN ? "gemini.cmd" : "gemini",
    geminiCliAuthMode: "auto",
    geminiCliDefaultModel: "",
    agents: {},
    cuaDriverPath: IS_WIN ? path.join(LOCAL_APPDATA, "Programs", "Cua", "cua-driver", "bin", "cua-driver.exe") : "",
    chromeDevtoolsBrowserUrl: "auto",
    cocosCreatorPath: "",
    safeCleanupScript: "",
    disableUpdateCheck: false,
    maxOutputChars: 32000
  };
  fs.writeFileSync(CONFIG_PATH, JSON.stringify(cfg, null, 2), "utf8");
  return cfg;
}

let config = loadOrCreateConfig();
const configStore = createConfigStore({
  configPath: CONFIG_PATH,
  initialConfig: config,
  minStatIntervalMs: 2000,
  onChange: (next) => {
    config = next;
  }
});

function syncConfigFromDiskIfChanged() {
  config = configStore.sync();
  return config;
}

const auditLogger = createAuditLogger({
  dataDir: DATA_DIR,
  getSecretShieldEnabled: () => config.secretShield !== false
});
const fileReceipts = createFileReceiptLedger({ dataDir: DATA_DIR });
const checkpointStore = createCheckpointStore({ dataDir: DATA_DIR });
const mcpHub = createMcpHubManager({
  getServersConfig: () => config.externalMcpServers || {},
  redactText: (s) => redactSecrets(s, { enabled: config.secretShield !== false }).text
});
const terminalSessions = createTerminalSessionManager({
  redactText: (s) => redactSecrets(s, { enabled: config.secretShield !== false }).text
});
const mcpCallContext = new AsyncLocalStorage();
const mcpRequestContext = new AsyncLocalStorage();
const resourceLocker = createClientResourceLocker({
  defaultStickyMs: Number(config.resourceLockStickyMs) || 15000
});
function getMemoryPaths() {
  const homeDir = process.env.USERPROFILE || process.env.HOME || "";
  const defaultMemDir = path.join(homeDir, ".gemini", "config", "plugins", "agy-memory", "memory");
  const memoryPath = config.memoryFilePath || path.join(defaultMemDir, "MEMORY.md");
  const sidecarPath = path.join(path.dirname(memoryPath), "MEMORY.gemini.md");
  const handoffPath = path.join(path.dirname(memoryPath), "MEMORY.handoff.md");
  return { memoryPath, sidecarPath, handoffPath };
}
const memorySync = createSharedMemorySync({
  dataDir: DATA_DIR,
  getMemoryPaths,
  sanitize: (s) => redactSecrets(s, { enabled: config.secretShield !== false }).text
});
const oauth2 = IS_STDIO_MODE
  ? null
  : createOAuth2Manager({
      dataDir: DATA_DIR,
      getConfig: () => config,
      onAudit: (tool, detail, meta) => {
        auditLogger.log(tool, detail, meta);
        if (!IS_STDIO_MODE && config.desktopNotifications !== false && (tool === "oauth_authorize_page" || tool === "oauth_token_issued")) {
          notifyDesktop("Gemini Hub OAuth 2.1", `OAuth event: ${tool}`);
        }
      }
    });

function updateConfigLive(patch = {}) {
  const prevPause = Boolean(config.pauseWrites);
  const currentOnDisk = readFreshConfigSafe({ bypassStatCache: true });
  const merged = { ...currentOnDisk, ...patch };
  const tmp = `${CONFIG_PATH}.tmp-${process.pid}-${crypto.randomBytes(4).toString("hex")}`;
  try {
    fs.writeFileSync(tmp, JSON.stringify(merged, null, 2), "utf8");
    fs.renameSync(tmp, CONFIG_PATH);
  } catch (err) {
    try { if (fs.existsSync(tmp)) fs.unlinkSync(tmp); } catch {}
    throw err;
  }
  config = configStore.commit(merged);
  if (!prevPause && Boolean(config.pauseWrites) && !IS_STDIO_MODE && config.desktopNotifications !== false) {
    notifyDesktop("Gemini Hub — Writes Paused (423)", "Emergency pauseWrites enabled; remote mutations are blocked.");
  }
  if (Object.prototype.hasOwnProperty.call(patch, "externalMcpServers")) {
    mcpHub.syncConfig();
    mcpHub.warmDirectServers().catch(() => {});
  }
  return config;
}

configureCuaBridge(config.cuaDriverPath, config.cuaSocketPath);
configureDevtoolsBridge({
  scriptPath: config.chromeDevtoolsScript || "",
  browserUrl: config.chromeDevtoolsBrowserUrl ?? "auto",
  wsEndpoint: config.chromeDevtoolsWsEndpoint || "",
  autoConnect: Boolean(config.chromeDevtoolsAutoConnect),
  channel: config.chromeDevtoolsChannel || "",
  fallbackToLaunch: config.chromeDevtoolsFallbackToLaunch !== false,
  userDataDir: config.chromeDevtoolsUserDataDir || "",
  isolated: Boolean(config.chromeDevtoolsIsolated)
});
function getDefaultWorkspace() {
  return config.defaultWorkspaceDir || (config.allowedRoots?.[0]) || USER_HOME || process.cwd();
}
function getDefaultCwd() {
  return config.defaultCwd || getDefaultWorkspace();
}
const DEFAULT_WORKSPACE = getDefaultWorkspace();
const DEFAULT_CWD = getDefaultCwd();
const AGY_BIN = config.agyPath || (IS_WIN ? path.join(LOCAL_APPDATA, "agy", "bin", "agy.exe") : "agy");
const GEMINI_CLI_BIN = config.geminiCliPath || (IS_WIN ? "gemini.cmd" : "gemini");

// ---- Automatic GitHub Release Update Checker (non-blocking, every 24h) ----
let updateState = {
  current: HUB_VERSION,
  latest: null,
  updateAvailable: false,
  releaseUrl: `https://github.com/${GITHUB_REPO}/releases/latest`,
  checkedAt: null
};

function compareSemver(a, b) {
  const pa = String(a || "").replace(/^v/i, "").split(".").map((n) => parseInt(n, 10) || 0);
  const pb = String(b || "").replace(/^v/i, "").split(".").map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < 3; i++) {
    if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) - (pb[i] || 0);
  }
  return 0;
}

async function checkForUpdates() {
  if (config.disableUpdateCheck) return updateState;
  try {
    const res = await fetch(`https://api.github.com/repos/${GITHUB_REPO}/releases/latest`, {
      headers: { Accept: "application/vnd.github+json", "User-Agent": `gemini-local-master-hub/${HUB_VERSION}` },
      signal: AbortSignal.timeout(8000)
    });
    if (!res.ok) return updateState;
    const j = await res.json();
    const latest = String(j.tag_name || "").replace(/^v/i, "").trim();
    if (latest) {
      const avail = compareSemver(latest, HUB_VERSION) > 0;
      updateState = {
        current: HUB_VERSION,
        latest,
        updateAvailable: avail,
        releaseUrl: j.html_url || updateState.releaseUrl,
        checkedAt: new Date().toISOString()
      };
      if (avail) {
        console.error(`\n[update] New version v${latest} available (current v${HUB_VERSION})! Run 'git pull' or download: ${updateState.releaseUrl}\n`);
      }
    }
  } catch {
    // Silent on offline or rate-limited environments
  }
  return updateState;
}

function audit(tool, detail, meta = {}) {
  const activeCall = mcpCallContext.getStore();
  if (activeCall && activeCall.toolName === tool) {
    activeCall.detail = detail;
    return null;
  }
  return auditLogger.log(tool, detail, meta);
}

function resolvePathSafe(targetPath) {
  syncConfigFromDiskIfChanged();
  return resolvePathWithSecurity(targetPath, {
    allowAllPaths: Boolean(config.allowAllPaths),
    allowedRoots: Array.isArray(config.allowedRoots) ? config.allowedRoots : [],
    sensitivePathGuard: config.sensitivePathGuard !== false,
    userHome: USER_HOME,
    dataDir: DATA_DIR,
    blockedPaths: Array.isArray(config.blockedPaths) ? config.blockedPaths : [],
    allowedSensitivePaths: Array.isArray(config.allowedSensitivePaths) ? config.allowedSensitivePaths : []
  });
}

function readTailLinesSafe(filePath, tailLines, maxWindowBytes = 512 * 1024) {
  const st = fs.statSync(filePath);
  if (st.size === 0) return [];
  const readBytes = Math.min(st.size, maxWindowBytes);
  const startPos = st.size - readBytes;
  const buf = Buffer.allocUnsafe(readBytes);
  const fd = fs.openSync(filePath, "r");
  try {
    fs.readSync(fd, buf, 0, readBytes, startPos);
  } finally {
    fs.closeSync(fd);
  }
  let text = buf.toString("utf8");
  if (startPos > 0) {
    const firstNl = text.indexOf("\n");
    if (firstNl >= 0) text = text.slice(firstNl + 1);
  }
  return text.trim().split(/\r?\n/).filter(Boolean).slice(-tailLines);
}

const READ_FILE_CACHE_MAX = 24;
const READ_FILE_CACHE_MAX_BYTES = 2 * 1024 * 1024;
const readFileLinesCache = new Map();
const READ_FILE_IMAGE_EXTS = new Set([".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif", ".ico"]);

function detectBufferEncodingQuick(buf) {
  if (!buf || buf.length === 0) return "utf-8";
  if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) return "utf-8-bom";
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) return "utf-16le";
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) return "utf-16be";
  const probe = buf.subarray(0, Math.min(buf.length, 4096));
  if (probe.includes(0)) return "binary";
  return "utf-8";
}

function getCachedLinesSlice(filePath, st, startLine, endLine) {
  const cached = readFileLinesCache.get(filePath);
  if (!cached || cached.mtimeMs !== st.mtimeMs || cached.size !== st.size) return null;
  // LRU touch
  readFileLinesCache.delete(filePath);
  readFileLinesCache.set(filePath, cached);
  return cached;
}

function putCachedLines(filePath, entry) {
  if (readFileLinesCache.size >= READ_FILE_CACHE_MAX && !readFileLinesCache.has(filePath)) {
    const oldest = readFileLinesCache.keys().next().value;
    if (oldest !== undefined) readFileLinesCache.delete(oldest);
  }
  readFileLinesCache.set(filePath, entry);
}

function sliceLinesWithValidation(allLines, startLine, endLine) {
  const s = Number(startLine);
  const eRaw = endLine !== undefined && endLine !== null ? Number(endLine) : (s + 249);
  if (!Number.isInteger(s) || s < 1) {
    throw new Error(`Invalid line range: startLine (${startLine}) must be an integer >= 1.`);
  }
  if (!Number.isInteger(eRaw) || eRaw < 1) {
    throw new Error(`Invalid line range: endLine (${endLine}) must be an integer >= 1.`);
  }
  if (eRaw < s) {
    throw new Error(`Invalid line range: endLine (${eRaw}) is less than startLine (${s}).`);
  }
  if (allLines.length === 0) {
    if (s > 1) {
      throw new Error(`Line range out of bounds: startLine (${s}) exceeds file length (0 lines).`);
    }
    return { startLine: 1, endLine: 0, totalLines: 0, totalLinesExact: true, lines: [] };
  }
  if (s > allLines.length) {
    throw new Error(`Line range out of bounds: startLine (${s}) exceeds file length (${allLines.length} lines).`);
  }
  const e = Math.min(allLines.length, eRaw);
  return {
    startLine: s,
    endLine: e,
    totalLines: allLines.length,
    totalLinesExact: true,
    lines: allLines.slice(s - 1, e)
  };
}

function readFileLineRangeSafe(filePath, startLine, endLine, maxFullReadBytes = 10 * 1024 * 1024) {
  const st = fs.statSync(filePath);
  if (!st.isFile()) {
    throw new Error(`Path is not a regular file: ${filePath}`);
  }
  const s = Number(startLine);
  const eRaw = endLine !== undefined && endLine !== null ? Number(endLine) : (s + 249);
  if (!Number.isInteger(s) || s < 1) {
    throw new Error(`Invalid line range: startLine (${startLine}) must be an integer >= 1.`);
  }
  if (!Number.isInteger(eRaw) || eRaw < 1) {
    throw new Error(`Invalid line range: endLine (${endLine}) must be an integer >= 1.`);
  }
  if (eRaw < s) {
    throw new Error(`Invalid line range: endLine (${eRaw}) is less than startLine (${s}).`);
  }
  if (st.size <= maxFullReadBytes) {
    if (st.size === 0) {
      if (s > 1) {
        throw new Error(`Line range out of bounds: startLine (${s}) exceeds file length (0 lines).`);
      }
      return { startLine: 1, endLine: 0, totalLines: 0, totalLinesExact: true, lines: [] };
    }
    const allLines = fs.readFileSync(filePath, "utf8").split(/\r?\n/);
    if (allLines.length > 1 && allLines[allLines.length - 1] === "") allLines.pop();
    if (s > allLines.length) {
      throw new Error(`Line range out of bounds: startLine (${s}) exceeds file length (${allLines.length} lines).`);
    }
    const e = Math.min(allLines.length, eRaw);
    return {
      startLine: s,
      endLine: e,
      totalLines: allLines.length,
      totalLinesExact: true,
      lines: allLines.slice(s - 1, e)
    };
  }
  // Streaming chunk scan for oversized (>10MB) files so we never OOM on giant logs
  const e = eRaw;
  const collected = [];
  const decoder = new StringDecoder("utf8");
  const CHUNK = 256 * 1024;
  const MAX_SCAN_BYTES = 16 * 1024 * 1024;
  const buf = Buffer.allocUnsafe(CHUNK);
  let pos = 0;
  let lineNo = 1;
  let leftover = "";
  let hitScanLimit = false;
  const fd = fs.openSync(filePath, "r");
  try {
    while (pos < st.size && lineNo <= e) {
      if (pos >= MAX_SCAN_BYTES) {
        hitScanLimit = true;
        break;
      }
      const n = fs.readSync(fd, buf, 0, Math.min(CHUNK, st.size - pos), pos);
      if (n <= 0) break;
      pos += n;
      const chunkStr = leftover + decoder.write(buf.subarray(0, n));
      const parts = chunkStr.split(/\r?\n/);
      leftover = parts.pop() || "";
      for (const ln of parts) {
        if (lineNo >= s && lineNo <= e) collected.push(ln);
        lineNo++;
        if (lineNo > e) break;
      }
    }
    if (pos >= st.size) leftover += decoder.end();
    if (!hitScanLimit && pos >= st.size && leftover.length > 0 && lineNo >= s && lineNo <= e) {
      collected.push(leftover);
      lineNo++;
    }
  } finally {
    fs.closeSync(fd);
  }
  if (!hitScanLimit && s > lineNo - 1) {
    throw new Error(`Line range out of bounds: startLine (${s}) exceeds file length (${lineNo - 1} lines).`);
  }
  return {
    startLine: s,
    endLine: Math.min(e, s + Math.max(0, collected.length - 1)),
    totalLines: hitScanLimit ? `>${lineNo - 1} (file ${(st.size / (1024 * 1024)).toFixed(1)}MB; scan capped at 16MB)` : lineNo - 1,
    totalLinesExact: false,
    lines: collected
  };
}

const tasks = new Map();
const taskProcesses = new Map();
const activeTaskCancels = new Map();
const cocosProjectLocks = new Map();
const MAX_CACHED_TASKS = 200;

function pruneTaskCache() {
  if (tasks.size <= MAX_CACHED_TASKS) return;
  for (const [id, t] of tasks) {
    if (tasks.size <= MAX_CACHED_TASKS) break;
    if (!taskProcesses.has(id) && !activeTaskCancels.has(id) && t?.status !== "running") {
      tasks.delete(id);
    }
  }
}

function isValidTaskId(taskId) {
  return typeof taskId === "string" && /^[a-zA-Z0-9_-]{3,80}$/.test(taskId);
}

function saveTask(task) {
  tasks.set(task.id, task);
  pruneTaskCache();
  fs.writeFileSync(path.join(TASKS_DIR, `${task.id}.json`), JSON.stringify(task, null, 2), "utf8");
}

function reconcileTaskIfDead(task) {
  if (!task || task.status !== "running") return task;
  if (taskProcesses.has(task.id) || activeTaskCancels.has(task.id)) return task;
  const file = path.join(TASKS_DIR, `${task.id}.json`);
  try {
    if (fs.existsSync(file)) {
      const disk = JSON.parse(fs.readFileSync(file, "utf8"));
      if (disk && disk.status !== "running") {
        tasks.set(task.id, disk);
        return disk;
      }
      if (disk) task = disk;
    }
  } catch {}
  if (task.pid && isPidAlive(task.pid)) return task;
  task.status = "orphaned";
  task.finishedAt = task.finishedAt || new Date().toISOString();
  try {
    saveTask(task);
  } catch {}
  return task;
}

function loadTask(taskId) {
  if (!isValidTaskId(taskId)) return null;
  if (tasks.has(taskId) && (taskProcesses.has(taskId) || activeTaskCancels.has(taskId))) {
    return reconcileTaskIfDead(tasks.get(taskId));
  }
  const file = path.join(TASKS_DIR, `${taskId}.json`);
  if (fs.existsSync(file)) {
    try {
      const t = JSON.parse(fs.readFileSync(file, "utf8"));
      tasks.set(taskId, t);
      pruneTaskCache();
      return reconcileTaskIfDead(t);
    } catch {
      return null;
    }
  }
  if (tasks.has(taskId)) return reconcileTaskIfDead(tasks.get(taskId));
  return null;
}

function isPidAlive(pid) {
  if (!pid || typeof pid !== "number" || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === "EPERM";
  }
}

async function killProcessTree(pid, child = null) {
  let killed = false;
  if (pid && process.platform === "win32") {
    try {
      await execFileAsync("taskkill.exe", ["/PID", String(pid), "/T", "/F"], { timeout: 10000 });
      killed = true;
    } catch {
      // Fallback below if process already exited or taskkill failed
    }
  }
  if (!killed && child) {
    try {
      killed = child.kill("SIGKILL");
    } catch {}
  } else if (!killed && pid && process.platform !== "win32") {
    try {
      process.kill(pid, "SIGKILL");
      killed = true;
    } catch {}
  }
  return killed;
}

function resolveWindowsSpawn(exe, args = []) {
  if (process.platform === "win32" && /\.(cmd|bat)$/i.test(String(exe || ""))) {
    const psScript = "$a = @(); if ($env:HUB_SPAWN_ARGS_JSON) { $a = @(ConvertFrom-Json $env:HUB_SPAWN_ARGS_JSON) }; & $env:HUB_SPAWN_BIN @a; exit $LASTEXITCODE";
    return {
      exe: "powershell.exe",
      args: ["-NoProfile", "-NonInteractive", "-EncodedCommand", Buffer.from(psScript, "utf16le").toString("base64")],
      extraEnv: {
        HUB_SPAWN_BIN: String(exe),
        HUB_SPAWN_ARGS_JSON: JSON.stringify(args || [])
      }
    };
  }
  return { exe, args, extraEnv: null };
}

function supportsWindowsSandbox() {
  if (process.platform !== "win32") return true;
  const parts = os.release().split(".").map((n) => parseInt(n, 10) || 0);
  // Antigravity --mode auto sandboxing requires Windows 11 24H2 (build 26100+)
  return (parts[0] || 0) > 10 || (parts[2] || 0) >= 26100;
}

function resolveAgyEffort(model, requestedEffort) {
  const m = String(model || "").trim().match(/-(low|medium|high|xhigh|max)$/i);
  if (m) {
    const baked = m[1].toLowerCase();
    const req = requestedEffort ? String(requestedEffort).toLowerCase() : null;
    return {
      passEffort: false,
      effectiveEffort: baked,
      note: req && req !== baked
        ? `Omitted --effort=${req} because model "${model}" already embeds effort "${baked}".`
        : null
    };
  }
  return {
    passEffort: true,
    effectiveEffort: requestedEffort || "medium",
    note: null
  };
}

function readFreshConfigSafe(opts = {}) {
  config = configStore.readFresh(opts);
  return config;
}

const executableResolver = createExecutableResolver({
  platform: process.platform,
  env: process.env,
  userHome: USER_HOME
});

function getFreshPathDirs() {
  return executableResolver.getFreshPathDirs();
}

function mergeFreshPath(envPath = "") {
  return executableResolver.mergeFreshPath(envPath);
}

// Resolve patterns like C:\...\bin\*\codex.exe (single '*' segment), picking the newest match
function resolveGlobCandidate(patterns) {
  return executableResolver.resolveGlobCandidate(patterns);
}

function resolveExecutablePath(cmdOrPath) {
  return executableResolver.resolveExecutablePath(cmdOrPath);
}

function resolveCmdShimTarget(resolvedBin, knownRelJsPaths = []) {
  if (!resolvedBin) return null;
  if (process.platform === "win32" && /\.(cmd|bat)$/i.test(resolvedBin)) {
    const binDir = path.dirname(resolvedBin);
    for (const rel of knownRelJsPaths) {
      const candidate = path.resolve(binDir, rel);
      if (fs.existsSync(candidate)) {
        return { exe: process.execPath, argsPrefix: [candidate], unwrapped: "node-known" };
      }
    }
    try {
      const st = fs.statSync(resolvedBin);
      if (st.size <= 4096) {
        const text = fs.readFileSync(resolvedBin, "utf8");
        const exeMatch = text.match(/^\s*["']?%dp0%[\\/]([^"'\r\n]+?\.(?:exe|com))["']?\s+%\*\s*$/im);
        if (exeMatch) {
          const exePath = path.resolve(binDir, exeMatch[1]);
          if (fs.existsSync(exePath)) {
            return { exe: exePath, argsPrefix: [], unwrapped: "exe-shim" };
          }
        }
        const jsMatch = text.match(/["']?%_prog%["']?\s+["']?%dp0%[\\/]([^"'\r\n]+?)["']?\s+%\*\s*$/im);
        if (jsMatch) {
          const jsPath = path.resolve(binDir, jsMatch[1]);
          if (fs.existsSync(jsPath) && fs.statSync(jsPath).isFile()) {
            return { exe: process.execPath, argsPrefix: [jsPath], unwrapped: "node-shim" };
          }
        }
        // DeepSeek Harness (dsh) launcher: Electron-as-node + bundled cli.js
        if (/DeepSeek Harness\.exe/i.test(text) && /dsh-desktop-host/i.test(text)) {
          const hostExe = path.resolve(binDir, "..", "..", "..", "..", "DeepSeek Harness.exe");
          const rel = ["dsh", "node_modules", "@deepseek-ai", "dsh-desktop-host", "lib", "cli.js"];
          const entryCandidates = [
            path.resolve(binDir, "..", "..", "..", "app.asar", ...rel),
            path.resolve(binDir, "..", "..", "..", "app.asar.unpacked", ...rel),
            path.resolve(binDir, "..", "..", "..", "app", ...rel)
          ];
          const entry = entryCandidates.find((p) => fs.existsSync(p)) || entryCandidates[0];
          if (fs.existsSync(hostExe)) {
            return { exe: hostExe, argsPrefix: ["--expose-internals", entry], env: { ELECTRON_RUN_AS_NODE: "1" }, unwrapped: "dsh-electron" };
          }
        }
      }
    } catch {}
  }
  return { exe: resolvedBin, argsPrefix: [], unwrapped: "direct" };
}

function detectGeminiCliAuth(cfg = config) {
  const rawMode = String(cfg.geminiCliAuthMode || process.env.GEMINI_CLI_AUTH_MODE || "auto").trim().toLowerCase();
  const mode = ["auto", "oauth", "api_key"].includes(rawMode) ? rawMode : "auto";
  const oauthCredsPath = USER_HOME ? path.join(USER_HOME, ".gemini", "oauth_creds.json") : "";
  const settingsPath = USER_HOME ? path.join(USER_HOME, ".gemini", "settings.json") : "";
  const hasOauthCreds = Boolean(oauthCredsPath) && fs.existsSync(oauthCredsPath);
  let selectedType = "";
  try {
    if (settingsPath && fs.existsSync(settingsPath)) {
      const s = JSON.parse(fs.readFileSync(settingsPath, "utf8").replace(/^\uFEFF/, ""));
      selectedType = String(s?.security?.auth?.selectedType || "").trim().toLowerCase();
    }
  } catch {}
  const explicitCliKey = String(cfg.geminiCliApiKey || process.env.GEMINI_CLI_API_KEY || "").trim();
  const fallbackKey = String(cfg.geminiApiKey || process.env.GEMINI_API_KEY || "").trim();
  const apiKey = explicitCliKey || fallbackKey;

  if (mode === "oauth") {
    return { ok: true, authMode: "oauth", apiKey: "", hasOauthCreds, selectedType };
  }
  if (mode === "api_key") {
    if (!apiKey) {
      return {
        ok: false,
        authMode: "api_key",
        error: "geminiCliAuthMode is 'api_key' but GEMINI_CLI_API_KEY / GEMINI_API_KEY is not configured in config.json or environment variables."
      };
    }
    return { ok: true, authMode: "api_key", apiKey, hasOauthCreds, selectedType };
  }
  if (selectedType === "oauth-personal" || (hasOauthCreds && !explicitCliKey && selectedType !== "gemini-api-key")) {
    return { ok: true, authMode: "oauth", apiKey: "", hasOauthCreds, selectedType };
  }
  if (apiKey) {
    return { ok: true, authMode: "api_key", apiKey, hasOauthCreds, selectedType };
  }
  if (hasOauthCreds) {
    return { ok: true, authMode: "oauth", apiKey: "", hasOauthCreds, selectedType };
  }
  return {
    ok: false,
    authMode: "none",
    error: "Gemini CLI has neither Google OAuth credentials (~/.gemini/oauth_creds.json) nor GEMINI_CLI_API_KEY / GEMINI_API_KEY configured. Either run 'gemini' once in a terminal to sign in with Google OAuth (free high quota), or configure geminiCliApiKey / GEMINI_API_KEY."
  };
}

const BUILTIN_AGENT_PRESETS = {
  agy: {
    label: "Antigravity CLI",
    description: "Google Antigravity local CLI agent (agy.exe) for complex coding, GUI & multi-step workflows.",
    commandCandidates: [path.join(LOCAL_APPDATA, "agy", "bin", "agy.exe"), "agy.exe", "agy"],
    builtinRunner: "agy",
    defaultEnabledLegacy: true,
    timeoutSec: 600
  },
  gemini: {
    label: "Gemini CLI",
    description: "Official @google/gemini-cli for repo inspection, docs, scripts & coding (supports Google OAuth or API key).",
    commandCandidates: ["gemini.cmd", "gemini"],
    builtinRunner: "gemini",
    defaultEnabledLegacy: true,
    timeoutSec: 180
  },
  claude: {
    label: "Claude Code CLI",
    description: "Anthropic Claude Code CLI (claude -p) for autonomous multi-file coding, debugging & refactoring.",
    commandCandidates: ["claude.cmd", "claude.exe", "claude"],
    args: ["-p", "{{prompt}}", "--output-format", "text", "--dangerously-skip-permissions", "--no-session-persistence"],
    modelFlag: "--model",
    timeoutSec: 300
  },
  codex: {
    label: "OpenAI Codex CLI",
    description: "OpenAI Codex CLI (codex exec) for autonomous coding and repository tasks.",
    commandCandidates: ["codex.cmd", "codex.exe", "codex"],
    globCandidates: [path.join(LOCAL_APPDATA, "OpenAI", "Codex", "bin", "*", "codex.exe")],
    args: ["exec", "--skip-git-repo-check", "{{prompt}}"],
    modelFlag: "--model",
    timeoutSec: 300
  },
  cline: {
    label: "Cline CLI",
    description: "Cline terminal coding agent (cline -y) for automated code edits and checks.",
    commandCandidates: ["cline-cli.exe", "cline.cmd", "cline"],
    args: ["-y", "{{prompt}}"],
    modelFlag: "--model",
    timeoutSec: 300
  },
  opencode: {
    label: "OpenCode CLI",
    description: "OpenCode CLI (opencode run) for multi-provider autonomous coding.",
    commandCandidates: ["opencode.cmd", "opencode.exe", "opencode"],
    args: ["run", "{{prompt}}"],
    modelFlag: "--model",
    timeoutSec: 300
  },
  aider: {
    label: "Aider CLI",
    description: "Aider git-aware coding CLI (aider --yes-always --message) for targeted code changes.",
    commandCandidates: ["aider.exe", "aider"],
    args: ["--yes-always", "--no-auto-commits", "--message", "{{prompt}}"],
    modelFlag: "--model",
    timeoutSec: 300
  },
  dsh: {
    label: "DSH Headless CLI",
    description: "DeepSeek Harness headless CLI (dsh headless) for local autonomous tasks.",
    commandCandidates: ["dsh.cmd", "dsh.exe", "dsh"],
    args: ["headless", "{{prompt}}"],
    modelFlag: "",
    timeoutSec: 300
  }
};

const AGENT_REGISTRY_CACHE_TTL_MS = 30_000;
let agentRegistryCache = { at: 0, configVersion: -1, envPath: "", value: null };

function buildAgentRegistry() {
  const liveCfg = readFreshConfigSafe();
  const cfgVersion = configStore.getVersion();
  const envPath = String(process.env.PATH || process.env.Path || "");
  const now = Date.now();
  if (
    agentRegistryCache.value &&
    agentRegistryCache.configVersion === cfgVersion &&
    agentRegistryCache.envPath === envPath &&
    now - agentRegistryCache.at < AGENT_REGISTRY_CACHE_TTL_MS
  ) {
    return agentRegistryCache.value;
  }
  const userAgents = (liveCfg.agents && typeof liveCfg.agents === "object" && !Array.isArray(liveCfg.agents))
    ? liveCfg.agents
    : {};
  // Presence of an 'agents' key (even {}) means the user manages agents explicitly; only legacy configs without the key keep agy/gemini enabled
  const hasExplicitAgentsBlock = Object.prototype.hasOwnProperty.call(liveCfg || {}, "agents");
  const entries = {};

  for (const [id, preset] of Object.entries(BUILTIN_AGENT_PRESETS)) {
    const ov = (userAgents[id] && typeof userAgents[id] === "object") ? userAgents[id] : {};
    const legacyPath = id === "agy"
      ? (liveCfg.agyPath || AGY_BIN)
      : (id === "gemini" ? (liveCfg.geminiCliPath || GEMINI_CLI_BIN) : "");
    const configuredCmd = String(ov.command || legacyPath || "").trim();
    const candidates = configuredCmd
      ? [configuredCmd, ...preset.commandCandidates.filter((c) => c !== configuredCmd)]
      : preset.commandCandidates;
    let resolvedCommand = null;
    for (const c of candidates) {
      const hit = resolveExecutablePath(c);
      if (hit) {
        resolvedCommand = hit;
        break;
      }
    }
    if (!resolvedCommand && Array.isArray(preset.globCandidates)) {
      resolvedCommand = resolveGlobCandidate(preset.globCandidates);
    }
    const enabled = typeof ov.enabled === "boolean"
      ? ov.enabled
      : (!hasExplicitAgentsBlock && Boolean(preset.defaultEnabledLegacy));
    const defaultModel = String(
      ov.defaultModel ??
      (id === "agy" ? (liveCfg.agyStandardModel || "") : id === "gemini" ? (liveCfg.geminiCliDefaultModel || "") : "")
    ).trim();
    entries[id] = {
      id,
      custom: false,
      enabled,
      installed: Boolean(resolvedCommand),
      label: String(ov.label || preset.label),
      description: String(ov.description || preset.description),
      command: configuredCmd || preset.commandCandidates[0],
      resolvedCommand,
      builtinRunner: Array.isArray(ov.args) ? null : (preset.builtinRunner || null),
      args: Array.isArray(ov.args) ? ov.args.map(String) : (preset.args ? [...preset.args] : []),
      modelFlag: typeof ov.modelFlag === "string" ? ov.modelFlag : (preset.modelFlag || ""),
      defaultModel,
      extraArgs: Array.isArray(ov.extraArgs) ? ov.extraArgs.map(String) : [],
      allowExtraArgs: Boolean(ov.allowExtraArgs),
      env: (ov.env && typeof ov.env === "object") ? ov.env : {},
      stripEnv: Array.isArray(ov.stripEnv) ? ov.stripEnv.map(String) : [],
      injectProxy: ov.injectProxy !== false,
      timeoutSec: Number(ov.timeoutSec) > 0 ? Number(ov.timeoutSec) : (preset.timeoutSec || 300)
    };
  }

  for (const [id, rawOv] of Object.entries(userAgents)) {
    if (entries[id] || !rawOv || typeof rawOv !== "object") continue;
    const safeId = String(id).trim();
    if (!/^[a-zA-Z0-9._-]{1,40}$/.test(safeId)) continue;
    const configuredCmd = String(rawOv.command || "").trim();
    const resolvedCommand = configuredCmd ? resolveExecutablePath(configuredCmd) : null;
    entries[safeId] = {
      id: safeId,
      custom: true,
      enabled: rawOv.enabled !== false,
      installed: Boolean(resolvedCommand),
      label: String(rawOv.label || safeId),
      description: String(rawOv.description || "User-configured custom CLI agent."),
      command: configuredCmd,
      resolvedCommand,
      builtinRunner: null,
      args: Array.isArray(rawOv.args) ? rawOv.args.map(String) : ["{{prompt}}"],
      modelFlag: typeof rawOv.modelFlag === "string" ? rawOv.modelFlag : "",
      defaultModel: String(rawOv.defaultModel || "").trim(),
      extraArgs: Array.isArray(rawOv.extraArgs) ? rawOv.extraArgs.map(String) : [],
      allowExtraArgs: Boolean(rawOv.allowExtraArgs),
      env: (rawOv.env && typeof rawOv.env === "object") ? rawOv.env : {},
      stripEnv: Array.isArray(rawOv.stripEnv) ? rawOv.stripEnv.map(String) : [],
      injectProxy: rawOv.injectProxy !== false,
      timeoutSec: Number(rawOv.timeoutSec) > 0 ? Number(rawOv.timeoutSec) : 300
    };
  }

  const result = { liveCfg, entries };
  agentRegistryCache = { at: now, configVersion: cfgVersion, envPath, value: result };
  return result;
}

const SKILL_META_CACHE = new Map();
const MAX_SKILL_META_CACHE = 512;

function collectLocalSkills(liveCfg = config) {
  const home = USER_HOME;
  const dirs = new Set();
  const custom = Array.isArray(liveCfg.skillDirs) ? liveCfg.skillDirs : [];
  for (const d of custom) if (d) dirs.add(path.resolve(String(d)));
  if (home) {
    for (const rel of [
      [".agents", "skills"],
      [".claude", "skills"],
      [".codex", "skills"],
      [".dsh", "skills"],
      [".gemini", "skills"],
      [".gemini", "antigravity", "skills"]
    ]) dirs.add(path.join(home, ...rel));
    const pluginRoot = path.join(home, ".gemini", "config", "plugins");
    try {
      for (const p of fs.readdirSync(pluginRoot, { withFileTypes: true })) {
        if (p.isDirectory()) dirs.add(path.join(pluginRoot, p.name, "skills"));
      }
    } catch {}
  }
  const skills = [];
  const seen = new Set();
  for (const dir of dirs) {
    let entries = [];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
    for (const e of entries) {
      if (!e.name.startsWith(".") && (e.isDirectory() || e.isSymbolicLink())) {
        // Junctions/symlinks report isDirectory()=false on Windows; resolve via stat
      } else {
        continue;
      }
      const full = path.join(dir, e.name);
      if (e.isSymbolicLink()) {
        try { if (!fs.statSync(full).isDirectory()) continue; } catch { continue; }
      }
      const skillFile = path.join(full, "SKILL.md");
      let st;
      try {
        st = fs.statSync(skillFile);
        if (!st.isFile()) continue;
      } catch {
        continue;
      }
      let cached = SKILL_META_CACHE.get(skillFile);
      if (!cached || cached.mtimeMs !== st.mtimeMs || cached.size !== st.size) {
        let name = e.name;
        let description = "";
        try {
          const head = readFileHeadUtf8(skillFile, 4096).slice(0, 4000);
          const fm = head.match(/^---\s*\r?\n([\s\S]*?)\r?\n---/);
          if (fm) {
            const nm = fm[1].match(/^name:\s*(.+)$/m);
            if (nm) name = nm[1].trim().replace(/^["']|["']$/g, "");
            const lines = fm[1].split(/\r?\n/);
            const di = lines.findIndex((l) => /^description:/.test(l));
            if (di >= 0) {
              const buf = [lines[di].replace(/^description:\s*(>-?|\|-?)?\s*/, "")];
              for (let j = di + 1; j < lines.length && /^\s+/.test(lines[j]); j++) buf.push(lines[j].trim());
              description = buf.join(" ").replace(/\s+/g, " ").trim().replace(/^["']|["']$/g, "");
            }
          }
        } catch {}
        let realKey = skillFile.toLowerCase();
        try { realKey = fs.realpathSync(skillFile).toLowerCase(); } catch {}
        cached = { mtimeMs: st.mtimeMs, size: st.size, name, description: description.slice(0, 240), realKey };
        if (SKILL_META_CACHE.has(skillFile)) {
          SKILL_META_CACHE.delete(skillFile);
        } else if (SKILL_META_CACHE.size >= MAX_SKILL_META_CACHE) {
          const oldest = SKILL_META_CACHE.keys().next().value;
          if (oldest !== undefined) SKILL_META_CACHE.delete(oldest);
        }
        SKILL_META_CACHE.set(skillFile, cached);
      }
      if (seen.has(cached.realKey)) continue;
      seen.add(cached.realKey);
      skills.push({ name: cached.name, description: cached.description, source: dir, path: skillFile });
    }
  }
  return skills;
}

function expandAgentArgs(templateArgs, { prompt, cwd, model, modelFlag, extraArgs = [] }) {
  let usedPrompt = false;
  let usedModel = false;
  const out = [];
  for (const rawItem of templateArgs) {
    let s = String(rawItem);
    if (s.includes("{{prompt}}")) {
      usedPrompt = true;
      s = s.replaceAll("{{prompt}}", prompt);
    }
    if (s.includes("{{cwd}}")) {
      s = s.replaceAll("{{cwd}}", cwd);
    }
    if (s.includes("{{model}}")) {
      usedModel = true;
      if (!model) continue;
      s = s.replaceAll("{{model}}", model);
    }
    out.push(s);
  }
  if (model && modelFlag && !usedModel) {
    out.push(modelFlag, model);
  }
  if (Array.isArray(extraArgs) && extraArgs.length > 0) {
    out.push(...extraArgs.map(String));
  }
  if (!usedPrompt) {
    out.push(prompt);
  }
  return out;
}

async function launchAntigravityTask({ prompt, workspaceDir, tier = "standard", model, mode, effort, fullPermissions = true, conversationId, timeoutSec = 600, liveCfg = readFreshConfigSafe(), agyBinOverride = "", envOverride = null }) {
  const resolvedDir = resolvePathSafe(workspaceDir || DEFAULT_WORKSPACE);
  const tierModel = tier === "heavy" ? (liveCfg.agyHeavyModel || "") : (liveCfg.agyStandardModel || "");
  const resolvedModel = (model && model.trim()) || (tierModel && tierModel.trim()) || "";
  const sandboxOk = supportsWindowsSandbox();
  const reqMode = mode || (sandboxOk ? "auto" : "accept-edits");
  const effectiveMode = reqMode === "auto" && !sandboxOk ? "accept-edits" : reqMode;
  const modeNote = reqMode === "auto" && !sandboxOk
    ? "Auto-switched --mode auto to accept-edits because current Windows build (<26100) does not support Antigravity sandboxing."
    : null;
  const effortDecision = resolveAgyEffort(resolvedModel, effort);

  const agyBin = resolveExecutablePath(agyBinOverride || liveCfg.agyPath || AGY_BIN);
  if (!agyBin) {
    return { content: [{ type: "text", text: `agy.exe not found at ${agyBinOverride || liveCfg.agyPath || AGY_BIN}` }], isError: true };
  }

  const args = ["-p", prompt];
  if (resolvedModel) args.push("--model", resolvedModel);
  args.push("--mode", effectiveMode);
  if (effortDecision.passEffort && effortDecision.effectiveEffort) {
    args.push("--effort", effortDecision.effectiveEffort);
  }
  args.push("--output-format", "text", "--add-dir", resolvedDir);
  if (fullPermissions) args.push("--dangerously-skip-permissions");
  if (conversationId) args.push("--resume", conversationId);

  const proxy = await detectProxyUrl();
  const agyEnvOverride = envOverride || liveCfg.agents?.agy?.env || {};
  const extraEnv = {
    ...(proxy && !process.env.HTTPS_PROXY ? { HTTPS_PROXY: proxy } : {}),
    ...(proxy && !process.env.HTTP_PROXY ? { HTTP_PROXY: proxy } : {}),
    ...Object.fromEntries(Object.entries(agyEnvOverride).filter(([, v]) => v !== undefined && v !== null).map(([k, v]) => [k, String(v)]))
  };

  const task = spawnAsyncJob({
    prefix: "agy",
    exe: agyBin,
    args,
    cwd: resolvedDir,
    label: `[${resolvedModel || "default"}] ${prompt.slice(0, 90)}`,
    env: extraEnv,
    timeoutMs: timeoutSec * 1000
  });
  return {
    content: [{
      type: "text",
      text: JSON.stringify({
        taskId: task.id,
        agent: "agy",
        status: "running",
        tier,
        model: resolvedModel || "(agy default)",
        mode: effectiveMode,
        effort: effortDecision.effectiveEffort,
        effortPassedAsFlag: effortDecision.passEffort,
        ...(modeNote ? { modeNote } : {}),
        ...(effortDecision.note ? { effortNote: effortDecision.note } : {}),
        timeoutSec,
        workspaceDir: resolvedDir,
        tip: "Call wait_task(taskId) or get_task_status(taskId) to inspect progress/output."
      }, null, 2)
    }]
  };
}

async function launchGeminiCliTask({ prompt, workspaceDir, model, timeoutSec = 180, liveCfg = readFreshConfigSafe(), binOverride = "", envOverride = null }) {
  const resolvedDir = resolvePathSafe(workspaceDir || DEFAULT_WORKSPACE);
  const resolvedModel = (model && model.trim()) || (liveCfg.geminiCliDefaultModel && String(liveCfg.geminiCliDefaultModel).trim()) || "";
  const auth = detectGeminiCliAuth(liveCfg);
  if (!auth.ok) {
    return { content: [{ type: "text", text: auth.error }], isError: true };
  }

  const configuredBin = binOverride || liveCfg.geminiCliPath || GEMINI_CLI_BIN;
  const resolvedBin = resolveExecutablePath(configuredBin);
  if (!resolvedBin) {
    return {
      content: [{ type: "text", text: `Gemini CLI binary not found (${configuredBin}). Install with 'npm i -g @google/gemini-cli' or set geminiCliPath in config.json.` }],
      isError: true
    };
  }

  const target = resolveCmdShimTarget(resolvedBin, [
    path.join("..", "@google", "gemini-cli", "bundle", "gemini.js"),
    path.join("node_modules", "@google", "gemini-cli", "bundle", "gemini.js")
  ]);
  const cliArgs = ["--skip-trust", "-y"];
  if (resolvedModel) cliArgs.push("-m", resolvedModel);
  cliArgs.push("-p", prompt);

  const proxy = await detectProxyUrl();
  const childEnv = { ...process.env };
  if (proxy && !childEnv.HTTPS_PROXY) childEnv.HTTPS_PROXY = proxy;
  if (proxy && !childEnv.HTTP_PROXY) childEnv.HTTP_PROXY = proxy;
  for (const [k, v] of Object.entries(envOverride || liveCfg.agents?.gemini?.env || {})) {
    if (v !== undefined && v !== null) childEnv[k] = String(v);
  }
  { const pk = Object.keys(childEnv).find((k) => k.toLowerCase() === "path") || "PATH"; childEnv[pk] = mergeFreshPath(childEnv[pk] || ""); }
  if (auth.authMode === "oauth") {
    delete childEnv.GEMINI_API_KEY;
    delete childEnv.GEMINI_CLI_API_KEY;
  } else if (auth.apiKey) {
    childEnv.GEMINI_API_KEY = auth.apiKey;
  }

  const task = spawnAsyncJob({
    prefix: "gcli",
    exe: target.exe,
    args: [...target.argsPrefix, ...cliArgs],
    cwd: resolvedDir,
    label: `[gcli:${resolvedModel || "default"}] ${prompt.slice(0, 90)}`,
    shell: false,
    env: childEnv,
    replaceEnv: true,
    timeoutMs: timeoutSec * 1000
  });
  return {
    content: [{
      type: "text",
      text: JSON.stringify({
        taskId: task.id,
        agent: "gemini",
        status: "running",
        authMode: auth.authMode,
        model: resolvedModel || "(cli default)",
        ...(resolvedModel || auth.authMode === "oauth" ? {} : { modelTip: "Set geminiCliDefaultModel in config.json (e.g. 'gemini-3.5-flash-lite') if older gemini-cli defaults fail with 404." }),
        timeoutSec,
        unwrappedMode: target.unwrapped,
        useBundle: target.unwrapped.startsWith("node"),
        workspaceDir: resolvedDir
      }, null, 2)
    }]
  };
}

function buildCleanCocosEnv() {
  const env = { ...process.env };
  for (const k of [
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
    "http_proxy", "https_proxy", "all_proxy", "no_proxy",
    "ELECTRON_RUN_AS_NODE"
  ]) {
    delete env[k];
  }
  return env;
}

function appendTaskOutput(task, stream, chunkStr) {
  const maxChars = config.maxOutputChars || 32000;
  if (stream === "stdout") {
    task.stdoutTotalChars = (task.stdoutTotalChars || 0) + chunkStr.length;
    const next = (task.stdoutTail || "") + chunkStr;
    task.stdoutTail = next.length > maxChars ? next.slice(-maxChars) : next;
  } else {
    task.stderrTotalChars = (task.stderrTotalChars || 0) + chunkStr.length;
    const next = (task.stderrTail || "") + chunkStr;
    task.stderrTail = next.length > maxChars ? next.slice(-maxChars) : next;
  }
}

function reconcileOrphanedTasks() {
  let fixed = 0;
  try {
    for (const f of fs.readdirSync(TASKS_DIR)) {
      if (!f.endsWith(".json")) continue;
      const full = path.join(TASKS_DIR, f);
      try {
        const t = JSON.parse(fs.readFileSync(full, "utf8"));
        if (t && t.status === "running" && !taskProcesses.has(t.id) && !activeTaskCancels.has(t.id) && !isPidAlive(t.pid)) {
          t.status = "orphaned";
          t.finishedAt = t.finishedAt || new Date().toISOString();
          fs.writeFileSync(full, JSON.stringify(t, null, 2), "utf8");
          fixed++;
        }
      } catch {}
    }
  } catch {}
  return fixed;
}

function sliceIncremental(tail, totalChars, offset) {
  const str = tail || "";
  const total = typeof totalChars === "number" ? totalChars : str.length;
  const tailStart = Math.max(0, total - str.length);
  const reqOffset = Math.max(0, Number(offset) || 0);
  return {
    text: str.slice(Math.max(0, reqOffset - tailStart)),
    nextOffset: total,
    firstOffset: tailStart,
    droppedBeforeTail: reqOffset < tailStart
  };
}

function spawnAsyncJob({
  prefix,
  exe,
  args,
  cwd,
  label,
  shell = false,
  env,
  replaceEnv = false,
  timeoutMs = 0,
  allowStdin,
  onFinish
}) {
  const taskId = `${prefix}_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`;
  const task = {
    id: taskId,
    status: "running",
    pid: null,
    cwd,
    label,
    startedAt: new Date().toISOString(),
    finishedAt: null,
    exitCode: null,
    stdoutTail: "",
    stderrTail: "",
    stdoutTotalChars: 0,
    stderrTotalChars: 0
  };
  saveTask(task);

  const effectiveAllowStdin = typeof allowStdin === "boolean" ? allowStdin : prefix === "sh";
  const resolvedSpawn = shell ? { exe, args, extraEnv: null } : resolveWindowsSpawn(exe, args);
  const baseEnv = replaceEnv ? (env || { ...process.env }) : (env ? { ...process.env, ...env } : process.env);
  const spawnEnv = resolvedSpawn.extraEnv ? { ...baseEnv, ...resolvedSpawn.extraEnv } : baseEnv;

  const child = spawn(resolvedSpawn.exe, resolvedSpawn.args, {
    cwd,
    shell,
    env: spawnEnv,
    windowsHide: true,
    stdio: [effectiveAllowStdin ? "pipe" : "ignore", "pipe", "pipe"]
  });
  if (child.stdin) {
    child.stdin.on("error", () => {});
  }

  task.pid = child.pid || null;
  taskProcesses.set(taskId, child);
  saveTask(task);

  let timeoutTimer = null;
  let finishNotified = false;
  const notifyFinish = () => {
    if (finishNotified) return;
    finishNotified = true;
    if (timeoutTimer) {
      clearTimeout(timeoutTimer);
      timeoutTimer = null;
    }
    taskProcesses.delete(taskId);
    activeTaskCancels.delete(taskId);
    if (typeof onFinish === "function") {
      try { onFinish(task); } catch {}
    }
  };

  let cancelRequested = false;
  activeTaskCancels.set(taskId, async () => {
    if (cancelRequested) return { requested: true, killed: false };
    if (!child.pid || child.exitCode !== null || child.signalCode !== null) return { requested: false, killed: false };
    cancelRequested = true;
    const sent = await killProcessTree(child.pid, child);
    if (!sent) cancelRequested = false;
    return { requested: sent, killed: sent };
  });

  if (timeoutMs > 0) {
    timeoutTimer = setTimeout(() => {
      timeoutTimer = null;
      if (task.status !== "running") return;
      task.status = "timeout";
      task.timedOut = true;
      task.finishedAt = new Date().toISOString();
      appendTaskOutput(task, "stderr", `\n[Timed out after ${Math.round(timeoutMs / 1000)}s; terminating process tree]`);
      saveTask(task);
      killProcessTree(child.pid, child).finally(() => {
        notifyFinish();
      });
    }, timeoutMs);
    if (typeof timeoutTimer.unref === "function") timeoutTimer.unref();
  }

  child.stdout.setEncoding("utf8").on("data", (chunk) => {
    appendTaskOutput(task, "stdout", chunk);
  });
  child.stderr.setEncoding("utf8").on("data", (chunk) => {
    appendTaskOutput(task, "stderr", chunk);
  });
  child.on("error", (err) => {
    if (task.status === "running") {
      task.status = "failed";
      task.finishedAt = new Date().toISOString();
    }
    appendTaskOutput(task, "stderr", `\nSpawn error: ${err.message}`);
    saveTask(task);
    notifyFinish();
  });
  child.on("close", (code) => {
    if (task.exitCode === null) task.exitCode = code;
    if (task.status === "running") {
      task.status = cancelRequested ? "cancelled" : code === 0 ? "done" : "failed";
      task.finishedAt = new Date().toISOString();
    }
    saveTask(task);
    notifyFinish();
  });

  return task;
}

function resolveCocosBuildOutputDir(projectDir, cfgFile, platform) {
  try {
    const cfg = JSON.parse(fs.readFileSync(cfgFile, "utf8").replace(/^\uFEFF/, ""));
    const rawBuildPath = typeof cfg.buildPath === "string" && cfg.buildPath.trim()
      ? cfg.buildPath.trim()
      : path.join(projectDir, "build");
    let baseBuildDir;
    if (/^project:\/\//i.test(rawBuildPath)) {
      baseBuildDir = path.resolve(projectDir, rawBuildPath.replace(/^project:\/\//i, ""));
    } else if (path.isAbsolute(rawBuildPath)) {
      baseBuildDir = path.resolve(rawBuildPath);
    } else {
      baseBuildDir = path.resolve(projectDir, rawBuildPath);
    }
    const outputName = typeof cfg.outputName === "string" && cfg.outputName.trim()
      ? cfg.outputName.trim()
      : platform;
    return path.join(baseBuildDir, outputName);
  } catch {
    return path.join(projectDir, "build", platform);
  }
}

function snapshotDirMetrics(dirPath) {
  let fileCount = 0;
  let totalBytes = 0;
  let maxMtimeMs = 0;
  if (!dirPath || !fs.existsSync(dirPath)) {
    return { exists: false, fileCount: 0, totalBytes: 0, maxMtimeMs: 0 };
  }
  const stack = [dirPath];
  while (stack.length > 0) {
    const cur = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(cur, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of entries) {
      const full = path.join(cur, ent.name);
      if (ent.isDirectory()) {
        stack.push(full);
      } else if (ent.isFile()) {
        try {
          const st = fs.statSync(full);
          fileCount += 1;
          totalBytes += st.size;
          if (st.mtimeMs > maxMtimeMs) maxMtimeMs = st.mtimeMs;
        } catch {}
      }
    }
  }
  return { exists: true, fileCount, totalBytes, maxMtimeMs };
}

async function runManagedSyncProcess({ exe, args, cwd, env, timeoutMs, maxOutputChars, maxStderrChars = 8000 }) {
  const resolved = resolveWindowsSpawn(exe, args);
  return await new Promise((resolve) => {
    let settled = false;
    let timedOut = false;
    let stdout = "";
    let stdoutHead = "";
    let stdoutTotal = 0;
    let spillStream = null;
    let spillPath = null;
    let spillBytes = 0;
    let spillTruncated = false;
    let spillWriteError = null;
    const MAX_SPILL_BYTES = 50 * 1024 * 1024;
    const headBudget = Math.max(1000, Math.floor(maxOutputChars * 0.4));
    const tailBudget = Math.max(1000, maxOutputChars - headBudget);
    let stderr = "";
    let timer = null;

    const closeSpillStream = () => {
      if (!spillStream) return Promise.resolve();
      const s = spillStream;
      return new Promise((res) => {
        let done = false;
        const fin = () => { if (!done) { done = true; res(); } };
        const t = setTimeout(fin, 1500);
        if (typeof t.unref === "function") t.unref();
        s.once("finish", fin);
        s.once("error", fin);
        try { s.end(); } catch { fin(); }
      });
    };

    const finish = async (exitCode, spawnErr = null) => {
      if (settled) return;
      settled = true;
      if (timer) { clearTimeout(timer); timer = null; }
      if (spawnErr) {
        stderr = (stderr + `\nSpawn error: ${spawnErr.message}`).slice(-maxStderrChars);
      }
      if (timedOut) {
        stderr = (stderr + `\n[Timed out after ${Math.round(timeoutMs / 1000)}s; process tree terminated]`).slice(-maxStderrChars);
      }
      await closeSpillStream();
      let finalStdout = stdoutHead + stdout;
      if (stdoutTotal > maxOutputChars) {
        const omitted = stdoutTotal - stdoutHead.length - stdout.length;
        let spillNote = "";
        if (spillPath) {
          if (spillWriteError) {
            spillNote = `; spill write failed (${spillWriteError}) at ${spillPath}`;
          } else if (spillTruncated) {
            spillNote = `; partial spill (50MB cap) saved to ${spillPath}`;
          } else {
            spillNote = `; full output saved to ${spillPath}`;
          }
        }
        finalStdout = `${stdoutHead}\n... [${Math.max(0, omitted)} chars omitted from middle (total ${stdoutTotal})${spillNote}] ...\n${stdout}`;
      }
      resolve({
        exitCode: timedOut ? 124 : (exitCode ?? (spawnErr ? 1 : 0)),
        timedOut,
        ...(timedOut ? { cleanupConfirmed: Boolean(cleanupConfirmed) } : {}),
        isError: timedOut || Boolean(spawnErr) || (exitCode !== 0),
        stdout: finalStdout,
        stderr,
        ...(spillPath ? { spillPath, spillComplete: !spillTruncated && !spillWriteError } : {})
      });
    };

    const syncEnv = resolved.extraEnv ? { ...(env || process.env), ...resolved.extraEnv } : (env || process.env);
    const child = spawn(resolved.exe, resolved.args, {
      cwd,
      env: syncEnv,
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"]
    });

    let cleanupConfirmed = false;
    if (timeoutMs > 0) {
      timer = setTimeout(async () => {
        if (settled) return;
        timedOut = true;
        cleanupConfirmed = Boolean(await killProcessTree(child.pid, child));
        try { child.stdout?.destroy(); child.stderr?.destroy(); } catch {}
        finish(124);
      }, timeoutMs);
      if (typeof timer.unref === "function") timer.unref();
    }

    child.stdout.setEncoding("utf8").on("data", (s) => {
      stdoutTotal += s.length;
      if (spillStream && !spillWriteError) {
        if (spillBytes < MAX_SPILL_BYTES) {
          spillStream.write(s);
          spillBytes += s.length;
        } else {
          spillTruncated = true;
        }
      }
      if (stdoutHead.length < headBudget) {
        const take = s.slice(0, headBudget - stdoutHead.length);
        stdoutHead += take;
        const rest = s.slice(take.length);
        if (rest) stdout += rest;
      } else {
        stdout += s;
      }
      if (stdoutHead.length + stdout.length > maxOutputChars) {
        if (!spillStream) {
          try {
            fs.mkdirSync(SPILL_DIR, { recursive: true });
            spillPath = path.join(SPILL_DIR, `spill_${Date.now()}_${crypto.randomBytes(3).toString("hex")}.log`);
            spillStream = fs.createWriteStream(spillPath, { encoding: "utf8" });
            spillStream.on("error", (err) => {
              spillWriteError = err?.message || "write error";
            });
            spillStream.write(stdoutHead + stdout);
            spillBytes = stdoutHead.length + stdout.length;
          } catch (err) {
            spillWriteError = err?.message || "open error";
            spillStream = null;
            spillPath = null;
          }
        }
        stdout = stdout.slice(-tailBudget);
      }
    });
    child.stderr.setEncoding("utf8").on("data", (chunk) => {
      stderr += chunk;
      if (stderr.length > maxStderrChars) stderr = stderr.slice(-maxStderrChars);
    });
    child.on("error", (err) => finish(1, err));
    child.on("close", (code) => finish(code ?? 0));
  });
}

async function waitForDirSettle(dirPath, { maxWaitMs = 15000, intervalMs = 1500, isAborted = () => false } = {}) {
  const started = Date.now();
  let prev = snapshotDirMetrics(dirPath);
  let stableRounds = 0;
  while (Date.now() - started < maxWaitMs) {
    if (isAborted()) {
      return { aborted: true, settled: false, exists: prev.exists, fileCount: prev.fileCount, totalBytes: prev.totalBytes, maxMtimeMs: prev.maxMtimeMs, elapsedMs: Date.now() - started };
    }
    await new Promise((r) => setTimeout(r, Math.min(intervalMs, Math.max(100, maxWaitMs - (Date.now() - started)))));
    if (isAborted()) {
      return { aborted: true, settled: false, exists: prev.exists, fileCount: prev.fileCount, totalBytes: prev.totalBytes, maxMtimeMs: prev.maxMtimeMs, elapsedMs: Date.now() - started };
    }
    const cur = snapshotDirMetrics(dirPath);
    if (
      cur.exists &&
      cur.fileCount > 0 &&
      prev.exists &&
      cur.fileCount === prev.fileCount &&
      cur.totalBytes === prev.totalBytes &&
      cur.maxMtimeMs === prev.maxMtimeMs
    ) {
      stableRounds += 1;
      if (stableRounds >= 1) {
        return { settled: true, exists: true, fileCount: cur.fileCount, totalBytes: cur.totalBytes, maxMtimeMs: cur.maxMtimeMs, elapsedMs: Date.now() - started };
      }
    } else {
      stableRounds = 0;
    }
    prev = cur;
  }
  return { settled: false, exists: prev.exists, fileCount: prev.fileCount, totalBytes: prev.totalBytes, maxMtimeMs: prev.maxMtimeMs, elapsedMs: Date.now() - started };
}

function startCocosBuildJob({
  cocosExe,
  projectDir,
  cfgFile,
  platform,
  runPostbuild,
  pyExe,
  postScript,
  timeoutSec,
  finishGraceSec
}) {
  const taskId = `cocos_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`;
  const lockKey = projectDir.toLowerCase();
  const outputDir = resolveCocosBuildOutputDir(projectDir, cfgFile, platform);
  const task = {
    id: taskId,
    status: "running",
    pid: null,
    cwd: projectDir,
    label: `cocos_build ${platform} (${path.basename(projectDir)})`,
    startedAt: new Date().toISOString(),
    finishedAt: null,
    exitCode: null,
    stdoutTail: "",
    stderrTail: "",
    stdoutTotalChars: 0,
    stderrTotalChars: 0
  };
  saveTask(task);
  cocosProjectLocks.set(lockKey, { taskId, platform, startedAt: task.startedAt });

  let cancelled = false;
  let timedOut = false;
  let currentChild = null;
  let cancelWakeup = null;

  const releaseLockAndCleanup = () => {
    taskProcesses.delete(taskId);
    activeTaskCancels.delete(taskId);
    if (cocosProjectLocks.get(lockKey)?.taskId === taskId) {
      cocosProjectLocks.delete(lockKey);
    }
  };

  activeTaskCancels.set(taskId, async () => {
    if (cancelled) return { requested: true, killed: false };
    cancelled = true;
    const target = currentChild;
    if (target?.pid && target.exitCode === null && target.signalCode === null) {
      const sent = await killProcessTree(target.pid, target);
      if (!sent) cancelled = false;
      return { requested: sent, killed: sent };
    }
    if (typeof cancelWakeup === "function") cancelWakeup();
    return { requested: true, killed: false };
  });

  const cleanEnv = buildCleanCocosEnv();
  const argMode = String(config.cocosBuildArgMode || "configPath").toLowerCase();
  let buildArg = `configPath=${cfgFile.replace(/\\/g, "/")}`;
  if (argMode === "inline") {
    try {
      const cfgJson = JSON.parse(fs.readFileSync(cfgFile, "utf8").replace(/^\uFEFF/, ""));
      const nestedKeys = Object.entries(cfgJson).filter(([, v]) => v !== null && typeof v === "object").map(([k]) => k);
      if (nestedKeys.length > 0) {
        // Inline args cannot carry nested objects/arrays (e.g. packages.wechatgame.appid, bundleConfigs); keep configPath so nothing is lost
        appendTaskOutput(task, "stdout", `[cocos_build] inline mode skipped: config has nested keys (${nestedKeys.join(", ")}); using configPath to preserve them.\n`);
      } else {
        const parts = [];
        for (const [k, v] of Object.entries(cfgJson)) {
          if (v === null) continue;
          const sv = String(v);
          if (/[;=]/.test(sv) || /[;=\s]/.test(k)) continue;
          parts.push(`${k}=${sv}`);
        }
        if (!parts.some((p) => p.startsWith("platform="))) parts.unshift(`platform=${platform}`);
        buildArg = parts.join(";");
      }
    } catch (inlineErr) {
      appendTaskOutput(task, "stderr", `[cocos_build] inline arg mode failed (${inlineErr?.message || inlineErr}); falling back to configPath.\n`);
    }
  }
  const preBuildSnapshot = snapshotDirMetrics(outputDir);

  // Background managed lifecycle: Cocos -> grace reap if hung -> output settle -> serial postbuild
  (async () => {
    let totalTimer = null;
    try {
      const cocosRes = await new Promise((resolve) => {
        let resolved = false;
        let sawFinished = false;
        let sawBuildFailed = false;
        let reapedAfterFinish = false;
        let rawExitCode = null;
        let recentText = "";
        let lastOutputAt = Date.now();
        let graceTimer = null;
        let exitDrainTimer = null;

        const done = (result) => {
          if (resolved) return;
          resolved = true;
          if (graceTimer) { clearTimeout(graceTimer); graceTimer = null; }
          if (exitDrainTimer) { clearTimeout(exitDrainTimer); exitDrainTimer = null; }
          cancelWakeup = null;
          resolve(result);
        };

        const resolvedCocos = resolveWindowsSpawn(cocosExe, ["--project", projectDir, "--build", buildArg]);
        const cocosEnv = resolvedCocos.extraEnv ? { ...cleanEnv, ...resolvedCocos.extraEnv } : cleanEnv;
        const child = spawn(resolvedCocos.exe, resolvedCocos.args, {
          cwd: projectDir,
          env: cocosEnv,
          windowsHide: true,
          stdio: ["ignore", "pipe", "pipe"]
        });
        currentChild = child;
        task.pid = child.pid || null;
        taskProcesses.set(taskId, child);
        saveTask(task);

        cancelWakeup = () => done({ cancelled: true, rawExitCode, sawFinished, sawBuildFailed, reapedAfterFinish });

        totalTimer = setTimeout(async () => {
          if (resolved || cancelled) return;
          timedOut = true;
          appendTaskOutput(task, "stderr", `\n[cocos_build] Timed out after ${timeoutSec}s; terminating process tree (pid=${child.pid})...\n`);
          await killProcessTree(child.pid, child);
          try { child.stdout?.destroy(); child.stderr?.destroy(); } catch {}
          done({ timedOut: true, rawExitCode, sawFinished, sawBuildFailed, reapedAfterFinish });
        }, timeoutSec * 1000);
        if (typeof totalTimer.unref === "function") totalTimer.unref();

        const inspectChunk = (str) => {
          lastOutputAt = Date.now();
          recentText = (recentText + str).slice(-4000);
          if (/\bbuild failed\b|build task\s*\([^)]*\)\s*failed/i.test(recentText)) {
            sawBuildFailed = true;
          }
          if (!sawFinished && /build Task\s*\([^)]*\)\s*Finished in\b/i.test(recentText)) {
            sawFinished = true;
            if (!sawBuildFailed && !graceTimer && !resolved && !cancelled && !timedOut) {
              graceTimer = setTimeout(async () => {
                graceTimer = null;
                if (resolved || cancelled || timedOut) return;
                reapedAfterFinish = true;
                appendTaskOutput(
                  task,
                  "stdout",
                  `\n[cocos_build] Detected "Finished in" but Cocos process remained alive for ${finishGraceSec}s; reaping process tree (pid=${child.pid})...\n`
                );
                await killProcessTree(child.pid, child);
                setTimeout(() => {
                  if (!resolved) {
                    try { child.stdout?.destroy(); child.stderr?.destroy(); } catch {}
                    done({ rawExitCode: rawExitCode ?? 0, sawFinished, sawBuildFailed, reapedAfterFinish });
                  }
                }, 3000).unref?.();
              }, finishGraceSec * 1000);
              if (typeof graceTimer.unref === "function") graceTimer.unref();
            }
          }
        };

        // Guard against GUI launcher exiting early while builder child still writes output:
        // only drain/reap pipes once Finished in was observed (3s quiet) OR output goes completely quiet for 20s.
        const scheduleExitDrain = () => {
          if (resolved || exitDrainTimer) return;
          const quietLimitMs = sawFinished ? 3000 : 20000;
          const elapsedQuiet = Date.now() - lastOutputAt;
          const waitMs = Math.max(500, quietLimitMs - elapsedQuiet);
          exitDrainTimer = setTimeout(async () => {
            exitDrainTimer = null;
            if (resolved) return;
            const curLimit = sawFinished ? 3000 : 20000;
            if (Date.now() - lastOutputAt < curLimit) {
              scheduleExitDrain();
              return;
            }
            appendTaskOutput(
              task,
              "stdout",
              `\n[cocos_build] Main process exited (code=${rawExitCode}) and child pipes stayed idle for ${Math.round(curLimit / 1000)}s; closing pipes...\n`
            );
            await killProcessTree(child.pid, child);
            try { child.stdout?.destroy(); child.stderr?.destroy(); } catch {}
            done({ rawExitCode, sawFinished, sawBuildFailed, reapedAfterFinish });
          }, waitMs);
          if (typeof exitDrainTimer.unref === "function") exitDrainTimer.unref();
        };

        child.stdout.setEncoding("utf8").on("data", (s) => {
          appendTaskOutput(task, "stdout", s);
          inspectChunk(s);
        });
        child.stderr.setEncoding("utf8").on("data", (s) => {
          appendTaskOutput(task, "stderr", s);
          inspectChunk(s);
        });
        child.on("error", (err) => {
          appendTaskOutput(task, "stderr", `\n[cocos_build] Spawn error: ${err.message}\n`);
          done({ spawnError: err.message, rawExitCode: 1, sawFinished, sawBuildFailed, reapedAfterFinish });
        });
        child.on("exit", (code) => {
          rawExitCode = code;
          scheduleExitDrain();
        });
        child.on("close", (code) => {
          if (rawExitCode === null) rawExitCode = code;
          done({ rawExitCode, sawFinished, sawBuildFailed, reapedAfterFinish });
        });
      });

      if (totalTimer) { clearTimeout(totalTimer); totalTimer = null; }
      if (cancelled || task.status === "cancelled") {
        return;
      }
      if (timedOut || cocosRes.timedOut) {
        task.status = "timeout";
        task.timedOut = true;
        task.exitCode = cocosRes.rawExitCode ?? 1;
        task.finishedAt = new Date().toISOString();
        saveTask(task);
        return;
      }

      const buildOk = !cocosRes.spawnError && !cocosRes.sawBuildFailed && (
        (cocosRes.reapedAfterFinish && cocosRes.sawFinished) ||
        cocosRes.rawExitCode === 0 ||
        cocosRes.rawExitCode === 36
      );

      appendTaskOutput(
        task,
        "stdout",
        `\n[cocos_build] CocosCreator finished: exitCode=${cocosRes.rawExitCode}, sawFinished=${cocosRes.sawFinished}, reapedAfterFinish=${cocosRes.reapedAfterFinish}, buildOk=${buildOk}\n`
      );

      if (!buildOk) {
        task.status = "failed";
        task.exitCode = cocosRes.rawExitCode ?? 1;
        task.finishedAt = new Date().toISOString();
        saveTask(task);
        return;
      }

      // Wait for build output files to finish flushing to disk before postbuild
      const settle = await waitForDirSettle(outputDir, {
        maxWaitMs: 15000,
        intervalMs: 1500,
        isAborted: () => cancelled || task.status === "cancelled"
      });
      if (cancelled || task.status === "cancelled" || settle.aborted) {
        return;
      }
      if (settle.exists) {
        const mb = (settle.totalBytes / (1024 * 1024)).toFixed(2);
        appendTaskOutput(
          task,
          "stdout",
          `[cocos_build] Output ${settle.settled ? "settled" : "check timed out"} (${settle.fileCount} files, ${mb} MB, ${settle.elapsedMs}ms) at ${outputDir}\n`
        );
      }

      const outputChanged = settle.exists && settle.fileCount > 0 && (
        !preBuildSnapshot.exists ||
        settle.fileCount !== preBuildSnapshot.fileCount ||
        settle.totalBytes !== preBuildSnapshot.totalBytes ||
        settle.maxMtimeMs > preBuildSnapshot.maxMtimeMs
      );
      if (!cocosRes.sawFinished && !outputChanged) {
        appendTaskOutput(
          task,
          "stderr",
          `\n[cocos_build] False-success guard: Cocos exited (code=${cocosRes.rawExitCode}) without logging "Finished in" and no output files were created or updated at ${outputDir}.\n`
        );
        task.status = "failed";
        task.exitCode = 1;
        task.finishedAt = new Date().toISOString();
        saveTask(task);
        return;
      }

      // Serial postbuild_wechat.py strictly AFTER Cocos exits and output settles
      if (platform === "wechatgame" && runPostbuild && !fs.existsSync(postScript)) {
        appendTaskOutput(task, "stdout", `[cocos_build] Note: postbuild script not found at ${postScript}; skipping postbuild.\n`);
      }
      if (platform === "wechatgame" && runPostbuild && fs.existsSync(postScript)) {
        appendTaskOutput(task, "stdout", `[cocos_build] Running postbuild: ${pyExe} ${postScript}\n`);
        saveTask(task);

        const postRes = await new Promise((resolve) => {
          let postDone = false;
          let postTimer = null;
          const finishPost = (r) => {
            if (postDone) return;
            postDone = true;
            if (postTimer) { clearTimeout(postTimer); postTimer = null; }
            cancelWakeup = null;
            resolve(r);
          };

          const resolvedPy = resolveWindowsSpawn(pyExe, [postScript]);
          const postEnv = { ...cleanEnv, PYTHONIOENCODING: "utf-8", PYTHONUTF8: "1", ...(resolvedPy.extraEnv || {}) };
          const postChild = spawn(resolvedPy.exe, resolvedPy.args, {
            cwd: projectDir,
            env: postEnv,
            windowsHide: true,
            stdio: ["ignore", "pipe", "pipe"]
          });
          currentChild = postChild;
          task.pid = postChild.pid || task.pid;
          taskProcesses.set(taskId, postChild);
          saveTask(task);

          cancelWakeup = () => finishPost({ cancelled: true, code: 1 });

          postTimer = setTimeout(async () => {
            if (postDone || cancelled) return;
            appendTaskOutput(task, "stderr", `\n[cocos_build] postbuild timed out after 120s; terminating...\n`);
            await killProcessTree(postChild.pid, postChild);
            finishPost({ timedOut: true, code: 1 });
          }, 120000);
          if (typeof postTimer.unref === "function") postTimer.unref();

          postChild.stdout.setEncoding("utf8").on("data", (chunk) => appendTaskOutput(task, "stdout", chunk));
          postChild.stderr.setEncoding("utf8").on("data", (chunk) => appendTaskOutput(task, "stderr", chunk));
          postChild.on("error", (err) => {
            appendTaskOutput(task, "stderr", `\n[cocos_build] postbuild spawn error: ${err.message}\n`);
            finishPost({ code: 1 });
          });
          postChild.on("close", (code) => {
            finishPost({ code: code ?? 1 });
          });
        });

        if (cancelled || task.status === "cancelled" || postRes.cancelled) {
          return;
        }
        if (postRes.timedOut) {
          task.status = "timeout";
          task.timedOut = true;
          task.exitCode = 1;
          task.finishedAt = new Date().toISOString();
          saveTask(task);
          return;
        }
        appendTaskOutput(task, "stdout", `[cocos_build] postbuild exit code: ${postRes.code}\n`);
        task.exitCode = postRes.code;
        task.status = postRes.code === 0 ? "done" : "failed";
        task.finishedAt = new Date().toISOString();
        saveTask(task);
        return;
      }

      task.exitCode = 0;
      task.status = "done";
      task.finishedAt = new Date().toISOString();
      saveTask(task);
    } catch (err) {
      if (totalTimer) { clearTimeout(totalTimer); totalTimer = null; }
      if (task.status === "running") {
        task.status = "failed";
        task.exitCode = 1;
        task.finishedAt = new Date().toISOString();
        appendTaskOutput(task, "stderr", `\n[cocos_build] Internal error: ${err?.message || err}\n`);
        saveTask(task);
      }
    } finally {
      if (cancelled && task.status === "running") {
        task.status = "cancelled";
        task.finishedAt = new Date().toISOString();
        saveTask(task);
      }
      releaseLockAndCleanup();
    }
  })();

  return { task, outputDir };
}

reconcileOrphanedTasks();
const AUDIT_JSONL_PATH = path.join(DATA_DIR, "audit.jsonl");
pruneHubStorage({ auditLog: AUDIT_LOG, auditJsonl: AUDIT_JSONL_PATH, tasksDir: TASKS_DIR, trashDir: TRASH_DIR, spillDir: SPILL_DIR });
if (!IS_STDIO_MODE) {
  setInterval(() => {
    try { pruneHubStorage({ auditLog: AUDIT_LOG, auditJsonl: AUDIT_JSONL_PATH, tasksDir: TASKS_DIR, trashDir: TRASH_DIR, spillDir: SPILL_DIR }); } catch {}
  }, 6 * 60 * 60 * 1000).unref();
  checkForUpdates().catch(() => {});
  setInterval(() => checkForUpdates().catch(() => {}), 24 * 60 * 60 * 1000).unref();
}

function compactSentence(str, maxLen) {
  if (typeof str !== "string") return str;
  const s = str.replace(/\s+/g, " ").trim();
  if (s.length <= maxLen) return s;
  const dotIdx = s.search(/[。.!?;](?:\s|$)/);
  if (dotIdx >= 16 && dotIdx + 1 <= maxLen) return s.slice(0, dotIdx + 1);
  return s.slice(0, maxLen - 1).trimEnd() + "…";
}

function compactSchemaNode(node) {
  if (!node || typeof node !== "object") return node;
  if (Array.isArray(node)) return node.map(compactSchemaNode);
  const out = {};
  for (const [k, v] of Object.entries(node)) {
    if (k === "description" && typeof v === "string") {
      out[k] = compactSentence(v, 56);
    } else if (v && typeof v === "object") {
      out[k] = compactSchemaNode(v);
    } else {
      out[k] = v;
    }
  }
  return out;
}

function buildCompactToolsList(fullRes) {
  return {
    ...fullRes,
    tools: (fullRes?.tools || []).map((t) => ({
      ...t,
      ...(typeof t.description === "string" ? { description: compactSentence(t.description, 110) } : {}),
      ...(t.inputSchema && typeof t.inputSchema === "object" ? { inputSchema: compactSchemaNode(t.inputSchema) } : {})
    }))
  };
}

function createMcpServer(requestContext = {}) {
  const fallbackPrincipal = requestContext.principal || (IS_STDIO_MODE ? "stdio" : "http");
  const fallbackClientId = requestContext.clientId || (IS_STDIO_MODE ? "stdio" : "legacy");
  const fallbackPolicyOverrides = requestContext.policyOverrides || {};
  const getReqCtx = () => mcpRequestContext.getStore() || {
    principal: fallbackPrincipal,
    clientId: fallbackClientId,
    policyOverrides: fallbackPolicyOverrides
  };
  const globalGroups = normalizeToolGroups(config.enabledToolGroups);
  let effectiveToolGroups = globalGroups;
  let emptyToolGroupsIntersection = false;
  if (fallbackPolicyOverrides.enabledToolGroups !== undefined) {
    const overrideGroups = normalizeToolGroups(fallbackPolicyOverrides.enabledToolGroups);
    const inter = overrideGroups.filter((g) => globalGroups.includes(g));
    effectiveToolGroups = inter;
    emptyToolGroupsIntersection = inter.length === 0;
  }
  const server = new McpServer({
    name: "gemini-local-master-hub",
    version: HUB_VERSION
  });
  const _origRegisterTool = server.tool.bind(server);
  const registeredToolNames = [];
  const registeredToolNameSet = new Set();
  server.tool = (name, ...rest) => {
    if (emptyToolGroupsIntersection || !isToolEnabledForGroups(name, effectiveToolGroups)) return;
    registeredToolNames.push(name);
    registeredToolNameSet.add(name);
    return _origRegisterTool(name, ...rest);
  };
  const toolCtx = {
    IS_WIN,
    IS_STDIO_MODE,
    ROOT_DIR,
    BRAIN_DIR,
    TASKS_DIR,
    TRASH_DIR,
    TMP_CAPTURES_DIR,
    DEFAULT_CWD: getDefaultCwd(),
    DEFAULT_WORKSPACE: getDefaultWorkspace(),
    requestClientId: fallbackClientId,
    getConfig: () => config,
    getMemoryPaths,
    audit,
    resolvePathSafe,
    notifyDesktop,
    execFileAsync,
    execPowershellAsync,
    killProcessTree,
    buildPowershellInvocation,
    buildShellInvocation,
    readTailLinesSafe,
    readFreshConfigSafe,
    mergeFreshPath,
    resolveCmdShimTarget,
    supportsWindowsSandbox,
    isValidTaskId,
    detectProxyUrl,
    callCuaTool,
    callDevtoolsTool,
    getDevtoolsStatus,
    reconnectDevtoolsBridge,
    captureToTempPng,
    clickWithFallback,
    visionInspectGemini,
    startCocosBuildJob,
    fsManageSafe,
    checkpointStore,
    mcpHub,
    terminalSessions,
    scanLocalMcpConfigs,
    systemInspectSafe,
    resolveRipgrepPath,
    launchAntigravityTask,
    launchGeminiCliTask,
    buildAgentRegistry,
    collectLocalSkills,
    expandAgentArgs,
    spawnAsyncJob,
    loadTask,
    reconcileTaskIfDead,
    sliceIncremental,
    compactLogSafe,
    taskProcesses,
    activeTaskCancels,
    cocosProjectLocks,
    tasks,
    localMemorySafe,
    memorySync,
    invokeInternalTool: async (name, args, extra) => {
      const h = server.server?._requestHandlers?.get("tools/call");
      if (typeof h !== "function") throw new Error("Internal tools/call handler unavailable");
      return await h({ method: "tools/call", params: { name, arguments: args || {} } }, { ...(extra || {}), __hubInternal: true });
    }
  };
  Object.defineProperties(toolCtx, {
    DEFAULT_CWD: { enumerable: true, get: () => getDefaultCwd() },
    DEFAULT_WORKSPACE: { enumerable: true, get: () => getDefaultWorkspace() },
    requestClientId: { enumerable: true, get: () => getReqCtx().clientId }
  });

  // 1. Full filesystem: list (includes exact byte size & last-modified timestamp)
  server.tool(
    "list_dir",
    "List files and subdirectories in any local directory with exact file sizes (human + bytes) and last-modified timestamps.",
    {
      dirPath: z.string().describe("Absolute directory path"),
      maxEntries: z.number().int().min(1).max(300).optional().default(100)
    },
    async ({ dirPath, maxEntries }) => {
      const resolved = resolvePathSafe(dirPath);
      audit("list_dir", resolved);
      let dirStat;
      try {
        dirStat = await fs.promises.stat(resolved);
      } catch {
        return { content: [{ type: "text", text: `Directory not found: ${resolved}` }], isError: true };
      }
      if (!dirStat.isDirectory()) {
        return { content: [{ type: "text", text: `Path is not a directory: ${resolved}` }], isError: true };
      }
      const allEntries = await fs.promises.readdir(resolved, { withFileTypes: true });
      const totalCount = allEntries.length;
      const entries = allEntries.slice(0, maxEntries);
      const lines = await Promise.all(entries.map(async (e) => {
        const full = path.join(resolved, e.name);
        const tag = e.isDirectory() ? "[DIR] " : (e.isSymbolicLink() ? "[LINK]" : "[FILE]");
        try {
          const st = await fs.promises.lstat(full);
          const mtime = formatLocalTimestamp(st.mtime);
          if (st.isDirectory()) {
            return `${tag} ${e.name}  (${mtime})`;
          }
          return `${tag} ${e.name}  (${formatBytesHuman(st.size)} / ${st.size} B | ${mtime})`;
        } catch {
          return `${tag} ${e.name}`;
        }
      }));
      const shownNote = totalCount > lines.length ? `${lines.length} shown / ${totalCount} total` : `${lines.length} shown`;
      return { content: [{ type: "text", text: `Directory: ${resolved} (${shownNote})\n\n${lines.join("\n")}` }] };
    }
  );

  // 2. Full filesystem: read
  server.tool(
    "read_file",
    "Read any local text file with optional line range (safely streams oversized >10MB files without OOM; returns helpful vision/stat guidance for images or binary files).",
    {
      filePath: z.string().describe("Absolute file path"),
      startLine: z.number().int().min(1).optional().default(1),
      endLine: z.number().int().min(1).optional().describe("Inclusive end line (defaults to startLine + 249; must be >= startLine)")
    },
    async ({ filePath, startLine, endLine }) => {
      const resolved = resolvePathSafe(filePath);
      const effectiveEndLine = endLine !== undefined ? endLine : (startLine + 249);
      audit("read_file", { resolved, startLine, endLine: effectiveEndLine });
      let st;
      try {
        st = await fs.promises.stat(resolved);
      } catch {
        return { content: [{ type: "text", text: `File not found: ${resolved}` }], isError: true };
      }
      try {
        if (!st.isFile()) {
          return { content: [{ type: "text", text: `Path is not a regular file: ${resolved}` }], isError: true };
        }
        const ext = path.extname(resolved).toLowerCase();
        if (st.size <= READ_FILE_CACHE_MAX_BYTES) {
          let cached = getCachedLinesSlice(resolved, st, startLine, effectiveEndLine);
          if (!cached) {
            const buf = await fs.promises.readFile(resolved);
            const enc = detectBufferEncodingQuick(buf);
            if (READ_FILE_IMAGE_EXTS.has(ext) || enc === "binary") {
              cached = { mtimeMs: st.mtimeMs, size: st.size, encoding: enc, binary: true, lines: null };
            } else {
              let lines = [];
              if (buf.length > 0) {
                lines = buf.toString("utf8").split(/\r?\n/);
                if (lines.length > 1 && lines[lines.length - 1] === "") lines.pop();
              }
              cached = { mtimeMs: st.mtimeMs, size: st.size, encoding: enc, binary: false, lines };
            }
            putCachedLines(resolved, cached);
          }
          if (cached.binary || READ_FILE_IMAGE_EXTS.has(ext)) {
            const mtime = formatLocalTimestamp(st.mtime);
            const hint = READ_FILE_IMAGE_EXTS.has(ext)
              ? `Use vision_inspect(imagePath=${JSON.stringify(resolved)}, prompt="...") to inspect its visual contents, or system_inspect(action="file_stat", filePath=${JSON.stringify(resolved)}, includeSha256=true) for metadata.`
              : `Use system_inspect(action="file_stat", filePath=${JSON.stringify(resolved)}, includeSha256=true) for metadata instead of read_file.`;
            return {
              content: [{
                type: "text",
                text: `[Binary${READ_FILE_IMAGE_EXTS.has(ext) ? " image" : ""} file] ${resolved} (${formatBytesHuman(st.size)} / ${st.size} B | encoding=${cached.encoding} | mtime=${mtime})\n${hint}`
              }]
            };
          }
          const res = sliceLinesWithValidation(cached.lines, startLine, effectiveEndLine);
          const slice = res.lines.map((l, i) => `${res.startLine + i}: ${l}`).join("\n");
          const out = slice.length > config.maxOutputChars ? slice.slice(0, config.maxOutputChars) + "\n...[truncated]" : slice;
          return { content: [{ type: "text", text: `File: ${resolved} (lines ${res.startLine}-${res.endLine}/${res.totalLines})\n\n${out}` }] };
        }
        const enc = detectFileEncoding(resolved, 4096);
        if (READ_FILE_IMAGE_EXTS.has(ext) || enc === "binary") {
          const mtime = formatLocalTimestamp(st.mtime);
          const hint = READ_FILE_IMAGE_EXTS.has(ext)
            ? `Use vision_inspect(imagePath=${JSON.stringify(resolved)}, prompt="...") to inspect its visual contents, or system_inspect(action="file_stat", filePath=${JSON.stringify(resolved)}, includeSha256=true) for metadata.`
            : `Use system_inspect(action="file_stat", filePath=${JSON.stringify(resolved)}, includeSha256=true) for metadata instead of read_file.`;
          return {
            content: [{
              type: "text",
              text: `[Binary${READ_FILE_IMAGE_EXTS.has(ext) ? " image" : ""} file] ${resolved} (${formatBytesHuman(st.size)} / ${st.size} B | encoding=${enc} | mtime=${mtime})\n${hint}`
            }]
          };
        }
        const res = readFileLineRangeSafe(resolved, startLine, effectiveEndLine);
        const slice = res.lines.map((l, i) => `${res.startLine + i}: ${l}`).join("\n");
        const out = slice.length > config.maxOutputChars ? slice.slice(0, config.maxOutputChars) + "\n...[truncated]" : slice;
        return { content: [{ type: "text", text: `File: ${resolved} (lines ${res.startLine}-${res.endLine}/${res.totalLines})\n\n${out}` }] };
      } catch (err) {
        return { content: [{ type: "text", text: `[read_file error] ${err?.message || err}` }], isError: true };
      }
    }
  );

  // 3. Full filesystem: write (with idempotency receipt & duplicate-append protection)
  server.tool(
    "write_file",
    "Create or overwrite any local text file (creates parent directories automatically). Includes SHA-256 receipt logging and automatic 60s duplicate-append protection (or explicit idempotencyKey).",
    {
      filePath: z.string().describe("Absolute file path"),
      content: z.string().describe("Full UTF-8 content to write"),
      append: z.boolean().optional().default(false),
      idempotencyKey: z.string().optional().describe("Optional caller-supplied deduplication key to prevent accidental double-writes on network retry")
    },
    async ({ filePath, content, append, idempotencyKey }) => {
      const resolved = resolvePathSafe(filePath);
      audit("write_file", { resolved, len: content.length, append, ...(idempotencyKey ? { idempotencyKey } : {}) });
      const op = append ? "write_file:append" : "write_file:overwrite";
      const dupCheck = (append || idempotencyKey)
        ? fileReceipts.checkDuplicate({ op, filePath: resolved, payload: content, idempotencyKey })
        : { duplicate: false, key: "", payloadHash: "" };
      if (dupCheck.duplicate) {
        return {
          content: [{
            type: "text",
            text: JSON.stringify({
              ok: true,
              changed: false,
              duplicateOf: dupCheck.priorReceipt.id,
              filePath: resolved,
              receipt: dupCheck.priorReceipt,
              note: "Skipped duplicate write retry because file still matches prior receipt."
            }, null, 2)
          }]
        };
      }
      const bytesBefore = fs.existsSync(resolved) ? fs.statSync(resolved).size : 0;
      const sha256Before = fileReceipts.computeFileSha256(resolved);
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      if (append) {
        fs.appendFileSync(resolved, content, "utf8");
      } else {
        fs.writeFileSync(resolved, content, "utf8");
      }
      const bytesAfter = fs.statSync(resolved).size;
      const sha256After = fileReceipts.computeFileSha256(resolved);
      const receipt = fileReceipts.record({
        op,
        filePath: resolved,
        sha256Before,
        sha256After,
        bytesBefore,
        bytesAfter,
        changed: sha256Before !== sha256After,
        key: dupCheck.key,
        payloadHash: dupCheck.payloadHash
      });
      return {
        content: [{
          type: "text",
          text: `${append ? "Appended" : "Wrote"} ${content.length} chars to ${resolved} (receipt: ${receipt.id}, sha256: ${sha256After?.slice(0, 12)})`
        }]
      };
    }
  );

  // 4. Local shell execution (Windows PowerShell via UTF-16LE -EncodedCommand; macOS/Linux bash/sh)
  server.tool(
    "run_shell",
    "Execute a shell command on this machine (PowerShell with UTF-16LE -EncodedCommand on Windows; bash/sh on macOS/Linux). For Node.js or Python code, prefer run_script to avoid shell quoting issues. Set asyncMode=true for long-running builds/scripts.",
    {
      command: z.string().describe("Shell command to execute (PowerShell on Windows, bash/sh on macOS/Linux)"),
      cwd: z.string().optional().default(DEFAULT_CWD).describe("Working directory"),
      asyncMode: z.boolean().optional().default(false),
      timeoutSec: z.number().int().min(5).max(120).optional().default(45).describe("Sync timeout in seconds (5-120, default 45)"),
      asyncTimeoutSec: z.number().int().min(0).max(3600).optional().default(0).describe("Optional max runtime for asyncMode=true (0 = no auto-timeout)")
    },
    async ({ command, cwd, asyncMode, timeoutSec, asyncTimeoutSec }) => {
      const resolvedCwd = resolvePathSafe(cwd);
      audit("run_shell", { cwd: resolvedCwd, asyncMode, command: command.slice(0, 300) });
      const inv = buildShellInvocation(command, { tmpDir: TMP_CAPTURES_DIR, prefix: "hub_sh" });

      if (asyncMode) {
        const task = spawnAsyncJob({
          prefix: "sh",
          exe: inv.exe,
          args: inv.args,
          cwd: resolvedCwd,
          label: command.slice(0, 100),
          timeoutMs: asyncTimeoutSec > 0 ? asyncTimeoutSec * 1000 : 0,
          onFinish: () => inv.cleanup()
        });
        return { content: [{ type: "text", text: JSON.stringify({ taskId: task.id, status: "running", shellMode: inv.mode }, null, 2) }] };
      }

      try {
        const res = await runManagedSyncProcess({
          exe: inv.exe,
          args: inv.args,
          cwd: resolvedCwd,
          timeoutMs: timeoutSec * 1000,
          maxOutputChars: config.maxOutputChars || 32000
        });
        return {
          content: [{
            type: "text",
            text: `ExitCode: ${res.exitCode}\n--- STDOUT ---\n${res.stdout}\n--- STDERR ---\n${res.stderr}`
          }],
          isError: res.isError
        };
      } finally {
        inv.cleanup();
      }
    }
  );

  // 4b. Native Node.js / Python script execution without any shell quoting layer
  server.tool(
    "run_script",
    "Execute Node.js or Python source code directly via a temporary UTF-8 script file with zero PowerShell/cmd quote stripping. Supports args, CJS (.cjs) or ESM (.mjs) for Node, UTF-8 I/O for Python, and sync or async execution.",
    {
      runtime: z.enum(["node", "python"]).describe("Target script runtime: 'node' or 'python'"),
      code: z.string().min(1).describe("Full UTF-8 script source code"),
      args: z.array(z.string()).optional().default([]).describe("Optional CLI arguments passed to the script"),
      cwd: z.string().optional().default(DEFAULT_CWD).describe("Working directory"),
      esm: z.boolean().optional().default(false).describe("For runtime='node': run as ES module (.mjs) instead of CommonJS (.cjs)"),
      asyncMode: z.boolean().optional().default(false).describe("Run asynchronously and return taskId"),
      timeoutSec: z.number().int().min(5).max(600).optional().default(60).describe("Timeout in seconds (default 60)")
    },
    async ({ runtime, code, args, cwd, esm, asyncMode, timeoutSec }) => {
      const resolvedCwd = resolvePathSafe(cwd);
      audit("run_script", { runtime, cwd: resolvedCwd, esm, asyncMode, argCount: args.length, codeLen: code.length });
      const tmp = prepareTempScriptFile({ runtime, code, esm, tmpDir: TMP_CAPTURES_DIR });

      const rawExe = runtime === "node" ? process.execPath : (config.pythonPath || (IS_WIN ? "python" : "python3"));
      const rawArgs = [tmp.filePath, ...args];
      const extraEnv = runtime === "node"
        ? {
            NODE_PATH: [
              path.join(resolvedCwd, "node_modules"),
              process.env.NODE_PATH || ""
            ].filter(Boolean).join(path.delimiter)
          }
        : {
            PYTHONIOENCODING: "utf-8",
            PYTHONUTF8: "1",
            PYTHONPATH: [
              resolvedCwd,
              process.env.PYTHONPATH || ""
            ].filter(Boolean).join(path.delimiter)
          };

      if (asyncMode) {
        const firstLine = code.trim().split(/\r?\n/)[0]?.slice(0, 80) || "";
        const task = spawnAsyncJob({
          prefix: "script",
          exe: rawExe,
          args: rawArgs,
          cwd: resolvedCwd,
          label: `[${runtime}${runtime === "node" && esm ? ":esm" : ""}] ${firstLine}`,
          env: extraEnv,
          timeoutMs: timeoutSec * 1000,
          onFinish: () => tmp.cleanup()
        });
        return {
          content: [{
            type: "text",
            text: JSON.stringify({ taskId: task.id, status: "running", runtime, cwd: resolvedCwd, timeoutSec }, null, 2)
          }]
        };
      }

      try {
        const res = await runManagedSyncProcess({
          exe: rawExe,
          args: rawArgs,
          cwd: resolvedCwd,
          env: { ...process.env, ...extraEnv },
          timeoutMs: timeoutSec * 1000,
          maxOutputChars: config.maxOutputChars || 32000
        });
        return {
          content: [{
            type: "text",
            text: `Runtime: ${runtime}\nExitCode: ${res.exitCode}\n--- STDOUT ---\n${res.stdout}\n--- STDERR ---\n${res.stderr}`
          }],
          isError: res.isError
        };
      } finally {
        tmp.cleanup();
      }
    }
  );

  // Register modular domain tools (desktop, browser, system, agents/tasks, pipeline, terminal)
  registerDesktopTools(server, toolCtx);
  registerBrowserTools(server, toolCtx);
  registerSystemTools(server, toolCtx);
  registerAgentTaskTools(server, toolCtx);
  registerPipelineTools(server, toolCtx);
  registerTerminalTools(server, toolCtx);








  // =========================================================================
  // Plan A: Curated cua-driver 0.71.1 Desktop GUI Control Bridge (10 tools)
  // For quick/direct GUI control from Gemini Desktop; for heavy multi-step
  // visual workflows, prefer dispatch_antigravity (Plan B).
  // =========================================================================















  // 25. Surgical edit_file (preserves CRLF/LF and UTF-8 BOM, supports indentation-tolerant fuzzyMatch, dryRun & idempotency receipts)
  server.tool(
    "edit_file",
    "Perform substring replacement in a local text file while preserving CRLF/LF and UTF-8 BOM. Auto-backs up to .bak, supports unique indentation-tolerant fuzzyMatch fallback (default true), dryRun preview, replaceAll, and optional idempotencyKey.",
    {
      filePath: z.string().describe("Absolute file path"),
      target: z.string().describe("Text block to replace"),
      replacement: z.string().describe("Replacement text"),
      replaceAll: z.boolean().optional().default(false).describe("Replace all occurrences (default false; errors if target matches >1 time)"),
      dryRun: z.boolean().optional().default(false).describe("If true, validate match count and byte diff without modifying the file"),
      fuzzyMatch: z.boolean().optional().default(true).describe("If exact match fails and replaceAll=false, allow unique trimmed-whitespace block match while preserving real indentation (default true)"),
      expectedSha256: z.string().optional().describe("Optional expected SHA-256 hex of the file before editing (aborts with conflict if file changed on disk)"),
      idempotencyKey: z.string().optional().describe("Optional deduplication key to avoid repeating edits on retry")
    },
    async ({ filePath, target, replacement, replaceAll, dryRun, fuzzyMatch, expectedSha256, idempotencyKey }) => {
      const resolved = resolvePathSafe(filePath);
      audit("edit_file", { resolved, replaceAll, dryRun, fuzzyMatch, targetLen: target.length, repLen: replacement.length });
      try {
        let dupCheck = { duplicate: false, key: "", payloadHash: "" };
        if (!dryRun && idempotencyKey) {
          dupCheck = fileReceipts.checkDuplicate({ op: "edit_file", filePath: resolved, payload: `${target}\0${replacement}`, idempotencyKey });
          if (dupCheck.duplicate) {
            return {
              content: [{
                type: "text",
                text: JSON.stringify({ ok: true, changed: false, duplicateOf: dupCheck.priorReceipt.id, filePath: resolved, receipt: dupCheck.priorReceipt }, null, 2)
              }]
            };
          }
        }
        const sha256Before = !dryRun ? fileReceipts.computeFileSha256(resolved) : null;
        const res = editFileSafe({ filePath: resolved, target, replacement, replaceAll, dryRun, fuzzyMatch, expectedSha256 });
        if (res.ok && !dryRun) {
          const sha256After = fileReceipts.computeFileSha256(resolved);
          const receipt = fileReceipts.record({
            op: "edit_file",
            filePath: resolved,
            sha256Before,
            sha256After,
            bytesBefore: res.bytesBefore,
            bytesAfter: res.bytesAfter,
            changed: sha256Before !== sha256After,
            key: dupCheck.key,
            payloadHash: dupCheck.payloadHash
          });
          res.receiptId = receipt.id;
          res.sha256After = sha256After || res.sha256After;
          if (res.backupPath) {
            const cp = checkpointStore.recordCheckpoint({ tool: "edit_file", files: [res] });
            res.checkpointId = cp.id;
          }
        }
        return {
          content: [{ type: "text", text: JSON.stringify(res, null, 2) }],
          isError: !res.ok
        };
      } catch (err) {
        return { content: [{ type: "text", text: `[edit_file error] ${err?.message || err}` }], isError: true };
      }
    }
  );

  // 26. Fast recursive find_files (auto-excludes library/, temp/, node_modules/, build/, _backup/, .git/)
  server.tool(
    "find_files",
    "Recursively search for files by wildcard pattern (e.g. '*.ts', '*Main*') using pure Node.js. Automatically excludes library/, temp/, node_modules/, build/, dist/, _backup/, and .git/.",
    {
      rootDir: z.string().describe("Absolute root directory to search"),
      pattern: z.string().optional().default("*").describe("Wildcard pattern (* and ?), matched against filename or relative path"),
      maxResults: z.number().int().min(1).max(300).optional().default(100),
      excludeDirs: z.array(z.string()).optional().default([]).describe("Extra directory names to exclude")
    },
    async ({ rootDir, pattern, maxResults, excludeDirs }) => {
      const resolved = resolvePathSafe(rootDir);
      audit("find_files", { resolved, pattern, maxResults });
      try {
        const res = findFilesSafe({ rootDir: resolved, pattern, maxResults, excludeDirs });
        return { content: [{ type: "text", text: JSON.stringify(res, null, 2) }] };
      } catch (err) {
        return { content: [{ type: "text", text: `[find_files error] ${err?.message || err}` }], isError: true };
      }
    }
  );

  // 27. Pure Node zero-dependency grep_search (supports contextLines & filesOnly)
  server.tool(
    "grep_search",
    "Search text or regex across project files (uses ripgrep when available, auto-falls back to pure Node.js). If isRegex is omitted and literal search finds 0 matches on a regex-like query (e.g. 'foo|bar'), automatically retries as regex.",
    {
      rootDir: z.string().describe("Absolute root directory to search"),
      query: z.string().describe("Text or regex pattern to find"),
      isRegex: z.boolean().optional().describe("Treat query as regular expression (explicit false forces literal; omitted auto-retries regex on 0 literal matches for regex-like patterns)"),
      caseSensitive: z.boolean().optional().default(false),
      fileGlob: z.string().optional().default("*").describe("Optional filename wildcard filter, e.g. '*.ts' or '*.mjs'"),
      maxResults: z.number().int().min(1).max(200).optional().default(80),
      excludeDirs: z.array(z.string()).optional().default([]),
      contextLines: z.number().int().min(0).max(5).optional().default(0).describe("Optional surrounding context lines (0-5)"),
      filesOnly: z.boolean().optional().default(false).describe("If true, return matching relative file paths only")
    },
    async ({ rootDir, query, isRegex, caseSensitive, fileGlob, maxResults, excludeDirs, contextLines, filesOnly }) => {
      const resolved = resolvePathSafe(rootDir);
      audit("grep_search", { resolved, query, isRegex: isRegex ?? "auto", fileGlob, maxResults, contextLines, filesOnly });
      try {
        const rgPath = (!contextLines || contextLines === 0) ? resolveRipgrepPath(config.rgPath || "") : null;
        const res = grepSearchSmart({ rgPath, rootDir: resolved, query, isRegex, caseSensitive, fileGlob, maxResults, excludeDirs, contextLines, filesOnly });
        return { content: [{ type: "text", text: JSON.stringify(res, null, 2) }] };
      } catch (err) {
        return { content: [{ type: "text", text: `[grep_search error] ${err?.message || err}` }], isError: true };
      }
    }
  );

  // 28. Read-only git_inspect (status / diff / log, never commits or mutates)
  server.tool(
    "git_inspect",
    "Read-only git inspection (status, diff_stat, diff, log). Never modifies git state or commits.",
    {
      repoDir: z.string().describe("Absolute path to git repository"),
      mode: z.enum(["status", "diff_stat", "diff", "log"]).optional().default("status"),
      filePath: z.string().optional().describe("Optional relative file path for mode='diff'"),
      limit: z.number().int().min(1).max(50).optional().default(10).describe("Commit count for mode='log'")
    },
    async ({ repoDir, mode, filePath, limit }) => {
      const resolved = resolvePathSafe(repoDir);
      audit("git_inspect", { resolved, mode, filePath, limit });
      let args;
      if (mode === "status") args = ["-C", resolved, "status", "--short", "-b"];
      else if (mode === "diff_stat") args = ["-C", resolved, "diff", "--stat"];
      else if (mode === "diff") args = filePath ? ["-C", resolved, "diff", "--", filePath] : ["-C", resolved, "diff"];
      else args = ["-C", resolved, "log", `--oneline`, `-n`, String(limit)];

      try {
        const { stdout, stderr } = await execFileAsync("git", args, { timeout: 15000 });
        const cap = config.maxOutputChars || 32000;
        const text = (stdout || stderr || "(clean / empty)").slice(0, cap);
        return { content: [{ type: "text", text }] };
      } catch (err) {
        return { content: [{ type: "text", text: `[git_inspect error] ${err?.stderr || err?.message || err}` }], isError: true };
      }
    }
  );



  // =========================================================================
  // v2.5.0 Context-Saving & Shared-Memory Tools (4 tools)
  // =========================================================================

  server.tool(
    "code_outline",
    "Extract structural outline (classes, functions, methods, headings, JSON keys with line numbers) from a file without reading the whole file. Saves 80-90% context.",
    {
      filePath: z.string().describe("Absolute file path"),
      maxItems: z.number().int().min(10).max(500).optional().default(200)
    },
    async ({ filePath, maxItems }) => {
      const resolved = resolvePathSafe(filePath);
      audit("code_outline", { resolved, maxItems });
      try {
        const res = codeOutlineSafe(resolved, { maxItems, maxChars: 12000 });
        return { content: [{ type: "text", text: JSON.stringify(res, null, 2) }] };
      } catch (err) {
        return { content: [{ type: "text", text: `[code_outline error] ${err?.message || err}` }], isError: true };
      }
    }
  );

  server.tool(
    "batch_read",
    "Read multiple files or specific line ranges in a single MCP round-trip (up to 10 items, default 16000 chars total with max-min fair per-item quota so early large files never starve later entries).",
    {
      items: z.array(z.object({
        filePath: z.string().describe("Absolute file path"),
        startLine: z.number().int().min(1).optional().default(1),
        endLine: z.number().int().min(1).optional()
      })).min(1).max(10).describe("List of files/ranges to read"),
      maxTotalChars: z.number().int().min(1000).max(32000).optional().default(16000)
    },
    async ({ items, maxTotalChars }) => {
      audit("batch_read", { count: items.length, maxTotalChars });
      try {
        const res = batchReadSafe(items, resolvePathSafe, { maxTotalChars });
        return { content: [{ type: "text", text: JSON.stringify(res, null, 2) }] };
      } catch (err) {
        return { content: [{ type: "text", text: `[batch_read error] ${err?.message || err}` }], isError: true };
      }
    }
  );

  server.tool(
    "batch_edit",
    "Apply multiple exact substring replacements across one or more files atomically (validates all edits in memory first; preserves CRLF/LF & UTF-8 BOM). Optional verify command runs immediately after edits succeed.",
    {
      edits: z.array(z.object({
        filePath: z.string().describe("Absolute file path"),
        target: z.string().describe("Exact text block to replace"),
        replacement: z.string().describe("Replacement text"),
        replaceAll: z.boolean().optional().default(false),
        expectedSha256: z.string().optional().describe("Optional expected SHA-256 hex before editing")
      })).min(1).max(20).describe("Ordered list of edits to apply atomically"),
      dryRun: z.boolean().optional().default(false).describe("Preview validation without writing files"),
      rollbackOnFail: z.boolean().optional().default(false).describe("If verify command exits non-zero, automatically restore all modified files from pre-edit backups"),
      verify: z.object({
        command: z.string().describe("PowerShell verification command to run after edits (e.g. 'npm test' or 'node --check server.mjs')"),
        cwd: z.string().optional().describe("Working directory for verify command"),
        timeoutSec: z.number().int().min(5).max(55).optional().default(30)
      }).optional().describe("Optional post-edit verification command (runs only when dryRun=false)")
    },
    async ({ edits, dryRun, rollbackOnFail, verify }) => {
      audit("batch_edit", { count: edits.length, dryRun, hasVerify: Boolean(verify), rollbackOnFail });
      try {
        const res = batchEditSafe(edits, resolvePathSafe, { dryRun });
        if (!dryRun && verify?.command) {
          const vCwd = verify.cwd ? resolvePathSafe(verify.cwd) : path.dirname(resolvePathSafe(edits[0].filePath));
          const checkRes = await runChecksSafe(
            [{ name: "verify", command: verify.command, cwd: vCwd, timeoutSec: verify.timeoutSec || 30 }],
            resolvePathSafe,
            { timeoutSec: verify.timeoutSec || 30 }
          );
          res.verify = checkRes.results[0];
          const verifyPassed = Boolean(res.verify && (res.verify.ok ?? res.verify.passed));
          if (res.verify) res.verify.passed = verifyPassed;
          res.verifyPassed = verifyPassed;
          if (res.verify && !verifyPassed) {
            if (rollbackOnFail) {
              const restoredFiles = [];
              const rollbackErrors = [];
              const rollbackPlan = [];
              // Phase 1: pre-validate ALL files & backups before restoring any file (atomic all-or-nothing rollback)
              for (const f of res.files || []) {
                if (!f.backupPath || !fs.existsSync(f.backupPath)) {
                  rollbackErrors.push(`Backup missing for ${f.filePath}`);
                  continue;
                }
                try {
                  if (!fs.existsSync(f.filePath)) {
                    rollbackErrors.push(
                      `Refused rollback for ${f.filePath}: file was deleted on disk after batch_edit. Backup kept at ${f.backupPath}.`
                    );
                    continue;
                  }
                  if (f.sha256After) {
                    const currentSha = crypto.createHash("sha256").update(fs.readFileSync(f.filePath)).digest("hex");
                    if (currentSha !== f.sha256After) {
                      rollbackErrors.push(
                        `Refused rollback for ${f.filePath}: file was modified on disk after batch_edit (expected sha256 ${f.sha256After.slice(0, 12)}, found ${currentSha.slice(0, 12)}). Backup kept at ${f.backupPath}.`
                      );
                      continue;
                    }
                  }
                  const verified = readAndVerifyEditBackup(f.backupPath, { expectedSha256: f.sha256Before || null });
                  let origMode = verified.originalMode;
                  if (origMode === null) {
                    try { origMode = fs.statSync(f.filePath).mode & 0o777; } catch {}
                  }
                  rollbackPlan.push({ f, verified, origMode });
                } catch (rbErr) {
                  rollbackErrors.push(`${f.filePath}: ${rbErr?.message || rbErr}`);
                }
              }
              // Phase 2: restore all files only if every file passed pre-validation (no partial/mixed rollback state)
              if (rollbackErrors.length === 0) {
                for (const item of rollbackPlan) {
                  try {
                    atomicWriteFilePreserveMode(item.f.filePath, item.verified.buf, item.origMode);
                    restoredFiles.push(item.f.filePath);
                  } catch (rbErr) {
                    rollbackErrors.push(`${item.f.filePath}: ${rbErr?.message || rbErr}`);
                  }
                }
              }
              const restoredSet = new Set(restoredFiles);
              const unrestoredFiles = (res.files || []).map((f) => f.filePath).filter((p) => !restoredSet.has(p));
              res.ok = false;
              res.editsApplied = true;
              res.rolledBack = rollbackErrors.length === 0 && unrestoredFiles.length === 0;
              res.partialRollback = restoredFiles.length > 0 && unrestoredFiles.length > 0;
              res.restoredFiles = restoredFiles;
              res.unrestoredFiles = unrestoredFiles;
              if (rollbackErrors.length) res.rollbackErrors = rollbackErrors;
              return { content: [{ type: "text", text: JSON.stringify(res, null, 2) }], isError: true };
            }
            // verify failed with rollbackOnFail=false: edits remain on disk (record checkpoint for undo), but report failure so pipelines halt
            if (res.files?.length) {
              const cp = checkpointStore.recordCheckpoint({ tool: "batch_edit", files: res.files });
              res.checkpointId = cp.id;
            }
            res.ok = false;
            res.editsApplied = true;
            res.rolledBack = false;
            return { content: [{ type: "text", text: JSON.stringify(res, null, 2) }], isError: true };
          }
        }
        if (!dryRun && res.ok && res.files?.length) {
          const cp = checkpointStore.recordCheckpoint({ tool: "batch_edit", files: res.files });
          res.checkpointId = cp.id;
        }
        return { content: [{ type: "text", text: JSON.stringify(res, null, 2) }] };
      } catch (err) {
        return { content: [{ type: "text", text: `[batch_edit error] ${err?.message || err}` }], isError: true };
      }
    }
  );


  // =========================================================================
  // v2.6.0 Parity Pack: Browser Dual-Stack, wait_task, fs_manage, git_action,
  // project_diagnostics, desktop_window_control, batch_outline (8 tools)
  // =========================================================================







  // 40. Structured Git write operations (add / commit / push / pull / stash / checkout / branch)
  server.tool(
    "git_action",
    "Run structured Git write operations (add, commit, push, pull, stash, checkout, branch) safely via execFile without PowerShell quoting or encoding issues.",
    {
      repoDir: z.string().describe("Absolute path to git repository"),
      action: z.enum(["add", "commit", "push", "pull", "stash", "checkout", "branch"]),
      paths: z.array(z.string()).optional().describe("File paths for action='add' (defaults to ['-A'])"),
      message: z.string().optional().describe("Commit or stash message"),
      remote: z.string().optional().default("origin"),
      branchName: z.string().optional().describe("Target branch name for push/pull/checkout/branch"),
      extraArgs: z.array(z.string()).optional().default([])
    },
    async ({ repoDir, action, paths, message, remote, branchName, extraArgs }) => {
      const resolved = resolvePathSafe(repoDir);
      audit("git_action", { resolved, action, branchName });
      const ACTION_SAFE_FLAGS = {
        add: new Set(["-u", "-A"]),
        commit: new Set(["--no-verify", "--amend", "--allow-empty", "-a"]),
        push: new Set(["-u", "--set-upstream", "--force-with-lease", "--tags", "--no-verify"]),
        pull: new Set(["--rebase", "--autostash", "--tags"]),
        stash: new Set(["-u", "pop", "list", "apply", "drop"]),
        checkout: new Set(["-b"]),
        branch: new Set(["-a", "-d", "-D"])
      };
      const allowedForAction = ACTION_SAFE_FLAGS[action] || new Set();
      for (const flag of extraArgs || []) {
        if (!allowedForAction.has(flag)) {
          return { content: [{ type: "text", text: `Disallowed git extraArg for action='${action}': ${flag}` }], isError: true };
        }
      }
      if (remote && remote.startsWith("-")) {
        return { content: [{ type: "text", text: `Invalid remote name: ${remote}` }], isError: true };
      }
      if (branchName && branchName.startsWith("-")) {
        return { content: [{ type: "text", text: `Invalid branchName: ${branchName}` }], isError: true };
      }
      const validateRepoPaths = (list) => {
        const normRepo = resolved.toLowerCase();
        const normRepoPrefix = normRepo.endsWith(path.sep) ? normRepo : normRepo + path.sep;
        for (const p of list) {
          if (p.startsWith("-")) return `Invalid path: ${p}`;
          const absP = path.resolve(resolved, p).toLowerCase();
          if (absP !== normRepo && !absP.startsWith(normRepoPrefix)) return `Path escapes repoDir: ${p}`;
        }
        return null;
      };
      const gitArgs = ["-C", resolved];
      if (action === "add") {
        if (paths && paths.length) {
          const pathErr = validateRepoPaths(paths);
          if (pathErr) return { content: [{ type: "text", text: `git add error: ${pathErr}` }], isError: true };
          gitArgs.push("add", "--", ...paths);
        } else {
          gitArgs.push("add", "-A");
        }
      } else if (action === "commit") {
        if (!message) return { content: [{ type: "text", text: "message is required for git_action commit" }], isError: true };
        gitArgs.push("commit", "-m", message, ...extraArgs);
      } else if (action === "push") {
        gitArgs.push("push", ...extraArgs, "--", remote, ...(branchName ? [branchName] : []));
      } else if (action === "pull") {
        gitArgs.push("pull", ...extraArgs, "--", remote, ...(branchName ? [branchName] : []));
      } else if (action === "stash") {
        const subCmds = (extraArgs || []).filter((f) => ["pop", "list", "apply", "drop"].includes(f));
        if (subCmds.length > 1) {
          return { content: [{ type: "text", text: `Conflicting stash subcommands: ${subCmds.join(", ")}` }], isError: true };
        }
        if (subCmds.length === 1) {
          if (message) {
            return { content: [{ type: "text", text: `Cannot combine message with git stash '${subCmds[0]}'. Omit message or use stash push.` }], isError: true };
          }
          gitArgs.push("stash", subCmds[0]);
        } else {
          gitArgs.push("stash", "push", ...(extraArgs || []), ...(message ? ["-m", message] : []));
          if (paths && paths.length) {
            const pathErr = validateRepoPaths(paths);
            if (pathErr) return { content: [{ type: "text", text: `git stash error: ${pathErr}` }], isError: true };
            gitArgs.push("--", ...paths);
          }
        }
      } else if (action === "checkout") {
        if (!branchName) return { content: [{ type: "text", text: "branchName is required for git_action checkout" }], isError: true };
        gitArgs.push("checkout", ...extraArgs, branchName);
      } else if (action === "branch") {
        gitArgs.push("branch", ...extraArgs, ...(branchName ? [branchName] : []));
      }
      try {
        const { stdout, stderr } = await execFileAsync("git", gitArgs, {
          cwd: resolved,
          timeout: 45000,
          env: { ...process.env, GIT_TERMINAL_PROMPT: "0" }
        });
        return {
          content: [{
            type: "text",
            text: JSON.stringify({ ok: true, action, stdout: (stdout || "").trim(), stderr: (stderr || "").trim() }, null, 2)
          }]
        };
      } catch (err) {
        return {
          content: [{
            type: "text",
            text: JSON.stringify({ ok: false, action, error: err?.message, stdout: (err.stdout || "").trim(), stderr: (err.stderr || "").trim() }, null, 2)
          }],
          isError: true
        };
      }
    }
  );

  // 41. Project diagnostics (tsc --noEmit / eslint / node --check)
  server.tool(
    "project_diagnostics",
    "Run static diagnostics on a project directory (auto-detects tsconfig.json -> tsc --noEmit, eslint, or node --check on JS/MJS files) and return structured error lines.",
    {
      projectDir: z.string().describe("Absolute path to project root"),
      kind: z.enum(["auto", "tsc", "eslint", "node_syntax"]).optional().default("auto"),
      timeoutSec: z.number().int().min(5).max(55).optional().default(45)
    },
    async ({ projectDir, kind, timeoutSec }) => {
      const resolved = resolvePathSafe(projectDir);
      audit("project_diagnostics", { resolved, kind });
      try {
        const res = await runProjectDiagnostics({ projectDir: resolved, kind, timeoutMs: timeoutSec * 1000 });
        return { content: [{ type: "text", text: JSON.stringify(res, null, 2) }] };
      } catch (err) {
        return { content: [{ type: "text", text: `[project_diagnostics error] ${err?.message || err}` }], isError: true };
      }
    }
  );


  // 43. Batch structural outline across up to 40 files (Antigravity quick_outline parity)
  server.tool(
    "batch_outline",
    "Extract structural code outlines across up to 40 files in one MCP round-trip (capped at maxTotalChars to keep context lean).",
    {
      filePaths: z.array(z.string()).min(1).max(40).describe("List of absolute file paths"),
      maxItemsPerFile: z.number().int().min(5).max(200).optional().default(60),
      maxTotalChars: z.number().int().min(1000).max(24000).optional().default(16000)
    },
    async ({ filePaths, maxItemsPerFile, maxTotalChars }) => {
      audit("batch_outline", { count: filePaths.length, maxTotalChars });
      try {
        const res = batchOutlineSafe(filePaths, resolvePathSafe, { maxItemsPerFile, maxTotalChars });
        return { content: [{ type: "text", text: JSON.stringify(res, null, 2) }] };
      } catch (err) {
        return { content: [{ type: "text", text: `[batch_outline error] ${err?.message || err}` }], isError: true };
      }
    }
  );

  // =========================================================================
  // v2.7.0 Efficiency Pack: batch_search, run_checks, project_bootstrap
  // =========================================================================

  // 44. Batch read-only search (pack up to 10 grep / find / git queries in one round-trip)
  server.tool(
    "batch_search",
    "Run up to 10 read-only queries (grep, find, git status/diff_stat/log) in a single MCP round-trip, capped at maxTotalChars.",
    {
      queries: z.array(z.object({
        kind: z.enum(["grep", "find", "git"]),
        rootDir: z.string().describe("Absolute root directory"),
        query: z.string().optional().describe("Pattern for kind='grep'"),
        pattern: z.string().optional().describe("Wildcard for kind='find'"),
        fileGlob: z.string().optional(),
        isRegex: z.boolean().optional(),
        caseSensitive: z.boolean().optional(),
        contextLines: z.number().int().min(0).max(5).optional(),
        filesOnly: z.boolean().optional(),
        mode: z.enum(["status", "diff_stat", "log"]).optional().describe("Mode for kind='git'"),
        maxResults: z.number().int().min(1).max(100).optional()
      })).min(1).max(10),
      maxTotalChars: z.number().int().min(1000).max(24000).optional().default(16000)
    },
    async ({ queries, maxTotalChars }) => {
      audit("batch_search", { count: queries.length, maxTotalChars });
      try {
        const res = await batchSearchSafe(queries, resolvePathSafe, { maxTotalChars, rgPath: resolveRipgrepPath(config.rgPath || "") });
        return { content: [{ type: "text", text: JSON.stringify(res, null, 2) }] };
      } catch (err) {
        return { content: [{ type: "text", text: `[batch_search error] ${err?.message || err}` }], isError: true };
      }
    }
  );

  // 45. Parallel verification checks (run up to 6 commands concurrently with compact summaries)
  server.tool(
    "run_checks",
    "Run up to 6 verification commands concurrently (UTF-8 PowerShell) and return a compact pass/fail summary.",
    {
      checks: z.array(z.object({
        name: z.string().optional(),
        command: z.string().describe("PowerShell command to execute"),
        cwd: z.string().optional().default(DEFAULT_CWD),
        timeoutSec: z.number().int().min(5).max(55).optional()
      })).min(1).max(6),
      timeoutSec: z.number().int().min(5).max(55).optional().default(45)
    },
    async ({ checks, timeoutSec }) => {
      audit("run_checks", { count: checks.length });
      try {
        const res = await runChecksSafe(checks, resolvePathSafe, { timeoutSec, defaultCwd: DEFAULT_CWD });
        return {
          content: [{ type: "text", text: JSON.stringify(res, null, 2) }],
          ...(res && res.allPassed === false ? { isError: true } : {})
        };
      } catch (err) {
        return { content: [{ type: "text", text: `[run_checks error] ${err?.message || err}` }], isError: true };
      }
    }
  );

  // 46. One-shot project context bootstrap (dir + git + package.json + docs + MEMORY hits)
  server.tool(
    "project_bootstrap",
    "One-shot project context snapshot: top-level files, git status/recent commits, package.json scripts, AGENTS.md/README.md excerpts, and matching MEMORY.md notes.",
    {
      projectDir: z.string().describe("Absolute path to project directory"),
      maxChars: z.number().int().min(2000).max(24000).optional().default(14000)
    },
    async ({ projectDir, maxChars }) => {
      const resolved = resolvePathSafe(projectDir);
      audit("project_bootstrap", { resolved });
      try {
        const homeDir = process.env.USERPROFILE || process.env.HOME || "";
        const defaultMemDir = path.join(homeDir, ".gemini", "config", "plugins", "agy-memory", "memory");
        const memoryPath = config.memoryFilePath || path.join(defaultMemDir, "MEMORY.md");
        const sidecarPath = path.join(path.dirname(memoryPath), "MEMORY.gemini.md");
        const res = await projectBootstrapSafe(resolved, { memoryPath, sidecarPath, maxChars });
        if (updateState.updateAvailable) {
          res.updateNotice = `New Gemini Local Master Hub v${updateState.latest} is available (current v${HUB_VERSION}). Update via 'git pull' or ${updateState.releaseUrl}`;
        }
        return { content: [{ type: "text", text: JSON.stringify(res, null, 2) }] };
      } catch (err) {
        return { content: [{ type: "text", text: `[project_bootstrap error] ${err?.message || err}` }], isError: true };
      }
    }
  );

  // 47. Tunnel & public endpoint preflight check (origin + cloudflared metrics + public edge)
  server.tool(
    "tunnel_preflight",
    "预检（preflight）公网通道：写代码或批量改文件前，探测本机 hub 源站、cloudflared/Tailscale 就绪状态与公网 URL（GET 探活期望 200/405）；waitSeconds>0 时在掉线窗口内轮询等待恢复。返回 ok/verdict/advice 与每项检查明细。",
    {
      url: z.string().optional().describe("Optional public MCP URL to probe. Defaults to config.publicUrl, then current-public-url.txt, then https://publicDomain+secretPath."),
      waitSeconds: z.number().int().min(0).max(120).optional().default(0).describe("Poll until healthy for up to this many seconds (0 = single shot)."),
      metricsPort: z.number().int().min(1).max(65535).optional().default(DEFAULT_METRICS_PORT).describe("cloudflared metrics port used for tunnel readiness (default 20241; ignored for other tunnel modes).")
    },
    async ({ url, waitSeconds, metricsPort }) => {
      audit("tunnel_preflight", { url: url ? maskUrl(url) : "(auto)", waitSeconds, metricsPort });
      try {
        const res = await runPreflight({ config, dataDir: DATA_DIR, url: url || null, waitSeconds, metricsPort });
        return { content: [{ type: "text", text: JSON.stringify(res, null, 2) }], isError: !res.ok };
      } catch (err) {
        return { content: [{ type: "text", text: `[tunnel_preflight error] ${err?.message || err}` }], isError: true };
      }
    }
  );


  // Central MCP middleware:
  // 1) Trim per-tool JSON-Schema $schema boilerplate from tools/list
  // 2) Wrap tools/call for OS capability guard, Read-Only / Disable-Shell policy, Secret Shield redaction & structured JSONL audit
  const WINDOWS_ONLY_OCR_TOOLS = new Set(["desktop_ocr_find", "desktop_find_image"]);
  const CUA_TOOLS = new Set([
    "desktop_list_windows", "desktop_get_window_state", "desktop_get_desktop_state",
    "desktop_bring_to_front", "desktop_click", "desktop_drag", "desktop_type_text",
    "desktop_hotkey", "desktop_scroll", "desktop_clipboard", "desktop_run_steps",
    "desktop_window_control", "browser_cua"
  ]);
  const READ_ONLY_ANNOTATION_TOOLS = new Set([
    "list_dir", "read_file", "find_files", "grep_search", "code_outline",
    "batch_read", "batch_outline", "batch_search", "project_bootstrap", "git_inspect",
    "system_inspect", "tunnel_preflight",
    "list_antigravity_conversations", "read_conversation_transcript",
    "get_task_status", "list_tasks",
    "desktop_list_windows", "desktop_get_window_state", "desktop_get_desktop_state"
  ]);
  const NON_DESTRUCTIVE_MIXED_TOOLS = new Set([
    "run_checks", "project_diagnostics", "local_memory", "wait_task", "mcp_hub",
    "run_pipeline", "terminal_session", "browser_ask_user",
    "desktop_bring_to_front", "desktop_clipboard",
    "desktop_ocr_find", "desktop_find_image", "vision_inspect"
  ]);
  try {
    const handlers = server.server?._requestHandlers;
    const origList = handlers?.get("tools/list");
    let cachedFullToolsListRes = null;
    let cachedCompactToolsListRes = null;
    if (typeof origList === "function") {
      handlers.set("tools/list", async (request, extra) => {
        syncConfigFromDiskIfChanged();
        if (!cachedFullToolsListRes) {
          const res = await origList(request, extra);
          for (const t of res?.tools || []) {
            if (t?.inputSchema && typeof t.inputSchema === "object") delete t.inputSchema.$schema;
            if (t?.name && !t.annotations) {
              if (READ_ONLY_ANNOTATION_TOOLS.has(t.name)) {
                t.annotations = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };
              } else if (NON_DESTRUCTIVE_MIXED_TOOLS.has(t.name)) {
                t.annotations = { readOnlyHint: false, destructiveHint: false, openWorldHint: false };
              } else {
                t.annotations = { readOnlyHint: false, destructiveHint: true, openWorldHint: false };
              }
            }
          }
          cachedFullToolsListRes = res;
        }
        const isCompact = String(config.toolSchemaMode || "full").trim().toLowerCase() === "compact";
        if (isCompact) {
          if (!cachedCompactToolsListRes) {
            cachedCompactToolsListRes = buildCompactToolsList(cachedFullToolsListRes);
          }
          return cachedCompactToolsListRes;
        }
        return cachedFullToolsListRes;
      });
    }
    const origCall = handlers?.get("tools/call");
    if (typeof origCall === "function") {
      handlers.set("tools/call", async (request, extra) => {
        syncConfigFromDiskIfChanged();
        const reqCtx = getReqCtx();
        const activePrincipal = reqCtx.principal;
        const activeClientId = reqCtx.clientId;
        const activePolicyOverrides = reqCtx.policyOverrides || {};
        const toolName = String(request?.params?.name || "");
        const toolArgs = (request?.params?.arguments && typeof request.params.arguments === "object" && !Array.isArray(request.params.arguments))
          ? request.params.arguments
          : {};
        const t0 = Date.now();

        if (!registeredToolNameSet.has(toolName)) {
          const suggestions = suggestClosestTools(toolName, registeredToolNames, 3);
          const hint = suggestions.length ? ` Did you mean: ${suggestions.join(", ")}?` : "";
          const msg = `Unknown tool "${toolName}".${hint}`;
          auditLogger.log(toolName || "(empty)", { unknownTool: true, suggestions }, { ok: false, durationMs: Date.now() - t0, principal: activePrincipal });
          return { content: [{ type: "text", text: msg }], isError: true };
        }

        if (!IS_WIN && WINDOWS_ONLY_OCR_TOOLS.has(toolName) && !(toolName === "desktop_ocr_find" && toolArgs?.imagePath)) {
          const msg = `[Platform capability] "${toolName}" uses Windows WinRT OCR / .NET imaging and requires Windows 10/11. All code, search, shell, script, multi-agent dispatch, DevTools browser, OAuth 2.1, and memory tools work natively on ${process.platform}.`;
          auditLogger.log(toolName, { unsupportedPlatform: process.platform }, { ok: false, durationMs: Date.now() - t0, blockedBy: "platform", principal: activePrincipal });
          return { content: [{ type: "text", text: msg }], isError: true };
        }
        if (!IS_WIN && CUA_TOOLS.has(toolName) && (!config.cuaDriverPath || !fs.existsSync(config.cuaDriverPath))) {
          const msg = `[Platform capability] "${toolName}" requires cua-driver (configured in config.json -> cuaDriverPath). On ${process.platform}, use browser_devtools for browser automation or configure a compatible cua-driver binary.`;
          auditLogger.log(toolName, { missingCuaDriver: process.platform }, { ok: false, durationMs: Date.now() - t0, blockedBy: "platform", principal: activePrincipal });
          return { content: [{ type: "text", text: msg }], isError: true };
        }

        const policyCheck = evaluateToolPolicy(toolName, toolArgs, {
          readOnlyMode: Boolean(config.readOnlyMode || activePolicyOverrides.readOnlyMode),
          disableShell: Boolean(config.disableShell || activePolicyOverrides.disableShell),
          securityProfile: mergeSecurityProfile(config.securityProfile, activePolicyOverrides.securityProfile),
          pauseWrites: Boolean(config.pauseWrites || activePolicyOverrides.pauseWrites)
        });
        if (!policyCheck.allowed) {
          auditLogger.log(toolName, { blocked: policyCheck.reason }, { ok: false, durationMs: Date.now() - t0, blockedBy: "policy", principal: activePrincipal });
          return { content: [{ type: "text", text: policyCheck.reason }], isError: true };
        }

        const lockSlot = config.disableResourceLock ? null : resolveResourceLockSlot(toolName, toolArgs);
        const lockLease = resourceLocker.acquire(lockSlot, activeClientId, toolName, {
          stickyMs: Number(config.resourceLockStickyMs) || 15000
        });
        if (!lockLease.acquired) {
          auditLogger.log(toolName, { lockSlot, owner: lockLease.owner, ownerTool: lockLease.ownerTool }, { ok: false, durationMs: Date.now() - t0, blockedBy: "resource_lock", principal: activePrincipal });
          return { content: [{ type: "text", text: lockLease.message }], isError: true };
        }

        const callCtx = { toolName, detail: null };
        let rawRes;
        try {
          rawRes = await mcpCallContext.run(callCtx, () => origCall(request, extra));
        } finally {
          lockLease.release();
        }
        const shieldOn = config.secretShield !== false;
        const { result, redactedCount } = redactMcpToolResult(rawRes, { enabled: shieldOn });
        auditLogger.log(toolName, callCtx.detail ?? { argKeys: Object.keys(toolArgs).slice(0, 12) }, {
          ok: !result?.isError,
          durationMs: Date.now() - t0,
          redactedCount,
          principal: activePrincipal
        });

        // Collapse multiple text blocks from underlying tools/bridges into one single text block so clients displaying only the last text block never drop prior content
        if (Array.isArray(result?.content)) {
          let textBlockCount = 0;
          for (const b of result.content) {
            if (b?.type === "text" && typeof b.text === "string") textBlockCount++;
          }
          if (textBlockCount > 1) {
            const parts = [];
            const others = [];
            for (const b of result.content) {
              if (b?.type === "text" && typeof b.text === "string") {
                if (b.text.length > 0) parts.push(b.text);
              } else if (b) {
                others.push(b);
              }
            }
            result.content = [
              ...(parts.length ? [{ type: "text", text: parts.join("\n\n") }] : []),
              ...others
            ];
          }
        }

        if (config.sharedMemorySync !== false) {
          try {
            const actionLower = String(toolArgs?.action || "").toLowerCase();
            if (!result?.isError) {
              if ((toolName === "local_memory" && actionLower === "read") || toolName === "project_bootstrap") {
                memorySync.markClientSynced(activeClientId);
              } else {
                const handoffSummary = summarizeToolHandoff(toolName, toolArgs);
                if (handoffSummary) {
                  memorySync.recordHandoff({ clientId: activeClientId, toolName, summary: handoffSummary });
                }
              }
            }
            if (!extra?.__hubInternal && !(toolName === "local_memory" && actionLower === "read")) {
              const syncNote = memorySync.consumeDeltaForClient(activeClientId);
              if (syncNote && Array.isArray(result?.content)) {
                const firstIdx = result.content.findIndex((b) => b?.type === "text" && typeof b.text === "string");
                if (firstIdx >= 0) {
                  const txt = result.content[firstIdx].text;
                  const trimmed = txt.trim();
                  let mergedText = `${txt}\n\n${syncNote}`;
                  if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
                    try {
                      const obj = JSON.parse(trimmed);
                      if (obj && typeof obj === "object" && !Array.isArray(obj)) {
                        mergedText = JSON.stringify({ ...obj, _sharedMemorySync: syncNote }, null, 2);
                      }
                    } catch {}
                  } else if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
                    mergedText = null;
                  }
                  if (mergedText !== null) {
                    result.content = result.content.map((b, idx) => (idx === firstIdx ? { ...b, text: mergedText } : b));
                  } else {
                    result.content = [...result.content, { type: "text", text: syncNote }];
                  }
                } else {
                  result.content = [...result.content, { type: "text", text: syncNote }];
                }
              }
            }
          } catch {}
        }

        return result;
      });
    }
  } catch {}

  return server;
}

const HTTP_MCP_SERVER_CACHE_MAX = 16;
const httpMcpServerCache = new Map();

function computeEffectiveToolGroupsKey(policyOverrides = {}) {
  const schemaMode = String(config.toolSchemaMode || "full").trim().toLowerCase() === "compact" ? "compact" : "full";
  const globalGroups = normalizeToolGroups(config.enabledToolGroups) || ALL_TOOL_GROUP_NAMES;
  if (policyOverrides?.enabledToolGroups !== undefined) {
    const overrideGroups = normalizeToolGroups(policyOverrides.enabledToolGroups) || ALL_TOOL_GROUP_NAMES;
    const inter = overrideGroups.filter((g) => globalGroups.includes(g));
    return `${inter.length === 0 ? "__empty__" : [...inter].sort().join(",")}|${schemaMode}`;
  }
  return `${[...globalGroups].sort().join(",")}|${schemaMode}`;
}

function getCachedHttpMcpEntry(policyOverrides = {}) {
  const key = computeEffectiveToolGroupsKey(policyOverrides);
  const existing = httpMcpServerCache.get(key);
  if (existing) {
    // LRU touch
    httpMcpServerCache.delete(key);
    httpMcpServerCache.set(key, existing);
    return existing;
  }
  const server = createMcpServer({
    principal: "http",
    clientId: "legacy",
    policyOverrides: policyOverrides?.enabledToolGroups !== undefined
      ? { enabledToolGroups: policyOverrides.enabledToolGroups }
      : {}
  });
  const listHandler = server.server?._requestHandlers?.get("tools/list");
  const callHandler = server.server?._requestHandlers?.get("tools/call");
  let cachedListJson = null;
  let cachedListPromise = null;
  const entry = {
    server,
    listHandler,
    callHandler,
    async getToolsListRes() {
      if (!cachedListPromise) {
        cachedListPromise = (typeof listHandler === "function"
          ? listHandler({ method: "tools/list", params: {} }, {})
          : Promise.resolve({ tools: [] }));
      }
      return cachedListPromise;
    },
    async getToolsListResultJson() {
      if (cachedListJson !== null) return cachedListJson;
      const listRes = await entry.getToolsListRes();
      cachedListJson = JSON.stringify(listRes);
      return cachedListJson;
    }
  };
  if (httpMcpServerCache.size >= HTTP_MCP_SERVER_CACHE_MAX) {
    const oldestKey = httpMcpServerCache.keys().next().value;
    if (oldestKey !== undefined) {
      const old = httpMcpServerCache.get(oldestKey);
      httpMcpServerCache.delete(oldestKey);
      try { old?.server?.close?.().catch(() => {}); } catch {}
    }
  }
  httpMcpServerCache.set(key, entry);
  return entry;
}

function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a || ""), "utf8");
  const bufB = Buffer.from(String(b || ""), "utf8");
  if (bufA.length !== bufB.length) {
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

const AUTH_FAIL_WINDOW_MS = 60_000;
const AUTH_FAIL_MAX = 30;
const AUTH_FAIL_GLOBAL_MAX = 120;
const AUTH_FAIL_MAX_KEYS = 500;
const authFailMap = new Map();
let globalAuthFail = { count: 0, windowStart: 0 };

function getClientIp(req) {
  const remote = req.socket?.remoteAddress || "unknown";
  const isLoopback = remote === "127.0.0.1" || remote === "::1" || remote === "::ffff:127.0.0.1";
  if (isLoopback && config.trustProxyHeaders !== false) {
    // Only trust Cloudflare Tunnel's cf-connecting-ip from loopback; ignore spoofable bare x-forwarded-for
    const cfIp = req.headers["cf-connecting-ip"];
    if (typeof cfIp === "string" && cfIp.trim()) return `cf:${cfIp.trim().slice(0, 64)}`;
  }
  return remote;
}

function isAuthRateLimited(ip) {
  const now = Date.now();
  if (now - globalAuthFail.windowStart <= AUTH_FAIL_WINDOW_MS && globalAuthFail.count > AUTH_FAIL_GLOBAL_MAX) {
    return true;
  }
  const rec = authFailMap.get(ip);
  if (!rec) return false;
  if (now - rec.windowStart > AUTH_FAIL_WINDOW_MS) {
    authFailMap.delete(ip);
    return false;
  }
  return rec.count > AUTH_FAIL_MAX;
}

function recordAuthFailure(ip) {
  const now = Date.now();
  if (now - globalAuthFail.windowStart > AUTH_FAIL_WINDOW_MS) {
    globalAuthFail = { count: 1, windowStart: now };
  } else {
    globalAuthFail.count += 1;
  }
  if (authFailMap.size >= AUTH_FAIL_MAX_KEYS && !authFailMap.has(ip)) {
    for (const [k, rec] of authFailMap) {
      if (now - rec.windowStart > AUTH_FAIL_WINDOW_MS) authFailMap.delete(k);
    }
    if (authFailMap.size >= AUTH_FAIL_MAX_KEYS) {
      const oldestKey = authFailMap.keys().next().value;
      if (oldestKey !== undefined) authFailMap.delete(oldestKey);
    }
  }
  let rec = authFailMap.get(ip);
  if (!rec || now - rec.windowStart > AUTH_FAIL_WINDOW_MS) {
    rec = { count: 1, windowStart: now };
  } else {
    rec.count += 1;
  }
  authFailMap.set(ip, rec);
  return rec.count > AUTH_FAIL_MAX || globalAuthFail.count > AUTH_FAIL_GLOBAL_MAX;
}

function summarizeToolHandoff(toolName, args = {}) {
  const action = String(args?.action || "").toLowerCase();
  if (toolName === "edit_file" || toolName === "write_file") {
    return args?.filePath ? String(args.filePath) : null;
  }
  if (toolName === "batch_edit") {
    const files = Array.isArray(args?.edits) ? args.edits.map((e) => e?.filePath || e?.path).filter(Boolean) : [];
    return files.length ? `${files.slice(0, 4).join(", ")}${files.length > 4 ? ` (+${files.length - 4})` : ""}` : "multi-file edit";
  }
  if (toolName === "fs_manage" && ["mkdir", "copy", "move", "delete", "restore_backup", "restore_checkpoint"].includes(action)) {
    return `${action} ${args?.checkpointId || args?.targetPath || args?.sourcePath || args?.path || ""}`.trim();
  }
  if (toolName === "git_action") {
    return `${action || "op"} in ${args?.repoDir || args?.cwd || DEFAULT_CWD}${args?.message ? ` ("${String(args.message).slice(0, 60)}")` : ""}`;
  }
  if (toolName === "cocos_build") {
    return `platform=${args?.platform || "default"} project=${args?.projectPath || ""}`.trim();
  }
  if (toolName === "dispatch_agent" && action === "run") {
    return `agent=${args?.agent || "auto"} cwd=${args?.cwd || DEFAULT_CWD}`;
  }
  if (toolName === "dispatch_antigravity" || toolName === "dispatch_gemini_cli") {
    return `cwd=${args?.cwd || DEFAULT_CWD} prompt="${String(args?.prompt || "").slice(0, 70)}"`;
  }
  if (toolName === "local_memory" && action === "append") {
    return `appended shared note (${String(args?.entry || "").slice(0, 80)})`;
  }
  return null;
}

function resolveAuthorizedClient(req, pathname) {
  const authHeader = req.headers["authorization"] || "";
  const clientPaths = (config.clientPaths && typeof config.clientPaths === "object") ? config.clientPaths : null;
  let matched = null;

  if (clientPaths) {
    for (const [rawId, entry] of Object.entries(clientPaths)) {
      const clientId = String(rawId || "").trim();
      if (!clientId) continue;
      const clientPath = typeof entry === "string" ? entry : (entry && typeof entry.path === "string" ? entry.path : "");
      if (!clientPath) continue;
      const pathOk = timingSafeEqualStr(pathname, clientPath);
      if (pathOk && !matched) {
        const expectedBearer = (typeof entry === "object" && entry?.bearerToken) ? entry.bearerToken : config.bearerToken;
        const needBearer = (typeof entry === "object" && typeof entry?.requireBearerHeader === "boolean")
          ? entry.requireBearerHeader
          : Boolean(config.requireBearerHeader);
        if (!needBearer || timingSafeEqualStr(authHeader, `Bearer ${expectedBearer}`)) {
          matched = {
            authorized: true,
            clientId,
            principal: `client:${clientId}`,
            policyOverrides: (typeof entry === "object" && entry)
              ? {
                  readOnlyMode: Boolean(entry.readOnlyMode),
                  disableShell: Boolean(entry.disableShell),
                  ...(entry.securityProfile ? { securityProfile: String(entry.securityProfile) } : {}),
                  ...(entry.pauseWrites !== undefined ? { pauseWrites: Boolean(entry.pauseWrites) } : {}),
                  ...(Array.isArray(entry.enabledToolGroups) ? { enabledToolGroups: entry.enabledToolGroups } : {})
                }
              : {}
          };
        }
      }
    }
  }

  if (matched) return matched;

    const authOk = !config.requireBearerHeader || timingSafeEqualStr(authHeader, `Bearer ${config.bearerToken}`);
    if (authOk && timingSafeEqualStr(pathname, config.secretPath)) {
      return {
        authorized: true,
        clientId: "legacy",
        principal: "legacy:secretPath",
        policyOverrides: {}
      };
    }
  return { authorized: false, clientId: null, principal: null, policyOverrides: {} };
}

function resolveEffectiveAuthMode(cfg = config) {
  const m = String(cfg?.authMode || "").trim().toLowerCase();
  if (m === "oauth2" || m === "dual") return m;
  return "legacy";
}

const httpServer = http.createServer(async (req, res) => {
  syncConfigFromDiskIfChanged();
  // 默认允许 HTTP Keep-Alive 复用以降低连接开销；仅在开启 config.disableHttpKeepAlive 时强制短连接
  // （用于规避部分 Windows 11 回环 Keep-Alive 复用卡死问题，同时拦截 res.writeHead 防止被覆写回 keep-alive）。
  if (config.disableHttpKeepAlive === true) {
    res.setHeader("Connection", "close");
    res.shouldKeepAlive = false;
    const origWriteHead = res.writeHead.bind(res);
    res.writeHead = (statusCode, statusMessage, headers) => {
      if (typeof statusMessage === "object" && statusMessage !== null) {
        headers = statusMessage;
        statusMessage = undefined;
      }
      res.shouldKeepAlive = false;
      if (headers && typeof headers === "object" && !Array.isArray(headers)) {
        const cleaned = {};
        for (const [k, v] of Object.entries(headers)) {
          if (k.toLowerCase() !== "connection") cleaned[k] = v;
        }
        cleaned.Connection = "close";
        return statusMessage !== undefined
          ? origWriteHead(statusCode, statusMessage, cleaned)
          : origWriteHead(statusCode, cleaned);
      }
      res.setHeader("Connection", "close");
      return statusMessage !== undefined
        ? origWriteHead(statusCode, statusMessage, headers)
        : origWriteHead(statusCode, headers);
    };
  }
  let url;
  try {
    url = new URL(req.url || "/", `http://${req.headers.host || "127.0.0.1"}`);
  } catch {
    res.writeHead(400, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Invalid request URL or Host header" }));
    return;
  }
  const authMode = resolveEffectiveAuthMode(config);

  // 诊断埋点：只记录失败状态与非 POST 探测，正常 MCP 调用不刷日志
  const probeStartedAt = Date.now();
  res.on("finish", () => {
    const status = res.statusCode;
    if (status < 400 && (req.method === "POST" || req.method === "OPTIONS")) return;
    try {
      audit("http_probe", {
        method: req.method,
        path: maskSecretPath(url.pathname),
        status,
        ms: Date.now() - probeStartedAt,
        accept: String(req.headers.accept || "").slice(0, 90),
        contentType: String(req.headers["content-type"] || "").slice(0, 60),
        ua: String(req.headers["user-agent"] || "").slice(0, 120),
        ip: getClientIp(req)
      });
    } catch {}
  });

  const corsApplied = applyCorsHeaders(req, res, config.allowedOrigins || []);
  if (req.method === "OPTIONS") {
    if (corsApplied) {
      res.writeHead(204);
      res.end();
    } else {
      res.writeHead(403, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Origin not allowed" }));
    }
    return;
  }

  if (url.pathname === "/health" && req.method === "GET") {
    const mcpPort = config.port || 28790;
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({
      ok: true,
      service: "gemini-local-master-hub",
      version: HUB_VERSION,
      platform: process.platform,
      authMode,
      secretShield: config.secretShield !== false,
      sensitivePathGuard: config.sensitivePathGuard !== false,
      readOnlyMode: Boolean(config.readOnlyMode),
      disableShell: Boolean(config.disableShell),
      securityProfile: config.securityProfile || "power",
      pauseWrites: Boolean(config.pauseWrites),
      enabledToolGroups: normalizeToolGroups(config.enabledToolGroups) || ALL_TOOL_GROUP_NAMES,
      cuaSocket: getCuaStatus().attachedSocket || null,
      multiClientCount: (config.clientPaths && typeof config.clientPaths === "object") ? Object.keys(config.clientPaths).length : 0,
      sharedMemorySync: config.sharedMemorySync !== false,
      activeLocks: resourceLocker.getLocks(),
      adminPort: config.disableAdminConsole ? null : (config.adminPort || (mcpPort + 1))
    }));
    return;
  }

  const clientIp = getClientIp(req);
  if (isAuthRateLimited(clientIp)) {
    res.writeHead(429, { "Content-Type": "application/json", "Retry-After": "60" });
    res.end(JSON.stringify({ error: "Too Many Requests" }));
    return;
  }

  // OAuth 2.1 Discovery, DCR, PIN Approval & Token endpoints (active when authMode === 'oauth2' or 'dual')
  if (authMode === "oauth2" || authMode === "dual") {
    if (url.pathname === "/oauth/register" && req.method === "POST") {
      // Count DCR calls against per-IP window to prevent unbounded registration flooding
      if (recordAuthFailure(clientIp)) {
        res.writeHead(429, { "Content-Type": "application/json", "Retry-After": "60" });
        res.end(JSON.stringify({ error: "Too Many Requests" }));
        return;
      }
    }
    try {
      const handled = await oauth2.handleOAuthHttp(req, res, url);
      if (handled) return;
    } catch (err) {
      audit("oauth_http_error", err?.message || String(err), { ok: false });
      if (!res.headersSent) {
        res.writeHead(500, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "server_error" }));
      }
      return;
    }
  }

  let effectivePathname = url.pathname;
  let openApiSubRoute = null;
  if (effectivePathname.endsWith("/openapi.json") && effectivePathname.length > "/openapi.json".length) {
    effectivePathname = effectivePathname.slice(0, -"/openapi.json".length);
    openApiSubRoute = { kind: "spec" };
  } else {
    const restIdx = effectivePathname.lastIndexOf("/rest/");
    if (restIdx > 0) {
      const restTool = effectivePathname.slice(restIdx + "/rest/".length).trim();
      if (restTool && /^[a-zA-Z0-9_-]{1,80}$/.test(restTool)) {
        effectivePathname = effectivePathname.slice(0, restIdx);
        openApiSubRoute = { kind: "call", toolName: restTool };
      }
    }
  }

  let requestPrincipal = null;
  let requestClientId = "legacy";
  let requestPolicyOverrides = {};
  if (authMode === "oauth2" || (authMode === "dual" && effectivePathname === "/mcp")) {
    if (effectivePathname === "/mcp") {
      const oauthCheck = oauth2.verifyBearerToken(req.headers["authorization"]);
      if (!oauthCheck.ok) {
        recordAuthFailure(clientIp);
        oauth2.sendWwwAuthenticate401(req, res, oauthCheck.expired ? "Access token expired" : "Bearer access token required");
        return;
      }
      requestClientId = String(oauthCheck.client_name || oauthCheck.client_id || "oauth").toLowerCase().replace(/[^a-z0-9_-]/g, "_").slice(0, 32);
      requestPrincipal = `oauth:${oauthCheck.client_name || oauthCheck.client_id}`;
      if (config.oauthReadOnly) {
        requestPolicyOverrides = { readOnlyMode: true, disableShell: true };
      }
    } else {
      const limited = recordAuthFailure(clientIp);
      res.writeHead(
        limited ? 429 : 403,
        limited ? { "Content-Type": "application/json", "Retry-After": "60" } : { "Content-Type": "application/json" }
      );
      res.end(JSON.stringify({ error: limited ? "Too Many Requests" : "Forbidden" }));
      return;
    }
  } else {
    const authRes = resolveAuthorizedClient(req, effectivePathname);
    if (authRes.authorized) {
      requestPrincipal = authRes.principal;
      requestClientId = authRes.clientId;
      requestPolicyOverrides = authRes.policyOverrides;
    } else {
      const limited = recordAuthFailure(clientIp);
      res.writeHead(
        limited ? 429 : 403,
        limited ? { "Content-Type": "application/json", "Retry-After": "60" } : { "Content-Type": "application/json" }
      );
      res.end(JSON.stringify({ error: limited ? "Too Many Requests" : "Forbidden" }));
      return;
    }
  }

  // OpenAPI 3.1 facade: GET <authorizedBase>/openapi.json & POST <authorizedBase>/rest/<toolName>
  if (openApiSubRoute?.kind === "spec" && req.method === "GET") {
    const reqGroupsRaw = url.searchParams.get("groups");
    let specOverrides = { ...requestPolicyOverrides };
    let emptyIntersection = false;
    if (reqGroupsRaw && reqGroupsRaw.trim()) {
      const requested = normalizeToolGroups(reqGroupsRaw.split(","));
      const baseAllowed = normalizeToolGroups(requestPolicyOverrides.enabledToolGroups ?? config.enabledToolGroups);
      if (!requested) {
        emptyIntersection = true;
      } else if (baseAllowed) {
        const inter = requested.filter((g) => baseAllowed.includes(g));
        if (!inter.length) emptyIntersection = true;
        else specOverrides.enabledToolGroups = inter;
      } else {
        specOverrides.enabledToolGroups = requested;
      }
    }
    const cached = getCachedHttpMcpEntry(specOverrides);
    const listRes = emptyIntersection ? { tools: [] } : await cached.getToolsListRes();
    const rawHost = String(req.headers.host || "").split(",")[0].trim();
    const safeHost = rawHost && !/[\s/\\@]/.test(rawHost) && /^[a-z0-9.:\[\]-]+$/i.test(rawHost)
      ? rawHost
      : (config.publicDomain || `127.0.0.1:${config.port || 28790}`);
    const isLoopbackReq = /^(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?$/i.test(safeHost);
    const rawProto = String(req.headers["x-forwarded-proto"] || (isLoopbackReq ? "http" : (config.publicDomain ? "https" : "http"))).split(",")[0].trim().toLowerCase();
    const proto = (rawProto === "https" || rawProto === "http") ? rawProto : "https";
    const maxOps = Number(url.searchParams.get("maxOps") || 30);
    const spec = buildOpenApiSpec({
      tools: listRes?.tools || [],
      serverUrl: `${proto}://${safeHost}${effectivePathname}/rest`,
      version: HUB_VERSION,
      maxOps,
      authMode
    });
    res.writeHead(200, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" });
    res.end(JSON.stringify(spec, null, 2));
    return;
  }

  if (openApiSubRoute?.kind === "call" && req.method === "POST") {
    const MAX_BODY_BYTES = 10 * 1024 * 1024;
    const chunks = [];
    let totalBytes = 0;
    try {
      for await (const chunk of req) {
        totalBytes += chunk.length;
        if (totalBytes > MAX_BODY_BYTES) {
          res.writeHead(413, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Payload Too Large (max 10MB)" }));
          return;
        }
        chunks.push(chunk);
      }
    } catch {
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Request stream error" }));
      return;
    }
    let body = {};
    const rawStr = Buffer.concat(chunks).toString("utf8").trim();
    if (rawStr) {
      try { body = JSON.parse(rawStr); } catch {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: false, error: "Invalid JSON" }));
        return;
      }
      if (!body || typeof body !== "object" || Array.isArray(body)) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: false, error: "JSON body must be an object" }));
        return;
      }
    }
    const cached = getCachedHttpMcpEntry(requestPolicyOverrides);
    try {
      const out = await mcpRequestContext.run(
        { principal: requestPrincipal, clientId: requestClientId, policyOverrides: requestPolicyOverrides },
        () => cached.callHandler({ method: "tools/call", params: { name: openApiSubRoute.toolName, arguments: body || {} } }, {})
      );
      const text = (out?.content || []).filter((c) => c?.type === "text").map((c) => c.text).join("\n");
      const status = out?.isError ? (text.includes("423 Locked") ? 423 : 400) : 200;
      res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" });
      res.end(JSON.stringify({ ok: !out?.isError, tool: openApiSubRoute.toolName, text, content: out?.content || [] }));
    } catch (err) {
      audit("openapi_rest_error", err?.message || String(err), { ok: false });
      res.writeHead(500, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: false, error: "Internal tool execution error" }));
    }
    return;
  }

  if (openApiSubRoute) {
    res.writeHead(405, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Method Not Allowed for OpenAPI/REST route" }));
    return;
  }

  // 纯探活 GET/HEAD（不带 SSE Accept）：给配置页/校验器一个稳定 200；SSE 订阅仍按规范回 405
  if ((req.method === "GET" || req.method === "HEAD") && !/text\/event-stream/i.test(String(req.headers.accept || ""))) {
    res.writeHead(200, { "Content-Type": "application/json" });
    if (req.method === "HEAD") {
      res.end();
      return;
    }
    res.end(JSON.stringify({
      ok: true,
      service: "gemini-local-master-hub",
      version: HUB_VERSION,
      transport: "streamable-http",
      authMode,
      hint: "POST JSON-RPC to this URL (Accept: application/json, text/event-stream)"
    }));
    return;
  }

  if (req.method === "POST") {
    const MAX_BODY_BYTES = 10 * 1024 * 1024;
    const chunks = [];
    let totalBytes = 0;
    try {
      for await (const chunk of req) {
        totalBytes += chunk.length;
        if (totalBytes > MAX_BODY_BYTES) {
          res.writeHead(413, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Payload Too Large (max 10MB)" }));
          return;
        }
        chunks.push(chunk);
      }
    } catch {
      if (!res.headersSent) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Request stream error" }));
      }
      return;
    }

    let body;
    try {
      body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    } catch {
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Invalid JSON" }));
      return;
    }

    // 兼容只声明单种 Accept 的客户端：SDK 缺任一项都会回 406，这里先补齐
    const accept = String(req.headers.accept || "");
    if (!/application\/json/i.test(accept) || !/text\/event-stream/i.test(accept)) {
      req.headers.accept = "application/json, text/event-stream";
    }

    // 每次握手都留痕：用来确认客户端请求是否真的到达本机
    if (body && (body.method === "initialize" || body.method === "ping")) {
      try {
        audit("mcp_handshake", {
          method: body.method,
          protocol: body.params?.protocolVersion || "",
          client: body.params?.clientInfo?.name || "",
          ua: String(req.headers["user-agent"] || "").slice(0, 120),
          ip: getClientIp(req)
        });
      } catch {}
    }

    // Fast-path stateless JSON-RPC dispatch for steady-state MCP calls (avoids per-request McpServer & Zod rebuild)
    if (body && typeof body === "object" && !Array.isArray(body) && body.jsonrpc === "2.0" && typeof body.method === "string") {
      const hasId = Object.prototype.hasOwnProperty.call(body, "id") && body.id !== undefined;
      if (!hasId) {
        // JSON-RPC notification (e.g. notifications/initialized)
        res.writeHead(202);
        res.end();
        return;
      }
      if (body.method === "ping") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: {} }));
        return;
      }
      if (body.method === "tools/list") {
        try {
          const cached = getCachedHttpMcpEntry(requestPolicyOverrides);
          const resultJson = await cached.getToolsListResultJson();
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(`{"jsonrpc":"2.0","id":${JSON.stringify(body.id)},"result":${resultJson}}`);
        } catch (err) {
          audit("http_error", err?.message || String(err), { ok: false });
          if (!res.headersSent) {
            res.writeHead(500, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, error: { code: -32603, message: "Internal MCP error" } }));
          }
        }
        return;
      }
      if (body.method === "tools/call") {
        try {
          const cached = getCachedHttpMcpEntry(requestPolicyOverrides);
          const out = await mcpRequestContext.run(
            { principal: requestPrincipal, clientId: requestClientId, policyOverrides: requestPolicyOverrides },
            () => cached.callHandler({ method: "tools/call", params: body.params || {} }, {})
          );
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: out }));
        } catch (err) {
          const code = Number.isInteger(err?.code) ? err.code : -32603;
          const message = String(err?.message || "Internal MCP error");
          if (code === -32603) audit("http_error", message, { ok: false });
          if (!res.headersSent) {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, error: { code, message } }));
          }
        }
        return;
      }
    }

    const server = createMcpServer({
      principal: requestPrincipal,
      clientId: requestClientId,
      policyOverrides: requestPolicyOverrides
    });
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
    res.on("close", () => {
      transport.close().catch(() => {});
      server.close().catch(() => {});
    });
    try {
      await server.connect(transport);
      await transport.handleRequest(req, res, body);
    } catch (err) {
      audit("http_error", err?.message || String(err), { ok: false });
      if (!res.headersSent) {
        res.writeHead(500, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Internal MCP transport error" }));
      }
    }
    return;
  }

  res.writeHead(405, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ error: "Method Not Allowed (stateless Streamable HTTP MCP)" }));
});

httpServer.keepAliveTimeout = 65_000;
httpServer.headersTimeout = 66_000;
httpServer.requestTimeout = 120_000;

function maskSecretPath(p) {
  if (!p || p.length <= 10) return "/***";
  return `${p.slice(0, 9)}****`;
}

httpServer.on("error", (err) => {
  console.error(`[gemini-local-master-hub] HTTP server error (${err?.code || "UNKNOWN"}): ${err?.message || err}`);
  try { audit("http_server_error", { code: err?.code, message: err?.message }); } catch {}
  process.exit(1);
});

let fatalExiting = false;
process.on("uncaughtException", (err) => {
  console.error("[gemini-local-master-hub] Uncaught exception:", err?.stack || err);
  try { audit("uncaught_exception", err?.message || String(err)); } catch {}
  try { auditLogger.flushSync(); } catch {}
  if (fatalExiting) return;
  fatalExiting = true;
  try { mcpHub.closeAll(); } catch {}
  try { terminalSessions.closeAll(); } catch {}
  try { closeCuaBridge(); } catch {}
  try { closeDevtoolsBridge(); } catch {}
  process.exit(1);
});

process.on("unhandledRejection", (reason) => {
  const msg = reason instanceof Error ? (reason.stack || reason.message) : String(reason);
  console.error("[gemini-local-master-hub] Unhandled rejection:", msg);
  try { audit("unhandled_rejection", msg.slice(0, 500)); } catch {}
});

let adminConsoleHandle = null;

if (IS_STDIO_MODE) {
  const stdioServer = createMcpServer({ principal: "stdio" });
  const stdioTransport = new StdioServerTransport();
  stdioServer.connect(stdioTransport).then(() => {
    console.error(`[gemini-local-master-hub] Running in stdio MCP mode (v${HUB_VERSION}, ${process.platform})`);
  }).catch((err) => {
    console.error("[gemini-local-master-hub] Failed to start stdio MCP transport:", err?.stack || err);
    process.exit(1);
  });
} else {
  const listenHost = config.host || "127.0.0.1";
  const listenPort = config.port || 28790;
  httpServer.listen(listenPort, listenHost, () => {
    const mode = resolveEffectiveAuthMode(config);
    if (mode === "oauth2") {
      console.log(`[gemini-local-master-hub] Listening on http://${listenHost}:${listenPort}/mcp (OAuth 2.1 + PIN)`);
      console.log(`[gemini-local-master-hub] OAuth 2.1 One-Time Approval PIN: ${oauth2.getPin()}`);
    } else {
      console.log(`[gemini-local-master-hub] Listening on http://${listenHost}:${listenPort}${maskSecretPath(config.secretPath)} (SecretPath direct mode)`);
    }
    console.log(`[gemini-local-master-hub] Health check: http://${listenHost}:${listenPort}/health`);
    mcpHub.warmDirectServers().catch(() => {});
  });
  if (!config.disableAdminConsole) {
    const adminPort = config.adminPort || (listenPort + 1);
    adminConsoleHandle = startAdminConsole({
      port: adminPort,
      mcpPort: listenPort,
      version: HUB_VERSION,
      dataDir: DATA_DIR,
      getConfig: () => config,
      updateConfig: updateConfigLive,
      rotateSecretPath: () => {
        const prevSecretPath = config.secretPath;
        const nextSecretPath = `/mcp-${crypto.randomBytes(16).toString("hex")}`;
        const patch = { secretPath: nextSecretPath };
        if (config.clientPaths && typeof config.clientPaths === "object" && config.clientPaths.gemini) {
          const curGemini = config.clientPaths.gemini;
          const curGeminiPath = typeof curGemini === "string" ? curGemini : curGemini?.path;
          if (curGeminiPath === prevSecretPath) {
            patch.clientPaths = {
              ...config.clientPaths,
              gemini: typeof curGemini === "string" ? nextSecretPath : { ...curGemini, path: nextSecretPath }
            };
          }
        }
        updateConfigLive(patch);
        const urlFile = path.join(DATA_DIR, "current-public-url.txt");
        if (fs.existsSync(urlFile)) {
          try {
            const oldUrl = fs.readFileSync(urlFile, "utf8").trim();
            if (oldUrl) {
              const origin = new URL(oldUrl).origin;
              fs.writeFileSync(urlFile, `${origin}${nextSecretPath}`, "utf8");
            }
          } catch {}
        }
        auditLogger.log("secret_path_rotated", { masked: maskSecretPath(nextSecretPath) });
        return { secretPath: nextSecretPath, masked: maskSecretPath(nextSecretPath) };
      },
      getOAuthStatus: () => oauth2.getStatus(),
      rotatePin: () => oauth2.rotatePin(),
      revokeAllTokens: () => oauth2.revokeAllTokens(),
      revokeToken: (id) => oauth2.revokeTokenByHash(id),
      getAgents: () => Object.values(buildAgentRegistry().entries),
      setAgentEnabled: (id, enabled) => {
        const curAgents = (config.agents && typeof config.agents === "object") ? { ...config.agents } : {};
        curAgents[id] = { ...(curAgents[id] || {}), enabled: Boolean(enabled) };
        updateConfigLive({ agents: curAgents });
      },
      readAuditRecent: (opts) => auditLogger.readRecent(opts),
      getMetrics: () => computeToolMetrics({ dataDir: DATA_DIR }),
      validatePolicyPatch: (patch, cur) => validatePolicyPatch(patch, cur),
      getCheckpoints: (limit) => checkpointStore.listCheckpoints({ limit }),
      restoreCheckpoint: (id) => checkpointStore.restoreCheckpoint(id, { resolvePathSafe }),
      getMcpHubStatus: () => mcpHub.listServers(),
      scanMcpHub: () => scanLocalMcpConfigs(),
      reconnectMcpHub: (id) => mcpHub.reconnect(id),
      toolGroupsCatalog: TOOL_GROUPS,
      getClientsState: () => {
        const raw = (config.clientPaths && typeof config.clientPaths === "object") ? config.clientPaths : {};
        const clients = Object.entries(raw).map(([id, entry]) => ({
          id,
          readOnlyMode: Boolean(typeof entry === "object" && entry?.readOnlyMode),
          disableShell: Boolean(typeof entry === "object" && entry?.disableShell),
          securityProfile: (typeof entry === "object" && entry?.securityProfile) || null,
          pauseWrites: Boolean(typeof entry === "object" && entry?.pauseWrites),
          enabledToolGroups: (typeof entry === "object" && Array.isArray(entry?.enabledToolGroups)) ? entry.enabledToolGroups : null
        }));
        return { clients, activeLocks: resourceLocker.getLocks() };
      },
      releaseLock: (slot) => resourceLocker.forceRelease(slot),
      tunnelModeOverride: String(process.env.GEMINI_HUB_TUNNEL_MODE_OVERRIDE || "").trim().toLowerCase()
        || (process.argv.includes("--local") || process.argv.includes("--no-tunnel") ? "none" : ""),
      maskSecretPath
    });
  }
}

for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, () => {
    try { adminConsoleHandle?.close(); } catch {}
    try { mcpHub.closeAll(); } catch {}
    try { terminalSessions.closeAll(); } catch {}
    closeCuaBridge();
    closeDevtoolsBridge();
    process.exit(0);
  });
}
