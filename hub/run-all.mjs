#!/usr/bin/env node
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

if (process.argv.includes("--stdio") || process.env.MCP_TRANSPORT === "stdio") {
  await import("./server.mjs");
} else {
  await runCliOrDaemon();
}

async function runCliOrDaemon() {
const cliCmd = process.argv[2];
if (cliCmd === "doctor" || cliCmd === "install-rule") {
  const { runDoctor, installAgentRule } = await import("./doctor.mjs");
  const rootDir = path.dirname(fileURLToPath(import.meta.url));
  const userHome = process.env.USERPROFILE || process.env.HOME || os.homedir() || "";
  const isNpmPkg = rootDir.split(path.sep).includes("node_modules");
  const dataDir = path.resolve(
    process.env.GEMINI_HUB_DATA_DIR ||
    (isNpmPkg && userHome ? path.join(userHome, ".gemini-local-master-hub") : rootDir)
  );
  if (cliCmd === "doctor") {
    const res = await runDoctor({ dataDir, rootDir });
    for (const c of res.checks) {
      console.log(`[${c.level}] ${c.name}: ${c.detail}`);
    }
    process.exit(res.ok ? 0 : 1);
  } else {
    const getArg = (flag, def = "") => {
      const eqPrefix = `${flag}=`;
      const eqArg = process.argv.find((a) => a.startsWith(eqPrefix));
      if (eqArg) return eqArg.slice(eqPrefix.length);
      const idx = process.argv.indexOf(flag);
      return idx !== -1 && idx + 1 < process.argv.length ? process.argv[idx + 1] : def;
    };
    const res = installAgentRule({
      agent: getArg("--agent", "antigravity"),
      mention: getArg("--mention", "GeminiHub"),
      lang: getArg("--lang", "zh"),
      scope: getArg("--scope", "global"),
      outputPath: getArg("--output", ""),
      dryRun: process.argv.includes("--dry-run")
    });
    console.log(JSON.stringify(res, null, 2));
    process.exit(0);
  }
}

const IS_WIN = process.platform === "win32";
const IS_MAC = process.platform === "darwin";
const ROOT = path.dirname(fileURLToPath(import.meta.url));
const USER_HOME = process.env.USERPROFILE || process.env.HOME || os.homedir() || "";
const LOCAL_APPDATA = process.env.LOCALAPPDATA || path.join(USER_HOME, "AppData", "Local");
const IS_NPM_PKG = ROOT.split(path.sep).includes("node_modules");
const DATA_DIR = path.resolve(
  process.env.GEMINI_HUB_DATA_DIR ||
  (IS_NPM_PKG && USER_HOME ? path.join(USER_HOME, ".gemini-local-master-hub") : ROOT)
);
fs.mkdirSync(DATA_DIR, { recursive: true });

const CONFIG_FILE = path.join(DATA_DIR, "config.json");
const TUNNEL_CFG = path.join(DATA_DIR, "tunnel-config.yml");
const URL_FILE = path.join(DATA_DIR, "current-public-url.txt");
const BASE_RESTART_DELAY_MS = 5000;
const MAX_RESTART_DELAY_MS = 60000;
const STABLE_RESET_MS = 60000;

if (!fs.existsSync(CONFIG_FILE)) {
  const defaultCfg = {
    host: "127.0.0.1",
    port: 28790,
    adminPort: 28791,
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
  fs.writeFileSync(CONFIG_FILE, JSON.stringify(defaultCfg, null, 2), "utf8");
  console.log(`[hub-daemon] Created default config at ${CONFIG_FILE}`);
}

const cfg = JSON.parse(fs.readFileSync(CONFIG_FILE, "utf8").replace(/^\uFEFF/, ""));
const port = cfg.port || 28790;
const adminPort = cfg.adminPort || (port + 1);

function resolveTunnelMode() {
  const argv = process.argv.slice(2);
  if (argv.includes("--local") || argv.includes("--no-tunnel")) return { mode: "none", fromCli: true };
  if (argv.includes("--tailscale") || argv.includes("--funnel")) return { mode: "tailscale-funnel", fromCli: true };
  if (argv.includes("--quick")) return { mode: "cloudflare-quick", fromCli: true };
  if (argv.includes("--named")) return { mode: "cloudflare-named", fromCli: true };
  if (argv.includes("--ngrok")) return { mode: "ngrok", fromCli: true };
  const flag = argv.find((a) => a.startsWith("--tunnel="));
  if (flag) {
    const val = flag.slice("--tunnel=".length).trim().toLowerCase();
    if (val === "tailscale" || val === "funnel") return { mode: "tailscale-funnel", fromCli: true };
    if (val === "quick") return { mode: "cloudflare-quick", fromCli: true };
    if (val === "named") return { mode: "cloudflare-named", fromCli: true };
    if (val === "ngrok") return { mode: "ngrok", fromCli: true };
    if (val === "none" || val === "local") return { mode: "none", fromCli: true };
    return { mode: val, fromCli: true };
  }
  if (cfg.tunnelMode) return { mode: String(cfg.tunnelMode).trim().toLowerCase(), fromCli: false };
  return { mode: fs.existsSync(TUNNEL_CFG) ? "cloudflare-named" : "cloudflare-quick", fromCli: false };
}

const RESOLVED_TUNNEL = resolveTunnelMode();
const TUNNEL_MODE = RESOLVED_TUNNEL.mode;
const TUNNEL_MODE_FROM_CLI = RESOLVED_TUNNEL.fromCli;

const cfCandidates = IS_WIN
  ? [path.join(DATA_DIR, "bin", "cloudflared.exe"), path.join(ROOT, "bin", "cloudflared.exe")]
  : [path.join(DATA_DIR, "bin", "cloudflared"), path.join(ROOT, "bin", "cloudflared"), "/opt/homebrew/bin/cloudflared", "/usr/local/bin/cloudflared"];
const cfBin = cfCandidates.find((p) => fs.existsSync(p)) || "cloudflared";

const tsCandidates = IS_WIN
  ? ["C:\\Program Files\\Tailscale\\tailscale.exe", path.join(LOCAL_APPDATA, "Tailscale", "tailscale.exe")]
  : (IS_MAC
    ? ["/Applications/Tailscale.app/Contents/MacOS/Tailscale", "/opt/homebrew/bin/tailscale", "/usr/local/bin/tailscale"]
    : ["/usr/bin/tailscale", "/usr/local/bin/tailscale"]);
const tsBin = tsCandidates.find((p) => fs.existsSync(p)) || "tailscale";

function resolveBinary(candidates = []) {
  const probeCmd = IS_WIN ? "where.exe" : "which";
  for (const c of candidates) {
    if (!c) continue;
    if (path.isAbsolute(c) && fs.existsSync(c)) return c;
    try {
      const r = spawnSync(probeCmd, [c], { encoding: "utf8", timeout: 3000, windowsHide: true });
      if (r.status === 0 && r.stdout && r.stdout.trim()) {
        return r.stdout.trim().split(/\r?\n/)[0].trim();
      }
    } catch {}
  }
  return null;
}

let shuttingDown = false;
let mcpChild = null;
let tunnelChild = null;
let wakeLockChild = null;
let mcpTimer = null;
let tunnelTimer = null;
let mcpBackoffMs = BASE_RESTART_DELAY_MS;
let tunnelBackoffMs = BASE_RESTART_DELAY_MS;
let mcpStableTimer = null;
let tunnelStableTimer = null;

function maskSecretPath(p) {
  if (!p || p.length <= 10) return "/***";
  return `${p.slice(0, 9)}****`;
}

function openBrowserUrl(targetUrl) {
  try {
    if (IS_WIN) {
      spawn("cmd.exe", ["/c", "start", "", targetUrl], { detached: true, stdio: "ignore", windowsHide: true }).unref();
    } else if (IS_MAC) {
      spawn("open", [targetUrl], { detached: true, stdio: "ignore" }).unref();
    } else {
      spawn("xdg-open", [targetUrl], { detached: true, stdio: "ignore" }).unref();
    }
  } catch {}
}

function getTailscaleDnsName() {
  try {
    const r = spawnSync(tsBin, ["status", "--json"], { encoding: "utf8", windowsHide: true, timeout: 5000 });
    if (r.status === 0 && r.stdout) {
      const parsed = JSON.parse(r.stdout);
      const raw = String(parsed?.Self?.DNSName || "").replace(/\.$/, "").trim();
      if (raw) return raw;
    }
  } catch {}
  return "";
}

async function selfCheckExternalHttps(baseUrl) {
  try {
    const res = await fetch(`${baseUrl}/health`, { signal: AbortSignal.timeout(8000) });
    if (res.ok) {
      console.log(`[hub-daemon] External HTTPS self-check PASSED: ${baseUrl}/health (HTTP ${res.status})`);
    } else {
      console.error(`[hub-daemon] External HTTPS self-check returned HTTP ${res.status} for ${baseUrl}/health`);
    }
  } catch (err) {
    console.error(`[hub-daemon] External HTTPS self-check warning (${baseUrl}/health): ${err?.message || err}`);
  }
}

function scheduleMcpRestart(reason) {
  if (shuttingDown || mcpTimer) return;
  if (mcpStableTimer) {
    clearTimeout(mcpStableTimer);
    mcpStableTimer = null;
  }
  const delay = mcpBackoffMs;
  mcpBackoffMs = Math.min(MAX_RESTART_DELAY_MS, mcpBackoffMs * 2);
  console.error(`[hub-daemon] MCP server stopped (${reason}). Restarting in ${delay / 1000}s...`);
  mcpTimer = setTimeout(() => {
    mcpTimer = null;
    startMcpServer();
  }, delay);
}

function scheduleTunnelRestart(reason) {
  if (shuttingDown || tunnelTimer || TUNNEL_MODE === "none") return;
  if (tunnelStableTimer) {
    clearTimeout(tunnelStableTimer);
    tunnelStableTimer = null;
  }
  const delay = tunnelBackoffMs;
  tunnelBackoffMs = Math.min(MAX_RESTART_DELAY_MS, tunnelBackoffMs * 2);
  console.error(`[hub-daemon] Tunnel (${TUNNEL_MODE}) stopped (${reason}). Reconnecting in ${delay / 1000}s...`);
  tunnelTimer = setTimeout(() => {
    tunnelTimer = null;
    startTunnel();
  }, delay);
}

function startMcpServer() {
  if (shuttingDown) return;
  console.log("[hub-daemon] Starting Local Master Hub MCP server...");
  const childEnv = TUNNEL_MODE_FROM_CLI
    ? { ...process.env, GEMINI_HUB_TUNNEL_MODE_OVERRIDE: TUNNEL_MODE }
    : process.env;
  const child = spawn(process.execPath, [path.join(ROOT, "server.mjs")], {
    cwd: ROOT,
    env: childEnv,
    stdio: "inherit",
    windowsHide: true,
    detached: !IS_WIN
  });
  mcpChild = child;
  if (mcpStableTimer) clearTimeout(mcpStableTimer);
  mcpStableTimer = setTimeout(() => {
    mcpStableTimer = null;
    mcpBackoffMs = BASE_RESTART_DELAY_MS;
  }, STABLE_RESET_MS);
  child.on("error", (err) => {
    if (mcpChild === child) mcpChild = null;
    scheduleMcpRestart(`error=${err.message}`);
  });
  child.on("exit", (code, signal) => {
    if (mcpChild === child) mcpChild = null;
    scheduleMcpRestart(`code=${code}, signal=${signal}`);
  });
}

function startWakeLock() {
  if (shuttingDown || process.argv.includes("--no-sleep-lock") || cfg.preventSleep === false) return;
  try {
    if (IS_WIN) {
      const ps = [
        "Add-Type -Namespace Win32 -Name Power -MemberDefinition '[DllImport(\"kernel32.dll\")] public static extern uint SetThreadExecutionState(uint esFlags);';",
        "[Win32.Power]::SetThreadExecutionState([uint32]2147483649) | Out-Null;",
        "while ($true) { Start-Sleep -Seconds 60 }"
      ].join(" ");
      wakeLockChild = spawn("powershell.exe", ["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps], {
        stdio: "ignore",
        windowsHide: true
      });
      wakeLockChild.on("error", () => { wakeLockChild = null; });
      console.log("[hub-daemon] Sleep prevention active (Windows SetThreadExecutionState ES_SYSTEM_REQUIRED)");
    } else if (IS_MAC) {
      wakeLockChild = spawn("caffeinate", ["-is", "-w", String(process.pid)], { stdio: "ignore" });
      wakeLockChild.on("error", () => { wakeLockChild = null; });
      console.log("[hub-daemon] Sleep prevention active (macOS caffeinate)");
    } else {
      const hasInhibit = spawnSync("which", ["systemd-inhibit"], { encoding: "utf8" }).status === 0;
      if (hasInhibit) {
        wakeLockChild = spawn("systemd-inhibit", ["--what=idle", "--who=gemini-local-master-hub", "--why=Active MCP hub", "--mode=block", "sleep", "infinity"], {
          stdio: "ignore",
          detached: true
        });
        wakeLockChild.on("error", () => { wakeLockChild = null; });
        console.log("[hub-daemon] Sleep prevention active (Linux systemd-inhibit)");
      }
    }
  } catch {
    wakeLockChild = null;
  }
}

function startTunnel() {
  if (shuttingDown) return;
  if (TUNNEL_MODE === "none") {
    console.log(`[hub-daemon] Tunnel disabled (mode=none). Local MCP: http://127.0.0.1:${port}/mcp | Admin Console: http://127.0.0.1:${adminPort}`);
    return;
  }

  function readLiveCfg() {
    try {
      return JSON.parse(fs.readFileSync(CONFIG_FILE, "utf8").replace(/^\uFEFF/, ""));
    } catch {
      return cfg;
    }
  }
  function formatActiveEndpoint(origin) {
    const live = readLiveCfg();
    const isOAuth = String(live.authMode || "").trim().toLowerCase() === "oauth2";
    return {
      isOAuth,
      live,
      endpoint: isOAuth ? `${origin}/mcp` : `${origin}${live.secretPath}`,
      masked: isOAuth ? `${origin}/mcp` : `${origin}${maskSecretPath(live.secretPath)}`
    };
  }

  let child;
  const liveStartCfg = readLiveCfg();
  const protocol = liveStartCfg.tunnelProtocol || cfg.tunnelProtocol || "http2";
  // IPv6 边缘链路抖动会导致隧道周期性断开（公网表现为 530 窗口），默认强制 IPv4；可用 edgeIpVersion 覆盖
  const rawEdgeIp = String(liveStartCfg.edgeIpVersion ?? cfg.edgeIpVersion ?? "4").trim();
  const edgeIpVersion = ["4", "6", "auto"].includes(rawEdgeIp) ? rawEdgeIp : "4";

  if (TUNNEL_MODE === "tailscale-funnel") {
    const dnsName = getTailscaleDnsName();
    if (dnsName) {
      const origin = `https://${dnsName}`;
      const ep = formatActiveEndpoint(origin);
      try { fs.writeFileSync(URL_FILE, ep.endpoint, "utf8"); } catch {}
      console.log(`[hub-daemon] Starting permanent Tailscale Funnel (${origin}) -> 127.0.0.1:${port}...`);
      if (ep.isOAuth) {
        console.log(`[READY] Permanent OAuth 2.1 MCP Endpoint: ${ep.endpoint}`);
      } else {
        console.log(`[READY] Permanent SecretPath MCP Endpoint: ${ep.masked} (full URL saved to ${URL_FILE})`);
      }
      setTimeout(() => selfCheckExternalHttps(origin).catch(() => {}), 3500).unref();
    } else {
      console.log(`[hub-daemon] Starting Tailscale Funnel -> 127.0.0.1:${port} (ensure Tailscale is logged in with MagicDNS & Funnel enabled)...`);
    }
    child = spawn(tsBin, ["funnel", String(port)], {
      cwd: ROOT,
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
      detached: !IS_WIN
    });
    let tsBuf = "";
    let lastTsUrl = dnsName ? `https://${dnsName}` : "";
    const onTsData = (buf) => {
      const text = buf.toString("utf8");
      process.stdout.write(text);
      tsBuf = (tsBuf + text).slice(-4096);
      const m = tsBuf.match(/https:\/\/[a-z0-9.-]+\.ts\.net/i);
      if (m && m[0] !== lastTsUrl) {
        lastTsUrl = m[0];
        const ep = formatActiveEndpoint(m[0]);
        try { fs.writeFileSync(URL_FILE, ep.endpoint, "utf8"); } catch {}
        console.log(`[READY] Permanent Tailscale Funnel MCP Endpoint: ${ep.masked}`);
        setTimeout(() => selfCheckExternalHttps(m[0]).catch(() => {}), 2500).unref();
      }
    };
    child.stdout.on("data", onTsData);
    child.stderr.on("data", onTsData);
  } else if (TUNNEL_MODE === "ngrok") {
    const ngBin = resolveBinary(IS_WIN ? ["ngrok.exe", "ngrok"] : ["ngrok"]);
    if (!ngBin) {
      console.error("[hub-daemon] ngrok binary not found in PATH. Tunnel stopped; local MCP remains available.");
      return;
    }
    const ngArgs = ["http", String(port)];
    const liveNg = readLiveCfg();
    if (liveNg.ngrokDomain) ngArgs.push(`--domain=${liveNg.ngrokDomain}`);
    console.log(`[hub-daemon] Starting ngrok tunnel -> 127.0.0.1:${port}${liveNg.ngrokDomain ? ` (${liveNg.ngrokDomain})` : ""}...`);
    child = spawn(ngBin, ngArgs, { cwd: ROOT, stdio: ["ignore", "pipe", "pipe"], windowsHide: true, detached: !IS_WIN });
    child.stderr?.on("data", (buf) => process.stderr.write(buf));
    let ngExited = false;
    child.once("exit", () => { ngExited = true; });
    (async () => {
      for (let attempt = 0; attempt < 10 && !ngExited && !shuttingDown; attempt++) {
        await new Promise((r) => { const t = setTimeout(r, 1500); if (typeof t.unref === "function") t.unref(); });
        if (ngExited || shuttingDown) break;
        try {
          const res = await fetch("http://127.0.0.1:4040/api/tunnels", { signal: AbortSignal.timeout(1500) });
          if (res.ok) {
            const data = await res.json();
            const pub = data?.tunnels?.find((t) => /^https:/i.test(t.public_url))?.public_url;
            if (pub) {
              const ep = formatActiveEndpoint(pub);
              try { fs.writeFileSync(URL_FILE, ep.endpoint, "utf8"); } catch {}
              console.log(`[READY] ngrok MCP Endpoint: ${ep.masked}`);
              return;
            }
          }
        } catch {}
      }
    })();
  } else if (TUNNEL_MODE === "cloudflare-named") {
    if (!fs.existsSync(TUNNEL_CFG)) {
      console.error(`[hub-daemon] Named tunnel configuration missing: ${TUNNEL_CFG}. Tunnel stopped; local MCP remains available.`);
      return;
    }
    const liveNamed = readLiveCfg();
    const tunnelName = liveNamed.tunnelName || "gemini-hub";
    const domain = liveNamed.publicDomain || "YOUR_DOMAIN";
    const epNamed = formatActiveEndpoint(`https://${domain}`);
    try { fs.writeFileSync(URL_FILE, epNamed.endpoint, "utf8"); } catch {}
    console.log(`[hub-daemon] Starting permanent Cloudflare Named Tunnel (${domain})...`);
    console.log(`[READY] OAuth 2.1 MCP Endpoint: https://${domain}/mcp`);
    console.log(`[READY] Legacy Gemini Custom MCP Endpoint: https://${domain}${maskSecretPath(liveNamed.secretPath)} (secretPath stored in config.json only)`);
    if (domain !== "YOUR_DOMAIN") {
      setTimeout(() => selfCheckExternalHttps(`https://${domain}`).catch(() => {}), 3500).unref();
    }

    child = spawn(
      cfBin,
      ["tunnel", "--config", TUNNEL_CFG, "--protocol", protocol, "--edge-ip-version", edgeIpVersion, "--no-autoupdate", "run", tunnelName],
      { cwd: ROOT, stdio: "inherit", windowsHide: true, detached: !IS_WIN }
    );
  } else {
    console.log("[hub-daemon] Starting Cloudflare Quick Tunnel (trycloudflare.com)...");
    child = spawn(
      cfBin,
      ["tunnel", "--url", `http://127.0.0.1:${port}`, "--protocol", protocol, "--edge-ip-version", edgeIpVersion, "--no-autoupdate"],
      { cwd: ROOT, stdio: ["ignore", "pipe", "pipe"], windowsHide: true, detached: !IS_WIN }
    );
    let quickBuf = "";
    let lastQuickUrl = "";
    const onData = (buf) => {
      const text = buf.toString("utf8");
      process.stdout.write(text);
      quickBuf = (quickBuf + text).slice(-4096);
      const m = quickBuf.match(/https:\/\/[a-z0-9-]+\.trycloudflare\.com/i);
      if (m && m[0] !== lastQuickUrl) {
        lastQuickUrl = m[0];
        const ep = formatActiveEndpoint(m[0]);
        try { fs.writeFileSync(URL_FILE, ep.endpoint, "utf8"); } catch {}
        console.log(`[READY] Temporary OAuth 2.1 MCP Endpoint: ${m[0]}/mcp`);
        if (!ep.isOAuth) {
          console.log(`[READY] Temporary Legacy Endpoint: ${ep.masked} (full URL saved to ${URL_FILE})`);
        }
      }
    };
    child.stdout.on("data", onData);
    child.stderr.on("data", onData);
  }

  tunnelChild = child;
  if (tunnelStableTimer) clearTimeout(tunnelStableTimer);
  tunnelStableTimer = setTimeout(() => {
    tunnelStableTimer = null;
    tunnelBackoffMs = BASE_RESTART_DELAY_MS;
  }, STABLE_RESET_MS);
  child.on("error", (err) => {
    if (tunnelChild === child) tunnelChild = null;
    if (err?.code === "ENOENT") {
      const hint = TUNNEL_MODE === "tailscale-funnel"
        ? (IS_WIN ? "winget install Tailscale.Tailscale" : IS_MAC ? "brew install --cask tailscale" : "curl -fsSL https://tailscale.com/install.sh | sh")
        : (IS_WIN ? "winget install Cloudflare.cloudflared" : IS_MAC ? "brew install cloudflared" : "install cloudflared");
      console.error(`[hub-daemon] Tunnel binary not found for mode="${TUNNEL_MODE}". Install via: ${hint} (MCP server remains online locally on 127.0.0.1:${port})`);
      return;
    }
    scheduleTunnelRestart(`error=${err.message}`);
  });
  child.on("exit", (code, signal) => {
    if (tunnelChild === child) tunnelChild = null;
    scheduleTunnelRestart(`code=${code}, signal=${signal}`);
  });
}

function killTree(child) {
  if (!child?.pid) return;
  if (IS_WIN) {
    try {
      spawnSync("taskkill.exe", ["/PID", String(child.pid), "/T", "/F"], { windowsHide: true, timeout: 5000 });
      return;
    } catch {}
  } else {
    try {
      process.kill(-child.pid, "SIGTERM");
      return;
    } catch {}
  }
  try { child.kill("SIGKILL"); } catch {}
}

function shutdown(sig) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`[hub-daemon] Received ${sig}, shutting down...`);
  if (mcpTimer) clearTimeout(mcpTimer);
  if (tunnelTimer) clearTimeout(tunnelTimer);
  if (mcpStableTimer) clearTimeout(mcpStableTimer);
  if (tunnelStableTimer) clearTimeout(tunnelStableTimer);
  killTree(wakeLockChild);
  killTree(tunnelChild);
  killTree(mcpChild);
  process.exit(0);
}

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("uncaughtException", (err) => {
  console.error("[hub-daemon] Uncaught exception:", err?.stack || err);
  shutdown("uncaughtException");
});
process.on("unhandledRejection", (reason) => {
  console.error("[hub-daemon] Unhandled rejection:", reason instanceof Error ? (reason.stack || reason.message) : String(reason));
});

startWakeLock();
startMcpServer();
tunnelTimer = setTimeout(() => {
  tunnelTimer = null;
  startTunnel();
}, 1500);

if (process.argv.includes("--open-ui") || process.argv.includes("--gui")) {
  setTimeout(() => openBrowserUrl(`http://127.0.0.1:${adminPort}`), 2200).unref();
}
}
