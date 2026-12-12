#!/usr/bin/env node
/**
 * Isolated performance benchmark for gemini-local-master-hub.
 * Runs against a temporary GEMINI_HUB_DATA_DIR and ephemeral port — never touches live config or daemons.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import { performance } from "node:perf_hooks";
import { spawn } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(SCRIPT_DIR, "..");

const { redactSecrets, createAuditLogger } = await import(pathToFileURL(path.join(REPO, "hub/security-core.mjs")).href);
const { grepSearchSafe, findFilesSafe } = await import(pathToFileURL(path.join(REPO, "hub/local-tools.mjs")).href);

function stats(samples) {
  const sorted = [...samples].sort((a, b) => a - b);
  const sum = sorted.reduce((a, b) => a + b, 0);
  const p = (q) => sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * q))];
  return {
    n: sorted.length,
    avgMs: +(sum / sorted.length).toFixed(3),
    p50Ms: +p(0.5).toFixed(3),
    p95Ms: +p(0.95).toFixed(3),
    maxMs: +sorted[sorted.length - 1].toFixed(3),
    opsPerSec: +(sorted.length / (sum / 1000)).toFixed(1)
  };
}

async function benchStdio(toolSchemaMode = "full") {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "gmh-bench-stdio-"));
  fs.writeFileSync(path.join(tmpDir, "config.json"), JSON.stringify({
    host: "127.0.0.1",
    port: 0,
    disableAdminConsole: true,
    disableUpdateCheck: true,
    allowAllPaths: true,
    toolSchemaMode,
    secretPath: "/mcp-bench1234567890abcdef1234567890",
    bearerToken: "bench-token"
  }, null, 2));

  const t0 = performance.now();
  const child = spawn(process.execPath, [path.join(REPO, "hub/server.mjs"), "--stdio"], {
    env: { ...process.env, GEMINI_HUB_DATA_DIR: tmpDir },
    stdio: ["pipe", "pipe", "pipe"]
  });

  let buf = "";
  let initMs = 0;
  let toolsListMs = 0;
  let toolsCount = 0;
  let toolsPayloadBytes = 0;

  try {
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => { child.kill(); reject(new Error("stdio timeout")); }, 15000);
      child.stdout.on("data", (chunk) => {
        buf += chunk.toString("utf8");
        const lines = buf.split(/\r?\n/);
        buf = lines.pop() || "";
        for (const line of lines) {
          if (!line.trim()) continue;
          try {
            const msg = JSON.parse(line);
            if (msg.id === 1) {
              initMs = +(performance.now() - t0).toFixed(1);
              child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }) + "\n");
            } else if (msg.id === 2) {
              toolsListMs = +(performance.now() - t0).toFixed(1);
              toolsCount = msg.result?.tools?.length || 0;
              toolsPayloadBytes = Buffer.byteLength(line, "utf8");
              clearTimeout(timer);
              child.kill();
              resolve();
            }
          } catch {}
        }
      });
      child.stdin.write(JSON.stringify({
        jsonrpc: "2.0", id: 1, method: "initialize",
        params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "bench", version: "1.0" } }
      }) + "\n");
    });
  } finally {
    await new Promise((r) => setTimeout(r, 150));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  return {
    toolSchemaMode,
    initMs,
    toolsListReadyMs: toolsListMs,
    toolsCount,
    toolsListBytes: toolsPayloadBytes,
    approxTokens: Math.round(toolsPayloadBytes / 3.8)
  };
}

const results = {};

// 1. auditLogger.log
{
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "gmh-bench-audit-"));
  const logger = createAuditLogger({ dataDir: tmpDir, getSecretShieldEnabled: () => true });
  const times = [];
  for (let i = 0; i < 100; i++) {
    const t0 = performance.now();
    logger.log("read_file", { path: "f:/www/project/src/index.mjs", startLine: 1, endLine: 250 }, { durationMs: 3, principal: "bench" });
    times.push(performance.now() - t0);
  }
  logger.flushSync();
  results.auditLog_100 = stats(times);
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

// 2. redactSecrets on 32KB clean text (plain prose + code)
{
  const plainSample = "The quick brown fox jumps over the lazy dog. ".repeat(712);
  const plainTimes = [];
  for (let i = 0; i < 100; i++) {
    const t0 = performance.now();
    redactSecrets(plainSample, { enabled: true });
    plainTimes.push(performance.now() - t0);
  }
  results.redactSecrets_32KB_plain = stats(plainTimes);

  const codeSample = fs.readFileSync(path.join(REPO, "hub/server.mjs"), "utf8").slice(0, 32000);
  const codeTimes = [];
  for (let i = 0; i < 100; i++) {
    const t0 = performance.now();
    redactSecrets(codeSample, { enabled: true });
    codeTimes.push(performance.now() - t0);
  }
  results.redactSecrets_32KB_code = stats(codeTimes);
}

// 3. grepSearchSafe on repo
{
  const times = [];
  let meta = {};
  for (let i = 0; i < 5; i++) {
    const t0 = performance.now();
    const out = grepSearchSafe({ rootDir: REPO, query: "disableHttpKeepAlive", maxResults: 50 });
    times.push(performance.now() - t0);
    meta = { filesSearched: out.filesSearched, matches: out.totalMatches };
  }
  results.grepSearchSafe_repo = { ...stats(times), ...meta };
}

// 4. findFilesSafe on repo
{
  const times = [];
  let meta = {};
  for (let i = 0; i < 10; i++) {
    const t0 = performance.now();
    const out = findFilesSafe({ rootDir: REPO, pattern: "*.mjs", maxResults: 100 });
    times.push(performance.now() - t0);
    meta = { scannedDirs: out.scannedDirs, found: out.files.length };
  }
  results.findFilesSafe_repo = { ...stats(times), ...meta };
}

// 5. Stdio cold start (full vs compact)
results.stdioColdStart_full = await benchStdio("full");
results.stdioColdStart_compact = await benchStdio("compact");

// 6. Isolated HTTP MCP server
{
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "gmh-bench-http-"));
  const port = 39873;
  const secretPath = "/mcp-bench1234567890abcdef1234567890";
  fs.writeFileSync(path.join(tmpDir, "config.json"), JSON.stringify({
    host: "127.0.0.1",
    port,
    disableAdminConsole: true,
    disableUpdateCheck: true,
    disableHttpKeepAlive: false,
    allowAllPaths: true,
    secretPath,
    bearerToken: "bench-token",
    requireBearerHeader: false
  }, null, 2));

  const tStart = performance.now();
  const child = spawn(process.execPath, [path.join(REPO, "hub/server.mjs")], {
    env: { ...process.env, GEMINI_HUB_DATA_DIR: tmpDir },
    stdio: ["ignore", "pipe", "pipe"]
  });

  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => { child.kill(); reject(new Error("http start timeout")); }, 15000);
    child.stdout.on("data", (d) => {
      if (d.toString("utf8").includes("Listening on")) {
        clearTimeout(timer);
        resolve();
      }
    });
  });
  const httpColdStartMs = +(performance.now() - tStart).toFixed(1);

  const agent = new http.Agent({ keepAlive: true, maxSockets: 16 });
  function reqJson(method, urlPath, bodyObj) {
    return new Promise((resolve, reject) => {
      const payload = bodyObj ? JSON.stringify(bodyObj) : null;
      const req = http.request({
        hostname: "127.0.0.1",
        port,
        path: urlPath,
        method,
        agent,
        headers: {
          "Accept": "application/json, text/event-stream",
          ...(payload ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) } : {})
        }
      }, (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString("utf8") }));
      });
      req.on("error", reject);
      if (payload) req.write(payload);
      req.end();
    });
  }

  await reqJson("GET", "/health");

  const healthTimes = [];
  for (let i = 0; i < 100; i++) {
    const t0 = performance.now();
    await reqJson("GET", "/health");
    healthTimes.push(performance.now() - t0);
  }

  const listTimes = [];
  for (let i = 0; i < 40; i++) {
    const t0 = performance.now();
    const r = await reqJson("POST", secretPath, { jsonrpc: "2.0", id: i + 1, method: "tools/list", params: {} });
    if (r.status !== 200) throw new Error("tools/list failed: " + r.status);
    listTimes.push(performance.now() - t0);
  }

  const callTimes = [];
  for (let i = 0; i < 40; i++) {
    const t0 = performance.now();
    const r = await reqJson("POST", secretPath, {
      jsonrpc: "2.0", id: i + 100, method: "tools/call",
      params: { name: "list_dir", arguments: { dirPath: path.join(REPO, "hub/lib"), maxEntries: 50 } }
    });
    if (r.status !== 200) throw new Error("tools/call failed: " + r.status);
    callTimes.push(performance.now() - t0);
  }

  const readTimes = [];
  for (let i = 0; i < 40; i++) {
    const t0 = performance.now();
    const r = await reqJson("POST", secretPath, {
      jsonrpc: "2.0", id: i + 200, method: "tools/call",
      params: { name: "read_file", arguments: { filePath: path.join(REPO, "hub/server.mjs"), startLine: 1, endLine: 250 } }
    });
    if (r.status !== 200) throw new Error("read_file failed: " + r.status);
    readTimes.push(performance.now() - t0);
  }

  const tConc = performance.now();
  await Promise.all(Array.from({ length: 20 }, (_, i) => reqJson("POST", secretPath, {
    jsonrpc: "2.0", id: i + 300, method: "tools/call",
    params: { name: "list_dir", arguments: { dirPath: path.join(REPO, "hub/lib"), maxEntries: 50 } }
  })));
  const conc20TotalMs = +(performance.now() - tConc).toFixed(1);

  agent.destroy();
  child.kill();
  await new Promise((r) => setTimeout(r, 300));
  fs.rmSync(tmpDir, { recursive: true, force: true });

  results.httpServer = {
    coldStartMs: httpColdStartMs,
    health_100: stats(healthTimes),
    mcp_tools_list_40: stats(listTimes),
    mcp_call_list_dir_40: stats(callTimes),
    mcp_call_read_file_40: stats(readTimes),
    mcp_call_list_dir_20_concurrent: { totalMs: conc20TotalMs, rps: +(20 / (conc20TotalMs / 1000)).toFixed(1) }
  };
}

console.log(JSON.stringify(results, null, 2));
