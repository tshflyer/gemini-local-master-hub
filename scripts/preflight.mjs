#!/usr/bin/env node
// scripts/preflight.mjs —— 写代码前/掉线后的通道自检 CLI
//
// 用法：
//   node scripts/preflight.mjs                   # 自动取 config.publicUrl / current-public-url.txt
//   node scripts/preflight.mjs --wait 30         # 最多轮询 30 秒等重连
//   node scripts/preflight.mjs --url https://xxx.trycloudflare.com/mcp-xxx
//   node scripts/preflight.mjs --local           # 只查本机源站（不查公网）
//   node scripts/preflight.mjs --json            # 机器可读输出
//   node scripts/preflight.mjs --config <path>   # 指定 config.json
//
// 退出码：0 健康；1 不健康；2 参数/配置错误
import fs from "node:fs";
import path from "node:path";
import { runPreflight } from "../hub/preflight.mjs";

const REPO_ROOT = path.resolve(import.meta.dirname, "..");
const argv = process.argv.slice(2);
const hasFlag = (name) => argv.includes(name);
const flagValue = (name) => {
  const i = argv.indexOf(name);
  if (i === -1) return null;
  const v = argv[i + 1];
  return !v || v.startsWith("--") ? "" : v;
};

if (hasFlag("--help") || hasFlag("-h")) {
  console.log(fs.readFileSync(new URL(import.meta.url), "utf8").split("\n").slice(2, 15).join("\n"));
  process.exit(0);
}

function fail(message) {
  console.error(`[preflight] ${message}`);
  process.exit(2);
}

function findConfig() {
  const explicit = flagValue("--config");
  const candidates = [];
  if (explicit) candidates.push(path.resolve(explicit));
  if (process.env.GEMINI_HUB_DATA_DIR) candidates.push(path.join(process.env.GEMINI_HUB_DATA_DIR, "config.json"));
  candidates.push(path.join(REPO_ROOT, "hub", "config.json"));
  if (process.env.USERPROFILE || process.env.HOME) {
    candidates.push(path.join(process.env.USERPROFILE || process.env.HOME, ".gemini-local-master-hub", "config.json"));
  }
  const found = candidates.find((p) => p && fs.existsSync(p));
  if (!found) fail(`找不到 config.json，已尝试：\n  ${candidates.join("\n  ")}`);
  return found;
}

const waitRaw = flagValue("--wait");
const waitSeconds = waitRaw === null ? 0 : Number(waitRaw);
if (!Number.isFinite(waitSeconds) || waitSeconds < 0) fail("--wait 需要 >= 0 的秒数");

const configPath = findConfig();
let config;
try {
  config = JSON.parse(fs.readFileSync(configPath, "utf8").replace(/^\uFEFF/, ""));
} catch (err) {
  fail(`config.json 解析失败：${err?.message || err}`);
}
const dataDir = path.dirname(configPath);
const urlArg = flagValue("--url");
const localOnly = hasFlag("--local");
const asJson = hasFlag("--json");

const result = await runPreflight({
  config,
  dataDir,
  url: urlArg || null,
  localOnly,
  waitSeconds
});

if (asJson) {
  console.log(JSON.stringify({ configPath, ...result }, null, 2));
  process.exit(result.ok ? 0 : 1);
}

const mark = (ok) => (ok === true ? "✓" : ok === false ? "✗" : "–");
const pad = (s, n) => String(s ?? "").padEnd(n);
const fmtMs = (ms) => (typeof ms === "number" ? `${ms}ms` : "—");
const fmtStatus = (status) => (status ? String(status) : "—");

console.log(`config : ${configPath}`);
console.log(`target : ${result.url || "(仅本机)"}`);

for (const key of ["origin", "tunnel", "edge"]) {
  const c = result.checks[key];
  if (!c) {
    console.log(`[–] ${pad(key, 6)} (未探测)`);
    continue;
  }
  console.log(
    `[${mark(c.ok)}] ${pad(key, 6)} ${pad(c.target, 40)} ${pad(fmtStatus(c.status), 4)} ${pad(fmtMs(c.ms), 8)} ${c.detail}`
  );
}

console.log(`结论   : ${result.verdict} — ${result.advice}`);
console.log(`耗时   : ${(result.waitedMs / 1000).toFixed(1)}s，尝试 ${result.attempts} 次`);
process.exit(result.ok ? 0 : 1);
