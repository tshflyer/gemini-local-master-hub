// hub/preflight.mjs —— 公网通道预检（批量写代码前的门禁）
// 一次探测三件事：
//   1) origin：本机 hub 是否应答（GET <secretPath> 期望 200/405）
//   2) tunnel：cloudflared metrics 的 readyConnections（不可达则跳过，不误判）
//   3) edge  ：公网 URL 经 Cloudflare 边缘是否能打回源站（同样期望 405）
// 纯 Node(>=20) 实现，无第三方依赖；server.mjs 的 tunnel_preflight 工具与 scripts/preflight.mjs CLI 共用。
import dns from "node:dns";
import fs from "node:fs";
import path from "node:path";

// Windows 默认优先 AAAA（IPv6），访问 Cloudflare Anycast 易受运营商 IPv6 链路抖动影响而超时；统一优先 IPv4
try {
  dns.setDefaultResultOrder("ipv4first");
} catch {}

export const DEFAULT_METRICS_PORT = 20241;
export const MAX_WAIT_SECONDS = 120;

const ORIGIN_TIMEOUT_MS = 5000;
const EDGE_TIMEOUT_MS = 15000;
const TUNNEL_TIMEOUT_MS = 2500;

const EDGE_HINTS = {
  403: "到达源站但鉴权失败：URL 里的 secretPath（或 Bearer）与 hub/config.json 不一致",
  404: "边缘无此路由：quick tunnel 换域名后旧地址失效",
  429: "源站/边缘限流（鉴权失败频控），等 60 秒再试",
  502: "隧道在线但源站无响应（502）",
  504: "隧道到源站超时（504）",
  530: "Cloudflare 边缘报 530：隧道未连接，或该 quick tunnel 域名已失效（error 1033）"
};

const VERDICT_ADVICE = {
  healthy: "通道健康，可以开始批量写入 / 跑门禁命令。",
  hub_down: "本机 hub 未响应：确认 hub/run-all.mjs 守护进程在跑、端口没被占用。",
  auth_mismatch: "公网 URL 与本机 secretPath 不一致：用 hub/current-public-url.txt 里的最新地址更新客户端。",
  rate_limited: "触发鉴权失败频控（429）：先修正错误的 URL，再等 60 秒。",
  origin_down: "隧道已连上但源站无响应：检查 hub 进程与 config.port。",
  tunnel_down: "cloudflared 没有就绪连接：守护进程通常 2–60 秒内自动重连，稍后重试。",
  stale_url: "该域名已失效（quick tunnel 每次重启都换域名）：读取 hub/current-public-url.txt 的最新地址。",
  edge_error: "公网链路异常，见 checks.edge.detail。",
  bad_url: "URL 无法解析：需要形如 https://<host>/mcp-<hex> 的完整地址。"
};

// 与 server.mjs 的日志脱敏保持同一规则
export function maskSecretPath(p) {
  const s = String(p || "");
  if (s.length <= 10) return "/***";
  return `${s.slice(0, 9)}****`;
}

export function maskUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    return `${u.protocol}//${u.host}${maskSecretPath(u.pathname)}`;
  } catch {
    return String(rawUrl || "").slice(0, 200);
  }
}

function describeFetchError(err) {
  if (err?.name === "AbortError") return "timeout";
  const code = err?.cause?.code || err?.code;
  if (code === "ECONNREFUSED") return "connection_refused";
  if (code === "ENOTFOUND" || code === "EAI_AGAIN") return "dns_error";
  if (code === "ECONNRESET") return "connection_reset";
  if (typeof code === "string" && code.startsWith("ERR_TLS")) return "tls_error";
  return err?.message || String(err);
}

async function httpGet(target, timeoutMs) {
  const started = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(target, { method: "GET", signal: controller.signal, redirect: "manual" });
    let body = "";
    try {
      body = (await res.text()).slice(0, 300);
    } catch {}
    return { reachable: true, status: res.status, body, ms: Date.now() - started, error: null };
  } catch (err) {
    return { reachable: false, status: 0, body: "", ms: Date.now() - started, error: describeFetchError(err) };
  } finally {
    clearTimeout(timer);
  }
}

// 本机源站：带鉴权的 GET <secretPath> 返回 200（探活）或 405（SSE 语义）；403 说明路径/令牌不对
export async function probeOrigin(config = {}) {
  const host = config.host || "127.0.0.1";
  const port = config.port || 28790;
  const secret = config.secretPath || "";
  const expectOAuth = String(config.authMode || "").toLowerCase() === "oauth2";
  // OAuth 2.1 模式只有 /mcp 端点，其余路径一律 403；未带令牌期望 401
  const probePath = expectOAuth ? "/mcp" : secret;
  const r = await httpGet(`http://${host}:${port}${probePath}`, ORIGIN_TIMEOUT_MS);
  const ok = r.status === 405 || r.status === 200 || (expectOAuth && r.status === 401);
  return {
    name: "origin",
    target: `http://${host}:${port}${expectOAuth ? "/mcp" : maskSecretPath(secret)}`,
    ok,
    status: r.status,
    ms: r.ms,
    error: r.error,
    detail: ok
      ? (expectOAuth && r.status === 401 ? "hub 源站 OAuth 门禁正常（401 + 发现元数据）" : "hub 源站应答正常（GET 返回 200/405）")
      : r.error
        ? `源站不可达：${r.error}`
        : `源站返回 ${r.status}（期望 200/405）`
  };
}

// cloudflared 自带 metrics：/ready 里 readyConnections>0 才算隧道就绪
export async function probeTunnel(metricsPort = DEFAULT_METRICS_PORT) {
  const r = await httpGet(`http://127.0.0.1:${metricsPort}/ready`, TUNNEL_TIMEOUT_MS);
  const skeleton = { name: "tunnel", target: `127.0.0.1:${metricsPort}`, ms: r.ms };
  if (!r.reachable) {
    return { ...skeleton, ok: null, ready: null, status: 0, detail: "cloudflared metrics 不可达，跳过隧道状态判断" };
  }
  let ready = null;
  let connectorId = null;
  try {
    const j = JSON.parse(r.body);
    ready = Number(j.readyConnections) || 0;
    connectorId = j.connectorId || null;
  } catch {}
  if (ready === null) {
    return { ...skeleton, ok: null, ready: null, status: r.status, detail: `metrics 返回非 JSON（HTTP ${r.status}）` };
  }
  return {
    ...skeleton,
    ok: ready > 0,
    ready,
    connectorId,
    status: r.status,
    detail: ready > 0 ? `cloudflared 就绪连接 ${ready} 条` : "cloudflared 无就绪连接（正在重连）"
  };
}

// 公网侧：必须真的经 Cloudflare 边缘回到源站，域名失效时典型返回 530
export async function probeEdge(rawUrl, config = {}) {
  const r = await httpGet(rawUrl, EDGE_TIMEOUT_MS);
  const expectOAuth = String(config.authMode || "").toLowerCase() === "oauth2";
  // OAuth 2.1 模式下未带令牌的探活返回 401（附 WWW-Authenticate）即视为门禁正常
  const ok = r.status === 405 || r.status === 200 || (expectOAuth && r.status === 401);
  let secretPathMatches = null;
  try {
    secretPathMatches = config.secretPath ? new URL(rawUrl).pathname === config.secretPath : null;
  } catch {}
  return {
    name: "edge",
    target: maskUrl(rawUrl),
    ok,
    status: r.status,
    ms: r.ms,
    error: r.error,
    secretPathMatches,
    bodySnippet: r.body ? r.body.replace(/\s+/g, " ").slice(0, 160) : "",
    detail: ok
      ? (expectOAuth && r.status === 401 ? "公网 URL 到达源站，OAuth 2.1 门禁按预期返回 401" : "公网 URL 经边缘打回源站（GET 返回 200/405）")
      : r.error
        ? `公网探测失败：${r.error}`
        : EDGE_HINTS[r.status] || `公网返回 HTTP ${r.status}`
  };
}

function decideVerdict(origin, edge, tunnel) {
  if (!origin.ok) return "hub_down";
  if (!edge) return "healthy"; // 仅本机模式
  if (edge.ok) return "healthy";
  if (edge.status === 403) return "auth_mismatch";
  if (edge.status === 429) return "rate_limited";
  if (edge.status === 502 || edge.status === 504) return "origin_down";
  if (tunnel && tunnel.ready === false) return "tunnel_down";
  if (edge.status === 530) return tunnel && tunnel.ready ? "stale_url" : "tunnel_down";
  if (edge.status === 404) return "stale_url";
  return "edge_error";
}

// 目标 URL 解析顺序：显式参数 > config.publicUrl > current-public-url.txt > publicDomain
export function resolvePublicUrl({ config = {}, dataDir = "" } = {}) {
  const explicit = config.publicUrl && String(config.publicUrl).trim();
  if (explicit) return String(config.publicUrl).trim();
  if (dataDir) {
    try {
      const v = fs.readFileSync(path.join(dataDir, "current-public-url.txt"), "utf8").trim();
      if (v) return v;
    } catch {}
  }
  if (config.publicDomain) return `https://${config.publicDomain}${config.secretPath || ""}`;
  return null;
}

async function runSinglePreflightSample({ config, target, metricsPort }) {
  const [origin, tunnel] = await Promise.all([
    probeOrigin(config),
    probeTunnel(metricsPort)
  ]);
  const edge = target ? await probeEdge(target, config) : null;
  const verdict = decideVerdict(origin, edge, tunnel);
  return {
    ok: verdict === "healthy",
    verdict,
    advice: verdict === "edge_error" && edge ? `公网链路异常：${edge.detail}` : VERDICT_ADVICE[verdict] || "",
    url: target ? maskUrl(target) : null,
    secretPathMatches: edge ? edge.secretPathMatches : null,
    checkedAt: new Date().toISOString(),
    checks: { origin, tunnel, edge }
  };
}

export async function runPreflight(options = {}) {
  const {
    config = {},
    dataDir = "",
    url = null,
    localOnly = false,
    waitSeconds = 0,
    pollMs = 2000,
    metricsPort = DEFAULT_METRICS_PORT
  } = options;

  const target = localOnly ? null : url || resolvePublicUrl({ config, dataDir });

  if (target) {
    try {
      new URL(target);
    } catch {
      return {
        ok: false,
        verdict: "bad_url",
        advice: VERDICT_ADVICE.bad_url,
        url: maskUrl(target),
        secretPathMatches: null,
        attempts: 0,
        waitedMs: 0,
        checkedAt: new Date().toISOString(),
        checks: { origin: null, tunnel: null, edge: null }
      };
    }
  }

  const waitMs = Math.max(0, Math.min(MAX_WAIT_SECONDS, Number(waitSeconds) || 0)) * 1000;
  const started = Date.now();
  let attempts = 0;
  let snapshot = null;

  for (;;) {
    attempts += 1;
    const sample = await runSinglePreflightSample({ config, target, metricsPort });
    snapshot = {
      ...sample,
      attempts,
      waitedMs: Date.now() - started
    };
    if (snapshot.ok) break;
    const elapsed = Date.now() - started;
    if (elapsed >= waitMs) break;
    await new Promise((r) => setTimeout(r, Math.max(200, Math.min(pollMs, waitMs - elapsed))));
  }

  return snapshot;
}

export const PREFLIGHT_VERDICTS = Object.keys(VERDICT_ADVICE);
