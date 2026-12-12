import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import {
  createConfigStore,
  createExecutableResolver,
  readFileHeadUtf8
} from "../hub/lib/runtime-cache.mjs";
import { runPreflight } from "../hub/preflight.mjs";

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test("createConfigStore: stat-guarded readFresh skips unchanged disk reads and bumps version on change", () => {
  const dir = makeTempDir("hub-cfg-store-");
  const cfgPath = path.join(dir, "config.json");
  try {
    const initial = { port: 28790, label: "v1" };
    fs.writeFileSync(cfgPath, JSON.stringify(initial), "utf8");

    const changes = [];
    const store = createConfigStore({
      configPath: cfgPath,
      initialConfig: initial,
      minStatIntervalMs: 5000,
      onChange: (cfg, ver) => changes.push({ label: cfg.label, ver })
    });

    assert.equal(store.getVersion(), 1);
    const sameRef = store.readFresh();
    assert.strictEqual(sameRef, initial);
    assert.equal(store.getVersion(), 1);
    assert.equal(changes.length, 0);

    // Modify file on disk (size changes)
    fs.writeFileSync(cfgPath, JSON.stringify({ port: 28790, label: "v2-updated" }), "utf8");

    // Throttled sync() within minStatIntervalMs returns cached value without hitting disk
    assert.equal(store.sync().label, "v1");

    // readFresh() forces stat check and reloads because size/mtime changed
    const reloaded = store.readFresh();
    assert.equal(reloaded.label, "v2-updated");
    assert.equal(store.getVersion(), 2);
    assert.deepEqual(changes, [{ label: "v2-updated", ver: 2 }]);

    // Repeated readFresh() with no further disk edits returns exact same reference
    assert.strictEqual(store.readFresh(), reloaded);
    assert.equal(store.getVersion(), 2);

    // Invalid JSON on disk is ignored safely
    fs.writeFileSync(cfgPath, "{broken json", "utf8");
    assert.strictEqual(store.readFresh(), reloaded);
    assert.equal(store.getVersion(), 2);

    // commit() updates in-memory state and bumps version
    const committed = { port: 28790, label: "v3" };
    fs.writeFileSync(cfgPath, JSON.stringify(committed), "utf8");
    store.commit(committed);
    assert.equal(store.get().label, "v3");
    assert.equal(store.getVersion(), 3);
    assert.strictEqual(store.readFresh(), committed);

    // bypassStatCache always reloads directly from disk
    const direct = store.readFresh({ bypassStatCache: true });
    assert.equal(direct.label, "v3");
    assert.notStrictEqual(direct, committed);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("createExecutableResolver: dir-first + Windows extension rank, dotted stems, fresh PATH & bounded caches", () => {
  const dir = makeTempDir("hub-exec-res-");
  const dirA = path.join(dir, "binA");
  const dirB = path.join(dir, "binB");
  const dirFresh = path.join(dir, "binFresh");
  const subDirAsExe = path.join(dirA, "fake.exe");
  try {
    fs.mkdirSync(dirA, { recursive: true });
    fs.mkdirSync(dirB, { recursive: true });
    fs.mkdirSync(dirFresh, { recursive: true });
    fs.mkdirSync(subDirAsExe, { recursive: true });

    // Same directory: .exe beats .cmd beats .bat
    fs.writeFileSync(path.join(dirA, "alpha.cmd"), "@echo cmd", "utf8");
    fs.writeFileSync(path.join(dirA, "alpha.exe"), "MZ", "utf8");
    fs.writeFileSync(path.join(dirA, "alpha.bat"), "@echo bat", "utf8");

    // Dir precedence: dirA\beta.cmd beats dirB\beta.exe
    fs.writeFileSync(path.join(dirA, "beta.cmd"), "@echo a", "utf8");
    fs.writeFileSync(path.join(dirB, "beta.exe"), "MZ", "utf8");

    // Dotted stem on Windows: python3.11 -> python3.11.exe
    fs.writeFileSync(path.join(dirB, "python3.11.exe"), "MZ", "utf8");

    // Fresh PATH only binary
    fs.writeFileSync(path.join(dirFresh, "freshcli.cmd"), "@echo fresh", "utf8");

    let freshCalls = 0;
    const resolver = createExecutableResolver({
      platform: "win32",
      env: { PATH: `${dirA};${dirB}` },
      maxExecCacheSize: 4,
      maxGlobCacheSize: 2,
      verifyIntervalMs: 0,
      readWindowsFreshPathDirs: () => {
        freshCalls += 1;
        return [dirFresh, dirA];
      }
    });

    assert.equal(resolver.resolveExecutablePath("alpha"), path.join(dirA, "alpha.exe"));
    assert.equal(resolver.resolveExecutablePath("alpha.cmd"), path.join(dirA, "alpha.cmd"));
    assert.equal(resolver.resolveExecutablePath("beta"), path.join(dirA, "beta.cmd"));
    assert.equal(resolver.resolveExecutablePath("python3.11"), path.join(dirB, "python3.11.exe"));
    assert.equal(resolver.resolveExecutablePath("freshcli"), path.join(dirFresh, "freshcli.cmd"));
    // Directory named fake.exe must not resolve as a runnable file
    assert.equal(resolver.resolveExecutablePath("fake"), null);
    assert.equal(resolver.resolveExecutablePath(subDirAsExe), null);
    // Fresh PATH query cached within TTL
    assert.equal(freshCalls, 1);

    // mergeFreshPath appends only missing entries (case-insensitive)
    const merged = resolver.mergeFreshPath(`${dirA.toLowerCase()};${dirB}`);
    assert.equal(merged.split(";").length, 3);
    assert.ok(merged.includes(dirFresh));

    // Cache size stays bounded to maxExecCacheSize
    assert.ok(resolver._stats().execCacheSize <= 4);

    // Disappearing file triggers re-resolution when verifyIntervalMs elapses
    fs.unlinkSync(path.join(dirFresh, "freshcli.cmd"));
    assert.equal(resolver.resolveExecutablePath("freshcli"), null);

    // resolveGlobCandidate picks newest mtime match and caches it
    const globRoot = path.join(dir, "versions");
    const v1Dir = path.join(globRoot, "1.0.0");
    const v2Dir = path.join(globRoot, "2.0.0");
    fs.mkdirSync(v1Dir, { recursive: true });
    fs.mkdirSync(v2Dir, { recursive: true });
    const v1Bin = path.join(v1Dir, "codex.exe");
    const v2Bin = path.join(v2Dir, "codex.exe");
    fs.writeFileSync(v1Bin, "v1", "utf8");
    fs.writeFileSync(v2Bin, "v2", "utf8");
    const older = new Date(Date.now() - 60_000);
    const newer = new Date(Date.now());
    fs.utimesSync(v1Bin, older, older);
    fs.utimesSync(v2Bin, newer, newer);

    const pattern = path.join(globRoot, "*", "codex.exe");
    assert.equal(resolver.resolveGlobCandidate([pattern]), v2Bin);
    assert.equal(resolver.resolveGlobCandidate([pattern]), v2Bin);
    assert.equal(resolver._stats().globCacheSize, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("readFileHeadUtf8 strips BOM and reads only requested prefix bytes", () => {
  const dir = makeTempDir("hub-head-utf8-");
  const filePath = path.join(dir, "SKILL.md");
  try {
    const body = `---\nname: sample\ndescription: test\n---\n${"A".repeat(20_000)}`;
    fs.writeFileSync(filePath, Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(body, "utf8")]));
    const head = readFileHeadUtf8(filePath, 128);
    assert.ok(head.startsWith("---\nname: sample"));
    assert.ok(head.length <= 128);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("runPreflight probes origin + tunnel in parallel and reports healthy on 200/405", async () => {
  const originServer = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: true }));
  });
  const metricsServer = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ readyConnections: 4, connectorId: "test-conn" }));
  });

  await new Promise((r) => originServer.listen(0, "127.0.0.1", r));
  await new Promise((r) => metricsServer.listen(0, "127.0.0.1", r));
  try {
    const originPort = originServer.address().port;
    const metricsPort = metricsServer.address().port;
    const res = await runPreflight({
      config: { host: "127.0.0.1", port: originPort, secretPath: "/mcp-test-12345678" },
      localOnly: true,
      metricsPort
    });
    assert.equal(res.ok, true);
    assert.equal(res.verdict, "healthy");
    assert.equal(res.attempts, 1);
    assert.equal(res.checks.origin.ok, true);
    assert.equal(res.checks.origin.status, 200);
    assert.equal(res.checks.tunnel.ok, true);
    assert.equal(res.checks.tunnel.ready, 4);
  } finally {
    originServer.close();
    metricsServer.close();
  }
});
