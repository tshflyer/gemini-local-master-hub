import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { execFile } from "node:child_process";
import { formatLocalDate, formatLocalTimestamp, getEditBackupDir, atomicWriteFilePreserveMode, readAndVerifyEditBackup } from "./exec-utils.mjs";

export function createCheckpointStore({ dataDir, maxCheckpoints = 50 } = {}) {
  const cpDir = path.join(dataDir, "checkpoints");
  fs.mkdirSync(cpDir, { recursive: true });

  function pruneOld() {
    try {
      const files = fs.readdirSync(cpDir)
        .filter((f) => f.endsWith(".json"))
        .map((f) => ({ name: f, full: path.join(cpDir, f), mtime: fs.statSync(path.join(cpDir, f)).mtimeMs }))
        .sort((a, b) => b.mtime - a.mtime);
      for (const old of files.slice(maxCheckpoints)) {
        try { fs.rmSync(old.full, { force: true }); } catch {}
      }
    } catch {}
  }

  function recordCheckpoint({ tool, files = [] } = {}) {
    const id = `cp_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`;
    const entry = {
      id,
      ts: new Date().toISOString(),
      tool: String(tool || "edit"),
      files: (files || []).map((f) => ({
        filePath: f.filePath,
        backupPath: f.backupPath || null,
        sha256Before: f.sha256Before || null,
        sha256After: f.sha256After || null,
        bytesBefore: f.bytesBefore ?? 0,
        bytesAfter: f.bytesAfter ?? 0
      }))
    };
    fs.writeFileSync(path.join(cpDir, `${id}.json`), JSON.stringify(entry, null, 2), "utf8");
    pruneOld();
    return entry;
  }

  function listCheckpoints({ limit = 20 } = {}) {
    const cap = Math.max(1, Math.min(50, Number(limit) || 20));
    const files = fs.readdirSync(cpDir)
      .filter((f) => f.endsWith(".json"))
      .map((f) => ({ full: path.join(cpDir, f), mtime: fs.statSync(path.join(cpDir, f)).mtimeMs }))
      .sort((a, b) => b.mtime - a.mtime)
      .slice(0, cap);
    const out = [];
    for (const f of files) {
      try { out.push(JSON.parse(fs.readFileSync(f.full, "utf8"))); } catch {}
    }
    return out;
  }

  function restoreCheckpoint(checkpointId, { resolvePathSafe = null } = {}) {
    if (!checkpointId || !/^[a-zA-Z0-9_-]{3,80}$/.test(checkpointId)) {
      throw new Error(`Invalid checkpointId: ${checkpointId}`);
    }
    const cpFile = path.join(cpDir, `${checkpointId}.json`);
    if (!fs.existsSync(cpFile)) throw new Error(`Checkpoint not found: ${checkpointId}`);
    const cp = JSON.parse(fs.readFileSync(cpFile, "utf8"));
    const plan = [];
    const resolvedEntries = [];
    for (const f of cp.files || []) {
      if (!f?.filePath) {
        throw new Error(`Invalid file entry in checkpoint ${checkpointId}`);
      }
      const targetPath = typeof resolvePathSafe === "function" ? resolvePathSafe(f.filePath) : f.filePath;
      if (!f.backupPath || !fs.existsSync(f.backupPath)) {
        throw new Error(`Backup missing for ${targetPath}; cannot restore checkpoint ${checkpointId}`);
      }
      resolvedEntries.push({ ...f, filePath: targetPath });
    }
    for (const f of resolvedEntries) {
      const verified = readAndVerifyEditBackup(f.backupPath, { expectedSha256: f.sha256Before || null });
      const origBuf = verified.buf;
      let origMode = verified.originalMode;
      const targetExists = fs.existsSync(f.filePath);
      const prevBuf = targetExists ? fs.readFileSync(f.filePath) : null;
      let prevMode = null;
      if (targetExists) {
        try { prevMode = fs.statSync(f.filePath).mode & 0o777; } catch {}
      }
      if (origMode === null) origMode = prevMode;
      plan.push({ filePath: f.filePath, origBuf, origMode, prevBuf, prevMode });
    }
    const restored = [];
    const applied = [];
    try {
      for (const item of plan) {
        atomicWriteFilePreserveMode(item.filePath, item.origBuf, item.origMode);
        applied.push(item);
        restored.push(item.filePath);
      }
    } catch (writeErr) {
      for (let i = applied.length - 1; i >= 0; i--) {
        const prev = applied[i];
        try {
          if (prev.prevBuf !== null) {
            atomicWriteFilePreserveMode(prev.filePath, prev.prevBuf, prev.prevMode);
          } else {
            fs.rmSync(prev.filePath, { force: true });
          }
        } catch {}
      }
      throw new Error(`Checkpoint restore failed and rolled back: ${writeErr?.message || writeErr}`);
    }
    return { ok: true, id: checkpointId, restoredCount: restored.length, restoredFiles: restored };
  }

  return { cpDir, recordCheckpoint, listCheckpoints, restoreCheckpoint };
}

let lastDesktopNotifyMs = 0;
export function notifyDesktop(title, message, { minIntervalMs = 5000 } = {}) {
  if (process.env.GEMINI_HUB_NO_NOTIFY === "1") return false;
  const now = Date.now();
  if (now - lastDesktopNotifyMs < minIntervalMs) return false;
  lastDesktopNotifyMs = now;
  const safeTitle = String(title || "Gemini Hub").replace(/[\r\n]+/g, " ").slice(0, 80);
  const safeMsg = String(message || "").replace(/[\r\n]+/g, " ").slice(0, 200);
  try {
    if (process.platform === "win32") {
      const ps = [
        "Add-Type -AssemblyName System.Windows.Forms;",
        "$n = New-Object System.Windows.Forms.NotifyIcon;",
        "$n.Icon = [System.Drawing.SystemIcons]::Information;",
        "$n.Visible = $true;",
        `$n.ShowBalloonTip(4000, '${safeTitle.replace(/'/g, "''")}', '${safeMsg.replace(/'/g, "''")}', [System.Windows.Forms.ToolTipIcon]::Info);`,
        "Start-Sleep -Seconds 4; $n.Dispose()"
      ].join(" ");
      const encoded = Buffer.from(ps, "utf16le").toString("base64");
      execFile("powershell.exe", ["-NoProfile", "-WindowStyle", "Hidden", "-EncodedCommand", encoded], { windowsHide: true, timeout: 8000 }, () => {});
      return true;
    }
    if (process.platform === "darwin") {
      execFile("osascript", ["-e", "on run argv\ndisplay notification (item 1 of argv) with title (item 2 of argv)\nend run", safeMsg, safeTitle], { timeout: 4000 }, () => {});
      return true;
    }
    execFile("notify-send", [safeTitle, safeMsg], { timeout: 4000 }, () => {});
    return true;
  } catch {
    return false;
  }
}

// 9. Safe shared local memory bridge (read/search MEMORY.md, guarded append with 100-line overflow to sidecar)
function boundMemoryTail(text, { maxChars = 12000, tailLines = 0 } = {}) {
  const raw = String(text || "");
  const totalChars = raw.length;
  const allLines = raw ? raw.split(/\r?\n/) : [];
  let working = raw;
  let truncated = false;

  if (tailLines > 0 && allLines.length > tailLines) {
    working = allLines.slice(-tailLines).join("\n");
    truncated = true;
  }
  if (maxChars > 0 && working.length > maxChars) {
    let sliced = working.slice(-maxChars);
    const firstNl = sliced.indexOf("\n");
    if (firstNl > 0 && firstNl < Math.min(240, Math.floor(maxChars * 0.2))) {
      sliced = sliced.slice(firstNl + 1);
    }
    working = sliced;
    truncated = true;
  }
  return {
    text: working,
    truncated,
    totalChars,
    returnedChars: working.length,
    totalLines: allLines.length
  };
}

export function localMemorySafe({ action = "read", query = "", entry = "", memoryPath, sidecarPath, handoffPath = "", authorLabel = "", maxMainLines = 100, maxChars = 12000, tailLines = 0 }) {
  const readIfExists = (p) => (p && fs.existsSync(p) ? fs.readFileSync(p, "utf8") : "");
  const resolvedHandoffPath = handoffPath || (memoryPath ? path.join(path.dirname(memoryPath), "MEMORY.handoff.md") : "");

  if (action === "read") {
    const mainText = readIfExists(memoryPath);
    const sideText = readIfExists(sidecarPath);
    const handoffText = readIfExists(resolvedHandoffPath);
    const cap = Math.max(1000, Math.min(48000, Number(maxChars) || 12000));
    const handoffBudget = handoffText ? Math.min(handoffText.length, Math.max(800, Math.floor(cap * 0.2))) : 0;
    const remCap = Math.max(1000, cap - handoffBudget);
    const sideBudget = sideText ? Math.min(sideText.length, Math.max(1500, Math.floor(remCap * 0.35))) : 0;
    const mainBudget = Math.max(1000, remCap - sideBudget);
    const mainBounded = boundMemoryTail(mainText, { maxChars: mainBudget, tailLines });
    const sideBounded = boundMemoryTail(sideText, { maxChars: sideBudget || remCap, tailLines });
    const handoffBounded = boundMemoryTail(handoffText, { maxChars: handoffBudget || 2000, tailLines });
    const truncated = Boolean(mainBounded.truncated || sideBounded.truncated || handoffBounded.truncated);
    return {
      ok: true,
      action: "read",
      memoryPath,
      mainLines: mainBounded.totalLines,
      mainTotalChars: mainBounded.totalChars,
      sidecarPath,
      sidecarLines: sideBounded.totalLines,
      sidecarTotalChars: sideBounded.totalChars,
      handoffPath: resolvedHandoffPath,
      handoffLines: handoffBounded.totalLines,
      truncated,
      ...(truncated ? { hint: "Returned newest tail to protect context budget. Use action='search' for older notes or increase maxChars (up to 48000)." } : {}),
      mainContent: mainBounded.text || "(MEMORY.md not found)",
      sidecarContent: sideBounded.text || "",
      handoffContent: handoffBounded.text || ""
    };
  }

  if (action === "search") {
    if (!query || !query.trim()) throw new Error("query is required for action='search'.");
    const q = query.trim().toLowerCase();
    const hits = [];
    for (const [label, p] of [["MEMORY.md", memoryPath], ["MEMORY.gemini.md", sidecarPath], ["MEMORY.handoff.md", resolvedHandoffPath]]) {
      const txt = readIfExists(p);
      if (!txt) continue;
      txt.split(/\r?\n/).forEach((line, idx) => {
        if (line.toLowerCase().includes(q)) {
          hits.push(`${label}:${idx + 1}: ${line}`);
        }
      });
    }
    return { ok: true, action: "search", query, matchCount: hits.length, matches: hits.slice(0, 60) };
  }

  if (action === "append") {
    const cleaned = (entry || "").trim();
    if (!cleaned) throw new Error("entry is required for action='append'.");
    const entryLines = cleaned.split(/\r?\n/);
    if (entryLines.length > 10) {
      throw new Error(`Append rejected: entry has ${entryLines.length} lines (max 10 lines per append to keep memory concise).`);
    }
    const today = formatLocalDate();
    const tag = authorLabel ? ` [${authorLabel}]` : "";
    const formatted = cleaned.startsWith("## ") || cleaned.startsWith("- ")
      ? `\n${cleaned}\n`
      : `\n## [${today}]${tag} Shared Note\n- ${cleaned}\n`;

    const mainText = readIfExists(memoryPath);
    const mainLineCount = mainText ? mainText.split(/\r?\n/).length : 0;
    const useSidecar = Boolean(sidecarPath) && (!memoryPath || (mainLineCount + entryLines.length + 2 > maxMainLines));
    const targetPath = useSidecar ? sidecarPath : memoryPath;
    if (!targetPath) {
      throw new Error("Neither memoryPath nor sidecarPath is configured.");
    }

    fs.mkdirSync(path.dirname(targetPath), { recursive: true });
    if (!fs.existsSync(targetPath)) {
      const header = useSidecar
        ? `# MEMORY (Gemini Shared Sidecar)\n\n> Overflow / Gemini-authored notes (main MEMORY.md stays within ${maxMainLines} lines).\n`
        : `# MEMORY\n`;
      fs.writeFileSync(targetPath, header, "utf8");
    }
    fs.appendFileSync(targetPath, formatted, "utf8");
    return {
      ok: true,
      action: "append",
      targetPath,
      routedToSidecar: useSidecar,
      reason: useSidecar ? `Main MEMORY.md has ${mainLineCount} lines (threshold ${maxMainLines}); safely appended to sidecar.` : "Appended to main MEMORY.md."
    };
  }

  throw new Error(`Unsupported action: ${action}`);
}

export function pruneHubStorage({ auditLog, auditJsonl = "", tasksDir, trashDir, spillDir, checkpointsDir = "", maxAuditBytes = 5 * 1024 * 1024, maxTasks = 100, maxTrashAgeDays = 14 } = {}) {
  const report = { auditTrimmed: false, auditJsonlTrimmed: false, tasksRemoved: 0, trashRemoved: 0 };
  const trimLogFile = (filePath) => {
    if (!filePath || !fs.existsSync(filePath)) return false;
    const st = fs.statSync(filePath);
    if (st.size <= maxAuditBytes) return false;
    const keepBytes = Math.floor(maxAuditBytes * 0.4);
    const buf = fs.readFileSync(filePath);
    let slice = buf.subarray(buf.length - keepBytes);
    const nlIdx = slice.indexOf(0x0a);
    if (nlIdx >= 0 && nlIdx + 1 < slice.length) {
      slice = slice.subarray(nlIdx + 1);
    }
    const tmp = `${filePath}.${process.pid}.${crypto.randomBytes(3).toString("hex")}.tmp`;
    fs.writeFileSync(tmp, slice);
    fs.renameSync(tmp, filePath);
    return true;
  };
  try {
    report.auditTrimmed = trimLogFile(auditLog);
  } catch {}
  try {
    report.auditJsonlTrimmed = trimLogFile(auditJsonl);
  } catch {}

  try {
    if (tasksDir && fs.existsSync(tasksDir)) {
      const files = fs.readdirSync(tasksDir)
        .filter((f) => f.endsWith(".json"))
        .map((f) => {
          const full = path.join(tasksDir, f);
          try {
            return { name: f, full, mtime: fs.statSync(full).mtimeMs };
          } catch {
            return null;
          }
        })
        .filter(Boolean)
        .sort((a, b) => b.mtime - a.mtime);
      for (const f of files.slice(maxTasks)) {
        try {
          const t = JSON.parse(fs.readFileSync(f.full, "utf8"));
          if (t.status === "running") continue;
          fs.rmSync(f.full, { force: true });
          report.tasksRemoved++;
        } catch {}
      }
    }
  } catch {}

  try {
    if (trashDir && fs.existsSync(trashDir)) {
      const cutoff = Date.now() - maxTrashAgeDays * 86400 * 1000;
      for (const name of fs.readdirSync(trashDir)) {
        const full = path.join(trashDir, name);
        try {
          const tsMatch = /^(\d{13})_[0-9a-f]{6}_/i.exec(name);
          const trashedAtMs = tsMatch ? Number(tsMatch[1]) : fs.statSync(full).mtimeMs;
          if (Number.isFinite(trashedAtMs) && trashedAtMs < cutoff) {
            fs.rmSync(full, { recursive: true, force: true });
            report.trashRemoved++;
          }
        } catch {}
      }
    }
  } catch {}

  report.editBackupsRemoved = 0;
  report.spillsRemoved = 0;
  const protectedBackups = new Set();
  const cpDir = checkpointsDir || (tasksDir ? path.join(path.dirname(tasksDir), "checkpoints") : "");
  try {
    if (cpDir && fs.existsSync(cpDir)) {
      for (const f of fs.readdirSync(cpDir)) {
        if (!f.endsWith(".json")) continue;
        try {
          const cp = JSON.parse(fs.readFileSync(path.join(cpDir, f), "utf8"));
          for (const entry of cp?.files || []) {
            if (entry?.backupPath) {
              const norm = path.resolve(entry.backupPath).toLowerCase();
              protectedBackups.add(norm);
              protectedBackups.add(`${norm}.json`);
            }
          }
        } catch {}
      }
    }
  } catch {}
  const pruneOld = (dir, maxAgeDays, key, protectedSet = null) => {
    try {
      if (!dir || !fs.existsSync(dir)) return;
      const cutoff = Date.now() - maxAgeDays * 86400 * 1000;
      for (const name of fs.readdirSync(dir)) {
        const full = path.join(dir, name);
        if (protectedSet && protectedSet.has(path.resolve(full).toLowerCase())) continue;
        try {
          if (fs.statSync(full).mtimeMs < cutoff) {
            fs.rmSync(full, { recursive: true, force: true });
            report[key]++;
          }
        } catch {}
      }
    } catch {}
  };
  pruneOld(getEditBackupDir(), 7, "editBackupsRemoved", protectedBackups);
  pruneOld(spillDir, 2, "spillsRemoved");

  return report;
}

function hashTextShort(txt) {
  return crypto.createHash("sha256").update(String(txt || ""), "utf8").digest("hex").slice(0, 16);
}

export function createSharedMemorySync({
  dataDir,
  getMemoryPaths,
  sanitize = (s) => s,
  maxHandoffEntries = 25,
  maxSyncChars = 1600
} = {}) {
  const statePath = path.join(dataDir, "client-sync-state.json");
  let state = { version: 1, clients: {} };

  function loadState() {
    try {
      if (fs.existsSync(statePath)) {
        const parsed = JSON.parse(fs.readFileSync(statePath, "utf8").replace(/^\uFEFF/, ""));
        if (parsed && typeof parsed === "object" && parsed.clients && typeof parsed.clients === "object") {
          state = parsed;
        }
      }
    } catch {}
  }

  function saveState() {
    try {
      fs.mkdirSync(dataDir, { recursive: true });
      const tmp = `${statePath}.${process.pid}.${crypto.randomBytes(3).toString("hex")}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(state, null, 2), "utf8");
      fs.renameSync(tmp, statePath);
    } catch {}
  }

  loadState();

  const EMPTY_MEM_SNAP = Object.freeze({ text: "", lines: [], sha: "", handoffBullets: [] });
  const fileSnapCache = new Map();

  function readFileLinesSafe(p, parseHandoff = false) {
    if (!p) return EMPTY_MEM_SNAP;
    try {
      const st = fs.statSync(p);
      const cached = fileSnapCache.get(p);
      if (
        cached &&
        cached.mtimeMs === st.mtimeMs &&
        cached.size === st.size &&
        cached.ctimeMs === st.ctimeMs &&
        (!parseHandoff || cached.data.handoffBullets !== null)
      ) {
        return cached.data;
      }
      const text = fs.readFileSync(p, "utf8");
      const lines = text.split(/\r?\n/);
      const handoffBullets = parseHandoff
        ? lines.map((l) => l.trim()).filter((l) => l.startsWith("- ["))
        : null;
      const data = { text, lines, sha: hashTextShort(text), handoffBullets };
      fileSnapCache.set(p, { mtimeMs: st.mtimeMs, size: st.size, ctimeMs: st.ctimeMs, data });
      return data;
    } catch {
      fileSnapCache.delete(p);
      return EMPTY_MEM_SNAP;
    }
  }

  function getSnapshot() {
    const { memoryPath, sidecarPath, handoffPath } = getMemoryPaths();
    const main = readFileLinesSafe(memoryPath, false);
    const side = readFileLinesSafe(sidecarPath, false);
    const handoff = readFileLinesSafe(handoffPath, true);
    const handoffBullets = handoff.handoffBullets || [];
    return { memoryPath, sidecarPath, handoffPath, main, side, handoff, handoffBullets };
  }

  function buildWatermark(snap) {
    return {
      updatedAt: new Date().toISOString(),
      mainSha: snap.main.sha,
      mainLineCount: snap.main.lines.length,
      mainTail: snap.main.lines.slice(-40).map((l) => l.trim()).filter(Boolean),
      sideSha: snap.side.sha,
      sideLineCount: snap.side.lines.length,
      sideTail: snap.side.lines.slice(-30).map((l) => l.trim()).filter(Boolean),
      handoffSeen: snap.handoffBullets.slice(-Math.max(30, maxHandoffEntries + 10))
    };
  }

  function ensureClient(clientId, snap) {
    const id = String(clientId || "default");
    if (!state.clients[id]) {
      state.clients[id] = buildWatermark(snap);
      return { isNew: true, rec: state.clients[id] };
    }
    return { isNew: false, rec: state.clients[id] };
  }

  function markClientSynced(clientId) {
    const id = String(clientId || "default");
    const snap = getSnapshot();
    state.clients[id] = buildWatermark(snap);
    saveState();
  }

  function markMemoryWrittenBy(clientId) {
    const id = String(clientId || "default");
    const snap = getSnapshot();
    const { rec } = ensureClient(id, snap);
    rec.mainSha = snap.main.sha;
    rec.mainLineCount = snap.main.lines.length;
    rec.mainTail = snap.main.lines.slice(-40).map((l) => l.trim()).filter(Boolean);
    rec.sideSha = snap.side.sha;
    rec.sideLineCount = snap.side.lines.length;
    rec.sideTail = snap.side.lines.slice(-30).map((l) => l.trim()).filter(Boolean);
    rec.updatedAt = new Date().toISOString();
    saveState();
  }

  function isNoisyTempSummary(text) {
    const s = String(text || "").toLowerCase();
    const tmpRoot = path.resolve(os.tmpdir()).toLowerCase();
    if (tmpRoot && s.includes(tmpRoot)) return true;
    return /[\\/]tmp_captures[\\/]|[\\/]edit_backups[\\/]|[\\/]temp[\\/]hub-(?:audit|test|180)-/i.test(s);
  }

  function recordHandoff({ clientId, toolName, summary }) {
    const id = String(clientId || "default");
    if (isNoisyTempSummary(summary)) return;
    const clean = String(sanitize(String(summary || "")) || "")
      .replace(/\s+/g, " ")
      .trim()
      .slice(0, 220);
    if (!clean) return null;

    const snap = getSnapshot();
    if (!snap.handoffPath) return null;

    const bullet = `- [${formatLocalTimestamp()}][${id}] ${toolName}: ${clean}`;
    const existing = snap.handoffBullets.slice(-(maxHandoffEntries - 1));
    existing.push(bullet);
    const doc = [
      "# MEMORY Handoff (Auto Rolling Log)",
      "",
      `> Auto-recorded by Gemini Local Master Hub for cross-client handoff (latest ${maxHandoffEntries} entries).`,
      "",
      ...existing,
      ""
    ].join("\n");

    try {
      fs.mkdirSync(path.dirname(snap.handoffPath), { recursive: true });
      const tmp = `${snap.handoffPath}.${process.pid}.${crypto.randomBytes(3).toString("hex")}.tmp`;
      fs.writeFileSync(tmp, doc, "utf8");
      fs.renameSync(tmp, snap.handoffPath);
    } catch {
      return null;
    }

    const { rec } = ensureClient(id, snap);
    const seen = Array.isArray(rec.handoffSeen) ? rec.handoffSeen.slice() : [];
    seen.push(bullet);
    rec.handoffSeen = seen.slice(-Math.max(40, maxHandoffEntries + 15));
    rec.updatedAt = new Date().toISOString();
    saveState();
    return bullet;
  }

  function extractNewNonEmptyLines(currLines, prevCount, prevTail) {
    const prevSet = new Set(Array.isArray(prevTail) ? prevTail : []);
    const candidates = currLines.length > prevCount
      ? currLines.slice(Math.max(0, prevCount - 2))
      : currLines.slice(-16);
    const added = [];
    for (const raw of candidates) {
      const t = raw.trim();
      if (!t || prevSet.has(t)) continue;
      added.push(t);
    }
    return added.slice(-12);
  }

  function consumeDeltaForClient(clientId) {
    const id = String(clientId || "default");
    const snap = getSnapshot();
    const prev = state.clients[id];

    if (!prev) {
      state.clients[id] = buildWatermark(snap);
      saveState();
      const otherRecent = snap.handoffBullets
        .filter((l) => !l.includes(`][${id}] `))
        .slice(-5);
      if (otherRecent.length === 0) return null;
      return [
        "[SHARED MEMORY SYNC — 本机跨端交接动态]",
        "最近其他端在本机的操作记录：",
        ...otherRecent,
        "（如需完整共享记忆，请调用 local_memory(action='read')。）"
      ].join("\n").slice(0, maxSyncChars);
    }

    const sections = [];
    let dirty = false;

    if (snap.main.sha !== prev.mainSha) {
      dirty = true;
      const added = extractNewNonEmptyLines(snap.main.lines, prev.mainLineCount || 0, prev.mainTail);
      if (added.length > 0) {
        sections.push("【MEMORY.md 新增/变更】\n" + added.join("\n").slice(0, 700));
      }
    }

    if (snap.side.sha !== prev.sideSha) {
      dirty = true;
      const added = extractNewNonEmptyLines(snap.side.lines, prev.sideLineCount || 0, prev.sideTail);
      if (added.length > 0) {
        sections.push("【MEMORY.gemini.md 新增/变更】\n" + added.join("\n").slice(0, 450));
      }
    }

    const prevSeenSet = new Set(Array.isArray(prev.handoffSeen) ? prev.handoffSeen : []);
    const newHandoffs = snap.handoffBullets.filter(
      (l) => !prevSeenSet.has(l) && !l.includes(`][${id}] `)
    );
    if (newHandoffs.length > 0) {
      dirty = true;
      sections.push("【其他端最新操作交接】\n" + newHandoffs.slice(-6).join("\n").slice(0, 600));
    } else if (snap.handoffBullets.length !== prevSeenSet.size) {
      dirty = true;
    }

    if (dirty) {
      state.clients[id] = buildWatermark(snap);
      saveState();
    }

    if (sections.length === 0) return null;
    const rawNotice = `[SHARED MEMORY SYNC — 本机共享记忆自你上次调用后有更新]\n${sections.join("\n\n")}`;
    return rawNotice.length > maxSyncChars ? rawNotice.slice(0, maxSyncChars) + "\n...[truncated; call local_memory(read) for full]" : rawNotice;
  }

  return { statePath, getSnapshot, markClientSynced, markMemoryWrittenBy, recordHandoff, consumeDeltaForClient };
}
