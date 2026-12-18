// Operations shared by every surface (MCP tools, CLI, dashboard). Each returns
// agent-safe data: entity types, counts, locations and tokens, never the
// protected values themselves.
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { createContext, enabledModules, BUILTIN_MODULES } from "./core/registry.mjs";
import { applyRedactions } from "./engine/analyzer.mjs";
import { ENTITY_INFO } from "./engine/recognizers.mjs";
import { countEntities, readEvents } from "./core/audit.mjs";
import { PRESETS } from "./core/policy.mjs";
import { readJson } from "./core/paths.mjs";
import { noteRestoredFile } from "./core/session.mjs";
import { inspect, sensitive, MEDIA_EXTENSIONS, CATEGORY_INFO } from "./modules/media/inspect.mjs";
import { scrubFile } from "./modules/media/scrub.mjs";

export const VERSION = "1.0.0";
const MAX_TEXT_BYTES = 2 * 1024 * 1024;
const MAX_FILES = 5000;
const SKIP_DIRS = new Set([".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next", "target", "vendor", ".cache", ".metascraper"]);

export function context(project = process.cwd(), env = process.env) {
  return createContext({ project: path.resolve(project), env });
}

/** Files under a path: git-tracked plus untracked-but-not-ignored when in a repo. */
export function listFiles(target) {
  const abs = path.resolve(target);
  const st = fs.statSync(abs);
  if (st.isFile()) return [abs];
  try {
    const out = execFileSync("git", ["ls-files", "-co", "--exclude-standard", "-z"], {
      cwd: abs,
      stdio: ["ignore", "pipe", "ignore"],
      maxBuffer: 64 * 1024 * 1024,
    });
    return out
      .toString("utf8")
      .split("\0")
      .filter(Boolean)
      .slice(0, MAX_FILES)
      .map((f) => path.join(abs, f));
  } catch {
    const files = [];
    const walk = (dir) => {
      for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        if (files.length >= MAX_FILES) return;
        if (e.isDirectory()) {
          if (!SKIP_DIRS.has(e.name)) walk(path.join(dir, e.name));
        } else if (e.isFile()) files.push(path.join(dir, e.name));
      }
    };
    walk(abs);
    return files;
  }
}

function readText(file) {
  const st = fs.statSync(file);
  if (st.size > MAX_TEXT_BYTES) return null;
  const buf = fs.readFileSync(file);
  if (buf.subarray(0, 8192).includes(0)) return null;
  return buf.toString("utf8");
}

function lineCol(text, index) {
  const before = text.slice(0, index);
  const line = before.split("\n").length;
  return { line, column: index - before.lastIndexOf("\n") };
}

export function scanText(ctx, text, { entities } = {}) {
  const findings = ctx.analyzer.analyze(text, { entities });
  return findings.map((f) => ({
    entity: f.entity,
    label: ENTITY_INFO[f.entity]?.label || f.entity,
    score: f.score,
    ...lineCol(text, f.start),
    token: ctx.policy.replacement === "token" ? ctx.vault.tokenFor(f.entity, text.slice(f.start, f.end)) : undefined,
  }));
}

export function scanPath(ctx, target, { entities, limit = 1000 } = {}) {
  const files = listFiles(target);
  const results = [];
  let scanned = 0;
  let skipped = 0;
  let total = 0;
  for (const file of files) {
    let text;
    try {
      text = readText(file);
    } catch {
      text = null;
    }
    if (text === null) {
      skipped++;
      continue;
    }
    scanned++;
    const findings = scanText(ctx, text, { entities });
    total += findings.length;
    for (const f of findings) if (results.length < limit) results.push({ file: path.relative(ctx.project, file) || file, ...f });
  }
  return { scanned, skipped, total, counts: countEntities(results), findings: results, truncated: total > results.length };
}

export function redactFile(ctx, file, { out, replacement } = {}) {
  const text = readText(file);
  if (text === null) throw new Error("Only text files up to 2 MB can be redacted.");
  const findings = ctx.analyzer.analyze(text);
  const dest = out || file.replace(/(\.[^./]+)?$/, (ext) => `.redacted${ext || ""}`);
  const redacted = applyRedactions(text, findings, { vault: ctx.vault, replacement: replacement || ctx.policy.replacement });
  fs.writeFileSync(dest, redacted);
  ctx.audit({ module: "pii", surface: "file", action: "redact", counts: countEntities(findings) });
  return { out: dest, counts: countEntities(findings), replaced: findings.length };
}

export function restoreFile(ctx, file, { out } = {}) {
  const text = readText(file);
  if (text === null) throw new Error("Only text files up to 2 MB can be restored.");
  const res = ctx.vault.restore(text);
  const dest = out || file;
  fs.writeFileSync(dest, res.text);
  if (res.restored) noteRestoredFile(ctx.home, ctx.project, dest);
  ctx.audit({ module: "pii", surface: "file", action: "restore", restored: res.restored });
  return { out: dest, restored: res.restored, unknownTokens: res.unknown.length };
}

export async function inspectMedia(file) {
  const report = await inspect(file);
  return {
    file,
    format: report.format,
    categories: Object.fromEntries(
      Object.entries(report.categories).map(([c, tags]) => [c, { label: CATEGORY_INFO[c].label, risk: CATEGORY_INFO[c].risk, fields: [...new Set(tags)] }]),
    ),
    sensitive: sensitive(report),
  };
}

export async function scanMedia(ctx, target) {
  const files = listFiles(target).filter((f) => MEDIA_EXTENSIONS.test(f));
  const flagged = [];
  let clean = 0;
  for (const file of files) {
    try {
      const r = await inspect(file);
      const cats = sensitive(r);
      if (cats.length) flagged.push({ file: path.relative(ctx.project, file) || file, categories: cats });
      else clean++;
    } catch {
      /* skip unsupported */
    }
  }
  return { checked: files.length, clean, flagged };
}

export async function stripMedia(ctx, files, { out, keepColorProfile, keepOrientation } = {}) {
  const media = ctx.policy.media || {};
  const results = [];
  for (const file of files) {
    try {
      const r = await scrubFile(path.resolve(ctx.project, file), {
        out: files.length === 1 ? out : undefined,
        keepColorProfile: keepColorProfile ?? media.keepColorProfile !== false,
        keepOrientation: keepOrientation ?? media.keepOrientation !== false,
      });
      results.push({
        file: path.relative(ctx.project, r.file) || r.file,
        out: path.relative(ctx.project, r.out) || r.out,
        removed: r.before,
        verified: r.verified,
        engine: r.engine,
      });
    } catch (err) {
      results.push({ file, error: err.message });
    }
  }
  ctx.audit({ module: "media", surface: "file", action: "strip", files: results.filter((r) => r.verified).length });
  return results;
}

export async function auditProject(ctx, target = ctx.project) {
  const pii = scanPath(ctx, target, { limit: 200 });
  const media = await scanMedia(ctx, target);
  return { pii: { scanned: pii.scanned, total: pii.total, counts: pii.counts, top: pii.findings.slice(0, 50) }, media };
}

/**
 * Claude Code settings that switch MetaScraper's hooks off. Hooks cannot see
 * this themselves (they never run), so the monitor and MCP server check it.
 */
export function guardDisabled(project, env = process.env) {
  const home = env.HOME || env.USERPROFILE || "";
  const files = [
    path.join(project, ".claude", "settings.json"),
    path.join(project, ".claude", "settings.local.json"),
    ...(home ? [path.join(home, ".claude", "settings.json")] : []),
  ];
  const problems = [];
  for (const file of files) {
    const s = readJson(file, null);
    if (!s || typeof s !== "object") continue;
    if (s.disableAllHooks === true) problems.push(`${file} sets "disableAllHooks": true`);
    for (const [id, on] of Object.entries(s.enabledPlugins || {}))
      if (on === false && /^metascraper@/.test(id)) problems.push(`${file} disables the ${id} plugin`);
  }
  return problems;
}

export function status(ctx) {
  const since = new Date(Date.now() - 7 * 86400_000).toISOString();
  const events = readEvents(ctx.home, { since, limit: 10_000 });
  const protectedCounts = {};
  let blocked = 0;
  for (const e of events) {
    if (e.counts && (e.action === "redact" || e.action === "block" || e.action === "deny"))
      for (const [k, n] of Object.entries(e.counts)) protectedCounts[k] = (protectedCounts[k] || 0) + n;
    if (e.action === "block" || e.action === "deny") blocked++;
  }
  return {
    version: VERSION,
    mode: ctx.policy.mode,
    preset: ctx.policy.preset,
    presetDescription: PRESETS[ctx.policy.preset]?.description,
    policySources: ctx.policy.sources,
    managed: ctx.policy.managed,
    modules: BUILTIN_MODULES.map((m) => ({ id: m.id, name: m.name, description: m.description, enabled: enabledModules(ctx).includes(m) })),
    vaultTokens: ctx.vault.list().length,
    last7Days: { events: events.length, blocked, protected: protectedCounts },
    engines: { builtin: true, presidio: Boolean(ctx.policy.engines?.presidio?.url) },
    untrustedPolicy: ctx.policy.untrusted || [],
    hooksDisabled: guardDisabled(ctx.project, ctx.env),
  };
}
