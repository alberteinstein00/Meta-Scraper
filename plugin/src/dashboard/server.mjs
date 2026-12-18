// Local dashboard. Binds to 127.0.0.1 only, checks Host and Origin (no DNS
// rebinding, no cross-site requests), and gates anything that reveals values
// or changes policy behind a per-launch key that travels in the URL fragment
// to the browser, never to the agent: when the dashboard is started by an
// agent, the key goes straight to the browser and is not printed.
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import * as svc from "../services.mjs";
import { readEvents, countEntities } from "../core/audit.mjs";
import { readJson, writeFileAtomic } from "../core/paths.mjs";
import { DEFAULTS, MODES, PRESETS, projectPolicyFile, entityAction, trustPolicyFile } from "../core/policy.mjs";
import { ENTITY_INFO } from "../engine/recognizers.mjs";
import { createAnalyzer, applyRedactions } from "../engine/analyzer.mjs";
import { inspect, sensitive, CATEGORY_INFO } from "../modules/media/inspect.mjs";
import { strip, sniff, STRIPPABLE } from "../modules/media/formats.mjs";

const IDLE_MS = 2 * 60 * 60 * 1000;
const MAX_BODY = 40 * 1024 * 1024;

function uiHtml() {
  const here = path.dirname(fileURLToPath(import.meta.url));
  for (const p of [path.join(here, "dashboard.html"), path.join(here, "ui.html"), path.join(here, "..", "dashboard", "ui.html")]) {
    if (fs.existsSync(p)) return fs.readFileSync(p, "utf8");
  }
  throw new Error("Dashboard UI not found");
}

function openBrowser(url) {
  const cmd = process.platform === "darwin" ? ["open", [url]] : process.platform === "win32" ? ["cmd", ["/c", "start", "", url]] : ["xdg-open", [url]];
  try {
    const child = spawn(cmd[0], cmd[1], { stdio: "ignore", detached: true });
    child.on("error", () => {});
    child.unref();
    return true;
  } catch {
    return false;
  }
}

async function body(req, { raw = false } = {}) {
  const chunks = [];
  let size = 0;
  for await (const ch of req) {
    size += ch.length;
    if (size > MAX_BODY) throw Object.assign(new Error("Too large"), { status: 413 });
    chunks.push(ch);
  }
  const buf = Buffer.concat(chunks);
  return raw ? buf : buf.length ? JSON.parse(buf.toString("utf8")) : {};
}

function cleanPolicy(p) {
  const out = {};
  if (MODES.includes(p.mode)) out.mode = p.mode;
  if (PRESETS[p.preset]) out.preset = p.preset;
  if (typeof p.threshold === "number" && p.threshold >= 0 && p.threshold <= 1) out.threshold = p.threshold;
  if (p.replacement === "token" || p.replacement === "mask") out.replacement = p.replacement;
  if (p.entities && typeof p.entities === "object") {
    out.entities = {};
    for (const [k, v] of Object.entries(p.entities)) if (ENTITY_INFO[k] && ["redact", "allow", "block"].includes(v)) out.entities[k] = v;
  }
  for (const key of ["allow", "customTerms", "ignorePaths"])
    if (Array.isArray(p[key]))
      out[key] = p[key]
        .filter((x) => typeof x === "string" && x.trim())
        .map((x) => x.trim())
        .slice(0, 5000);
  if (p.modules && typeof p.modules === "object") {
    out.modules = {};
    for (const id of ["pii", "media"]) if (p.modules[id]) out.modules[id] = { enabled: p.modules[id].enabled !== false };
  }
  return out;
}

export function createDashboard({ ctx: initial, key = crypto.randomBytes(24).toString("hex") }) {
  let ctx = initial;
  let port = 0;
  let lastSeen = Date.now();
  const html = uiHtml();

  const routes = {
    "GET /api/status": () => svc.status(ctx),
    "GET /api/whoami": (req, url, authed) => ({ unlocked: authed }),
    "GET /api/events": (req, url) => readEvents(ctx.home, { limit: Math.min(+url.searchParams.get("limit") || 200, 2000) }),
    "GET /api/catalog": () => ({
      entities: Object.entries(ENTITY_INFO).map(([id, info]) => ({ id, ...info, action: entityAction(ctx.policy, id) })),
      presets: Object.fromEntries(Object.entries(PRESETS).map(([k, v]) => [k, v.description])),
      modes: MODES,
      categories: CATEGORY_INFO,
      defaults: DEFAULTS,
    }),
    "GET /api/policy": () => {
      const { file: userFile, policy: user } = { file: path.join(ctx.home, "policy.json"), policy: readJson(path.join(ctx.home, "policy.json"), {}) };
      const projectFile = projectPolicyFile(ctx.project);
      return { effective: ctx.policy, user, userFile, project: readJson(projectFile, null), projectFile, projectName: path.basename(ctx.project) };
    },
    "PUT /api/policy": async (req, url, authed) => {
      if (!authed) throw Object.assign(new Error("Locked: open the dashboard from your terminal to change policy."), { status: 403 });
      const { scope, policy } = await body(req);
      const file = scope === "project" ? projectPolicyFile(ctx.project) : path.join(ctx.home, "policy.json");
      const merged = { ...readJson(file, {}), ...cleanPolicy(policy || {}) };
      writeFileAtomic(file, `${JSON.stringify(merged, null, 2)}\n`, scope === "project" ? 0o644 : 0o600);
      // Saved by a person through the key-gated dashboard: trusted as written.
      trustPolicyFile(ctx.home, file, ctx.env);
      ctx = svc.context(ctx.project, ctx.env);
      ctx.audit({ module: "dashboard", surface: "policy", action: "update", scope });
      return { ok: true, effective: ctx.policy };
    },
    "GET /api/vault": () => ctx.vault.list().reverse(),
    "POST /api/vault/reveal": async (req, url, authed) => {
      if (!authed) throw Object.assign(new Error("Locked"), { status: 403 });
      const { token } = await body(req);
      ctx.audit({ module: "dashboard", surface: "vault", action: "reveal" });
      return { value: ctx.vault.resolve(token) ?? null };
    },
    "POST /api/vault/forget": async (req, url, authed) => {
      if (!authed) throw Object.assign(new Error("Locked"), { status: 403 });
      const { token } = await body(req);
      return { ok: ctx.vault.forget(token) };
    },
    "POST /api/playground": async (req) => {
      const { text = "", preset, threshold } = await body(req);
      const policy = { ...ctx.policy, ...(PRESETS[preset] ? { preset } : {}), ...(typeof threshold === "number" ? { threshold } : {}) };
      const findings = createAnalyzer(policy).analyze(String(text).slice(0, 200_000));
      const masked = applyRedactions(
        String(text),
        findings.map((f) => ({ ...f })),
        { replacement: "mask" },
      );
      return { findings: findings.map((f) => ({ ...f, label: ENTITY_INFO[f.entity]?.label || f.entity })), redacted: masked, counts: countEntities(findings) };
    },
    "POST /api/media/clean": async (req) => {
      const buf = await body(req, { raw: true });
      const format = sniff(buf);
      if (!format) throw Object.assign(new Error("Not a supported image."), { status: 415 });
      const before = await inspect(buf);
      if (!STRIPPABLE.has(format)) return { format, before, cleaned: null, note: "Use `metascraper strip` with ExifTool installed for this format." };
      const media = ctx.policy.media || {};
      const res = strip(buf, { keepColorProfile: media.keepColorProfile !== false, keepOrientation: media.keepOrientation !== false });
      const after = await inspect(res.data);
      ctx.audit({ module: "media", surface: "dashboard", action: "strip", files: 1 });
      return { format, before, after: { categories: sensitive(after) }, cleaned: res.data.toString("base64"), bytes: [buf.length, res.data.length] };
    },
  };

  const server = http.createServer(async (req, res) => {
    lastSeen = Date.now();
    const host = req.headers.host || "";
    const sendJson = (status, data) => {
      res.writeHead(status, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
      res.end(JSON.stringify(data));
    };
    // DNS-rebinding and cross-origin protection.
    if (!new RegExp(`^(?:127\\.0\\.0\\.1|localhost|\\[::1\\]):${port}$`).test(host)) return sendJson(421, { error: "Bad host" });
    if (req.headers.origin && !new RegExp(`^http://(?:127\\.0\\.0\\.1|localhost|\\[::1\\]):${port}$`).test(req.headers.origin))
      return sendJson(403, { error: "Bad origin" });
    if (req.method !== "GET" && !(req.headers["content-type"] || "").match(/application\/(json|octet-stream)/))
      return sendJson(415, { error: "Unsupported content type" });

    const url = new URL(req.url, `http://${host}`);
    if (req.method === "GET" && url.pathname === "/") {
      const nonce = crypto.randomBytes(16).toString("base64");
      res.writeHead(200, {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "no-store",
        "content-security-policy": `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; style-src-attr 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
      });
      return res.end(html.replaceAll("__NONCE__", nonce));
    }
    const route = routes[`${req.method} ${url.pathname}`];
    if (!route) return sendJson(404, { error: "Not found" });
    const supplied = String(req.headers["x-metascraper-key"] || "");
    const authed = supplied.length === key.length && crypto.timingSafeEqual(Buffer.from(supplied), Buffer.from(key));
    try {
      sendJson(200, await route(req, url, authed));
    } catch (err) {
      sendJson(err.status || 500, { error: err.message });
    }
  });

  return {
    server,
    key,
    listen(p = 0) {
      return new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(p, "127.0.0.1", () => {
          port = server.address().port;
          const timer = setInterval(() => {
            if (Date.now() - lastSeen > IDLE_MS) {
              clearInterval(timer);
              server.close();
            }
          }, 60_000);
          timer.unref();
          resolve(port);
        });
      });
    },
    get port() {
      return port;
    },
  };
}

export async function startDashboard({ ctx, port = 0, open = false, quiet = false, showKey = false }) {
  const dash = createDashboard({ ctx });
  const p = await dash.listen(port);
  const base = `http://127.0.0.1:${p}/`;
  const full = `${base}#key=${dash.key}`;
  const opened = open && openBrowser(full);
  if (!quiet) {
    if (showKey) console.log(`MetaScraper dashboard: ${full}\nPress Ctrl+C to stop.`);
    else
      console.log(
        `MetaScraper dashboard running at ${base}${opened ? " (opened in your browser, unlocked)" : " (read-only: run `metascraper dashboard` in your own terminal to unlock reveal and policy editing)"}.`,
      );
  }
  return dash;
}
