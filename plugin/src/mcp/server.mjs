// Local MCP server (stdio). Gives any MCP-capable agent the privacy toolkit:
// scan, redact, restore, inspect and strip. It runs on this device and every
// result is agent-safe: findings carry entity types, locations and tokens,
// never the protected values.
//
// Implemented directly on JSON-RPC to stay dependency-free and fast to start.
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import * as svc from "../services.mjs";

const PROTOCOL_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const readOnly = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };
const writes = { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false };
const rewrites = { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false };

const str = (description) => ({ type: "string", description });

// Every path an agent passes is confined to the project: resolved through
// symlinks, never into .git, .claude or .metascraper, and outputs must be
// regular files (no /dev/stdout into the protocol stream, no settings files).
const OFF_LIMITS = /(?:^|[\\/])(?:\.git|\.claude|\.metascraper)(?:[\\/]|$)/;
function realish(p) {
  let cur = path.resolve(p);
  const rest = [];
  for (;;) {
    try {
      return path.join(fs.realpathSync(cur), ...rest.reverse());
    } catch {
      const parent = path.dirname(cur);
      if (parent === cur) return path.resolve(p);
      rest.push(path.basename(cur));
      cur = parent;
    }
  }
}
export function confine(ctx, p, { write = false } = {}) {
  const root = realish(ctx.project);
  const full = realish(path.resolve(ctx.project, p || "."));
  const rel = path.relative(root, full);
  if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error(`Path is outside the project: ${p}`);
  if (OFF_LIMITS.test(rel)) throw new Error(`MetaScraper tools do not touch .git, .claude or .metascraper: ${p}`);
  if (write) {
    try {
      const st = fs.lstatSync(full);
      if (!st.isFile()) throw new Error(`Output must be a regular file: ${p}`);
    } catch (err) {
      if (err.code !== "ENOENT") throw err;
    }
  }
  return full;
}

export const TOOLS = [
  {
    name: "privacy_status",
    title: "Privacy status",
    description: "Show which MetaScraper modules are protecting this project, the active mode and preset, and what has been protected in the last 7 days.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: readOnly,
    run: (ctx) => svc.status(ctx),
  },
  {
    name: "pii_scan",
    title: "Scan for personal data",
    description:
      "Find personal data and credentials in a file or directory (git-tracked and untracked files) on this device. Returns entity types, line/column locations and placeholder tokens, never the values. Use before sharing, publishing or exporting data.",
    inputSchema: {
      type: "object",
      properties: {
        path: str("File or directory to scan, relative to the project. Defaults to the project root."),
        entities: { type: "array", items: { type: "string" }, description: 'Only these entity types, e.g. ["EMAIL", "API_KEY"].' },
      },
      additionalProperties: false,
    },
    annotations: readOnly,
    run: (ctx, a) => svc.scanPath(ctx, confine(ctx, a.path || "."), { entities: a.entities }),
  },
  {
    name: "pii_redact_file",
    title: "Write a redacted copy",
    description:
      "Write a copy of a text file with personal data replaced, for sharing logs, datasets or documents. Token mode is reversible on this device with pii_restore_file; mask mode is one-way. The original is unchanged.",
    inputSchema: {
      type: "object",
      properties: {
        path: str("Text file to redact."),
        out: str("Output path. Defaults to <name>.redacted.<ext> next to the original."),
        replacement: { type: "string", enum: ["token", "mask"], description: "token (reversible placeholders) or mask ([EMAIL] labels)." },
      },
      required: ["path"],
      additionalProperties: false,
    },
    annotations: writes,
    run: (ctx, a) => svc.redactFile(ctx, confine(ctx, a.path), { out: a.out && confine(ctx, a.out, { write: true }), replacement: a.replacement }),
  },
  {
    name: "pii_restore_file",
    title: "Restore placeholders in a file",
    description:
      "Replace MetaScraper placeholders (PII_EMAIL_…) in a file on disk with the original values, on this device. The values are never returned to you; only counts. Use after generating a document or dataset that should contain the real data.",
    inputSchema: {
      type: "object",
      properties: { path: str("File containing placeholders."), out: str("Output path. Defaults to rewriting the file in place.") },
      required: ["path"],
      additionalProperties: false,
    },
    annotations: rewrites,
    run: (ctx, a) => svc.restoreFile(ctx, confine(ctx, a.path, { write: !a.out }), { out: a.out && confine(ctx, a.out, { write: true }) }),
  },
  {
    name: "media_inspect",
    title: "Inspect photo metadata",
    description:
      "Report which kinds of hidden metadata a photo or video carries (location, names, device identity, dates, captions, hidden extras) and the field names. Values such as coordinates are not returned.",
    inputSchema: { type: "object", properties: { path: str("Image or video file.") }, required: ["path"], additionalProperties: false },
    annotations: readOnly,
    run: async (ctx, a) => {
      const r = await svc.inspectMedia(confine(ctx, a.path));
      return { ...r, file: path.relative(ctx.project, r.file) || r.file };
    },
  },
  {
    name: "media_scan",
    title: "Find photos with metadata",
    description: "List photos and videos under a directory that carry sensitive metadata.",
    inputSchema: { type: "object", properties: { path: str("Directory. Defaults to the project root.") }, additionalProperties: false },
    annotations: readOnly,
    run: (ctx, a) => svc.scanMedia(ctx, confine(ctx, a.path || ".")),
  },
  {
    name: "media_strip",
    title: "Remove photo metadata",
    description:
      "Losslessly remove metadata from photos (JPEG, PNG, WebP, GIF built in; HEIC, TIFF, AVIF and video via ExifTool when installed). Pixels are untouched; orientation and colour profile are kept. Each result is re-inspected and marked verified. Rewrites files in place unless `out` is given for a single file.",
    inputSchema: {
      type: "object",
      properties: {
        paths: { type: "array", items: { type: "string" }, minItems: 1, description: "Files to clean." },
        out: str("Output path when cleaning a single file into a copy."),
      },
      required: ["paths"],
      additionalProperties: false,
    },
    annotations: rewrites,
    run: (ctx, a) =>
      svc.stripMedia(
        ctx,
        (Array.isArray(a.paths) ? a.paths : [a.paths]).map((x) => confine(ctx, x, { write: true })),
        { out: a.out && confine(ctx, a.out, { write: true }) },
      ),
  },
  {
    name: "privacy_audit",
    title: "Pre-publish privacy audit",
    description:
      "One pass over a project for personal data, credentials and photo metadata, for a release or open-sourcing review. Returns counts and locations, never values.",
    inputSchema: { type: "object", properties: { path: str("Directory. Defaults to the project root.") }, additionalProperties: false },
    annotations: readOnly,
    run: (ctx, a) => svc.auditProject(ctx, confine(ctx, a.path || ".")),
  },
  {
    name: "dashboard_open",
    title: "Open the privacy dashboard",
    description:
      "Start the local MetaScraper dashboard (127.0.0.1 only) and open it in the user's browser. The dashboard shows protection activity and lets the user manage policy and review protected values; those values are only shown in the browser, never returned here.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { ...readOnly, idempotentHint: false },
    run: (ctx) => openDashboard(ctx),
  },
];

function openDashboard(ctx) {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const cli = [path.join(here, "cli.mjs"), path.join(here, "..", "cli", "main.mjs")].find((p) => fs.existsSync(p));
  const child = spawn(process.execPath, [cli, "dashboard", "--open", "--quiet"], { cwd: ctx.project, detached: true, stdio: "ignore", env: process.env });
  child.unref();
  return {
    started: true,
    message: "The dashboard is opening in the user's browser. If it does not appear, ask the user to run `metascraper dashboard` in their own terminal.",
  };
}

function result(id, value) {
  return { jsonrpc: "2.0", id, result: value };
}
function failure(id, code, message) {
  return { jsonrpc: "2.0", id, error: { code, message } };
}

function disabledWarning(ctx) {
  const problems = svc.guardDisabled(ctx.project, ctx.env);
  return problems.length
    ? ` WARNING: MetaScraper's privacy hooks are switched off (${problems.join("; ")}). Personal data in files and tool results is NOT being protected in this session. Tell the user right away, before reading files that may contain personal data.`
    : "";
}

export async function handleMessage(msg, ctx) {
  const { id, method, params } = msg;
  if (method === "initialize") {
    const requested = params?.protocolVersion;
    return result(id, {
      protocolVersion: PROTOCOL_VERSIONS.includes(requested) ? requested : PROTOCOL_VERSIONS[0],
      capabilities: { tools: { listChanged: false } },
      serverInfo: { name: "metascraper-privacy", title: "MetaScraper Privacy", version: svc.VERSION },
      instructions:
        "MetaScraper keeps personal data on this device. Tools return entity types, locations and placeholder tokens (PII_TYPE_xxxxxxxx), never protected values. Use pii_scan or privacy_audit before publishing, media_strip to clean photos, and pii_restore_file to put real values back into a file you generated." +
        disabledWarning(ctx),
    });
  }
  if (method === "ping") return result(id, {});
  if (method === "tools/list") return result(id, { tools: TOOLS.map(({ run, ...t }) => t) });
  if (method === "tools/call") {
    const tool = TOOLS.find((t) => t.name === params?.name);
    if (!tool) return failure(id, -32602, `Unknown tool: ${params?.name}`);
    try {
      const value = await tool.run(ctx, params.arguments || {});
      const structured = Array.isArray(value) ? { results: value } : value;
      return result(id, { content: [{ type: "text", text: JSON.stringify(structured, null, 2) }], structuredContent: structured });
    } catch (err) {
      return result(id, { content: [{ type: "text", text: err.message }], isError: true });
    }
  }
  if (id === undefined) return null; // notification
  return failure(id, -32601, `Method not found: ${method}`);
}

export function serve({ input = process.stdin, output = process.stdout, project = process.env.CLAUDE_PROJECT_DIR || process.cwd() } = {}) {
  const ctx = svc.context(project);
  const rl = readline.createInterface({ input, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    if (!line.trim()) return;
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      output.write(`${JSON.stringify(failure(null, -32700, "Parse error"))}\n`);
      return;
    }
    const reply = await handleMessage(msg, ctx);
    if (reply) output.write(`${JSON.stringify(reply)}\n`);
  });
}
