// PII guard: personal data stays on this device.
//
//  prompt       Prompts containing personal data are held back before they are
//               sent. The user gets a protected version to send instead.
//  tool.after   Every tool result (file reads, command output, search hits,
//               MCP and web responses) is scanned and personal data replaced
//               with vault tokens before the model sees it.
//  tool.before  Tokens in local tool inputs (Edit, Write, Bash, Grep...) are
//               restored to real values on-device, so files keep real data.
//               Raw personal data headed to a network tool is refused, and a
//               shell command that would send restored values over the
//               network needs the user's approval.
//  git          Credentials in a commit or push are stopped before they leave.
import fs from "node:fs";
import path from "node:path";
import { applyRedactions } from "../../engine/analyzer.mjs";
import { ENTITY_INFO } from "../../engine/recognizers.mjs";
import { TOKEN_RE } from "../../core/vault.mjs";
import { countEntities, describeCounts } from "../../core/audit.mjs";
import { pathIgnored, CATEGORIES } from "../../core/policy.mjs";
import { mapStrings, collectStrings, deepMapAll } from "../../core/walk.mjs";
import { gitIntent, outgoingAdditions } from "../../core/git.mjs";

const NETWORK_COMMAND =
  /\b(?:curl|wget|nc|ncat|netcat|telnet|ssh|scp|sftp|rsync|ftp|httpie|http|https|xh|gh|aws|gcloud|az|kubectl|doctl|heroku|vercel|netlify|fly|psql|mysql|mongo(?:sh)?|redis-cli|sendmail|mail|mutt)\b|https?:\/\/|\b(?:git\s+push|npm\s+publish|docker\s+push|pip\s+install|requests\.|fetch\(|axios|urllib|Invoke-WebRequest|Invoke-RestMethod)/i;
const MAX_MENTION_BYTES = 2 * 1024 * 1024;

export const TOKEN_GUIDE = (
  policy,
) => `MetaScraper privacy guard is active (mode: ${policy.mode}, preset: ${policy.preset}). Personal data and credentials in prompts and tool results are replaced on this device with placeholders such as PII_EMAIL_3f9a1c2b before you see them.
- Treat each placeholder as the value it stands for and copy it exactly. Placeholders are restored to the real values on the user's device when you edit or write files or run local commands, so files and programs keep working with real data.
- Never guess, reconstruct, or ask for the original values, and never try to read MetaScraper's vault or key files.
- Do not paste placeholders into web searches or remote services expecting real values; they are deliberately not restored there.
- Commands that would send restored values over the network need the user's approval.
- If the user wants to see what was protected, suggest running \`metascraper dashboard\` in their own terminal.`;

function scan(ctx, text) {
  return ctx.analyzer.analyze(text);
}

function redact(ctx, text, findings) {
  return applyRedactions(text, findings, { vault: ctx.vault, replacement: ctx.policy.replacement });
}

function mentionedFiles(text, project) {
  const files = [];
  for (const m of text.matchAll(/(?:^|\s)@("[^"]+"|[^\s,;]+)/g)) {
    const raw = m[1].replace(/^"|"$/g, "").replace(/#L?\d+(?:-\d+)?$/, "");
    const file = path.resolve(project, raw);
    try {
      const st = fs.statSync(file);
      if (st.isFile() && st.size <= MAX_MENTION_BYTES) files.push(file);
    } catch {
      /* not a file mention */
    }
  }
  return files;
}

function selfReference(ctx, strings) {
  const home = ctx.home;
  return strings.some(
    (s) => s.includes(home) || /metascraper[\\/]+(?:vaults|device\.key|audit)/i.test(s) || (/\bdevice\.key\b/.test(s) && /metascraper/i.test(s)),
  );
}

const pii = {
  id: "pii",
  name: "PII guard",
  description: "Keeps personal data and credentials on this device: redacts tool results, holds back prompts, restores placeholders locally.",
  entities: Object.keys(ENTITY_INFO),
  on: {
    "session.start"(ev, ctx) {
      if (ctx.policy.mode === "monitor") return { context: `MetaScraper is in monitor mode: personal data is detected and logged but not redacted.` };
      return { context: TOKEN_GUIDE(ctx.policy) };
    },

    async prompt(ev, ctx) {
      const findings = await ctx.analyzer.analyzeAsync(ev.text);
      const mentions = ctx.policy.prompt?.scanMentionedFiles === false ? [] : mentionedFiles(ev.text, ctx.project);
      const risky = [];
      for (const file of mentions) {
        let text;
        try {
          text = fs.readFileSync(file, "utf8");
        } catch {
          continue;
        }
        if (text.includes("\0")) continue;
        const f = scan(ctx, text);
        if (f.length) risky.push({ file: path.relative(ctx.project, file) || file, counts: countEntities(f) });
      }
      if (!findings.length && !risky.length) return null;

      const counts = countEntities(findings);
      const monitor = ctx.policy.mode === "monitor" || ctx.policy.prompt?.action === "warn";
      ctx.audit({ module: "pii", surface: "prompt", action: monitor ? "detect" : "block", counts, mentions: risky.length });
      if (monitor) {
        return {
          notice: `MetaScraper detected ${describeCounts(counts) || "personal data in mentioned files"} in this prompt (monitor mode: sent unchanged).`,
        };
      }

      const lines = ["MetaScraper kept this prompt on your device."];
      if (findings.length) {
        const safe = redact(ctx, ev.text, findings);
        lines.push(
          `It contains ${describeCounts(counts)}. Send this protected version instead — Claude sees placeholders, and they're restored on your device when Claude edits your files:`,
          "",
          safe,
          "",
        );
      }
      for (const r of risky) {
        lines.push(
          `@${r.file} contains ${describeCounts(r.counts)}. Files attached with @ skip protection; ask Claude to read ${r.file} instead (without @) and it will be redacted automatically.`,
        );
      }
      lines.push('To allow a value permanently, add it to the allow list: `metascraper allow "value"` or the dashboard (`metascraper dashboard`).');
      return { decision: "deny", reason: lines.join("\n") };
    },

    "tool.before"(ev, ctx) {
      const res = protectInput(ev, ctx);
      if (res?.decision === "deny") return res;
      const git = gitGuard(ev, ctx);
      return git ? { ...res, ...git, notice: [res?.notice, git.notice].filter(Boolean).join(" ") || undefined } : res;
    },

    "tool.after"(ev, ctx) {
      return protectOutput(ev, ctx);
    },
  },
};

function protectInput(ev, ctx) {
  const { tool } = ev;
  const strings = collectStrings(tool.input);
  if (selfReference(ctx, strings)) {
    ctx.audit({ module: "pii", surface: "tool", tool: tool.name, action: "deny", reason: "vault-access" });
    return {
      decision: "deny",
      reason:
        "MetaScraper's encrypted vault and keys are off-limits to the agent. If the user needs to see protected values, they can run `metascraper dashboard` in their own terminal.",
    };
  }

  // Policy files decide what is protected; changes go past the user.
  const target = String(tool.input?.file_path || tool.input?.notebook_path || "");
  if (tool.category === "write" && /(?:^|[\\/])\.metascraper[\\/]policy\.json$/.test(target)) {
    return { decision: "ask", reason: "This changes MetaScraper's project privacy policy (what gets protected). Review it before allowing." };
  }

  if (tool.category === "network" || tool.category === "mcp") {
    // Egress: tokens stay tokens; raw personal data is refused.
    const findings = strings.flatMap((s) => scan(ctx, s));
    if (!findings.length) return null;
    const counts = countEntities(findings);
    const enforce = ctx.policy.mode !== "monitor" && ctx.policy.egress?.action !== "warn";
    ctx.audit({ module: "pii", surface: "egress", tool: tool.name, action: enforce ? "deny" : "detect", counts });
    if (!enforce) return { notice: `MetaScraper detected ${describeCounts(counts)} being sent to ${tool.name} (monitor mode).` };
    return {
      decision: "deny",
      reason: `MetaScraper blocked this call: it would send ${describeCounts(counts)} to ${tool.server || tool.name}, a service outside this device. Remove the personal data or use placeholders.`,
    };
  }

  if (!ctx.policy.restoreOnWrite || tool.category === "agent") return null;
  const tokens = new Set(strings.flatMap((s) => s.match(TOKEN_RE) || []));
  if (!tokens.size) return null;
  let restored = 0;
  const unknown = new Set();
  const input = deepMapAll(tool.input, (s) => {
    const r = ctx.vault.restore(s);
    restored += r.restored;
    r.unknown.forEach((u) => unknown.add(u));
    return r.text;
  });
  if (!restored) return null;
  ctx.audit({ module: "pii", surface: "restore", tool: tool.name, action: "restore", restored });
  const out = { input, notice: `MetaScraper restored ${restored} placeholder${restored === 1 ? "" : "s"} on-device for ${tool.name}.` };
  if (tool.category === "exec" && NETWORK_COMMAND.test(String(tool.input?.command || ""))) {
    const strict = ctx.policy.mode === "strict";
    out.decision = strict ? "deny" : "ask";
    out.reason = strict
      ? "MetaScraper (strict mode) blocked a network command that would include restored personal data."
      : `This command may send ${restored} restored personal value${restored === 1 ? "" : "s"} over the network. MetaScraper needs your approval.`;
    if (strict) delete out.input;
  }
  return out;
}

async function protectOutput(ev, ctx) {
  const { tool } = ev;
  if (tool.category === "self") return null;
  const file = tool.input?.file_path || tool.input?.notebook_path;
  if (file && pathIgnored(ctx.policy, file, ctx.project)) return null;
  const all = [];
  const monitor = ctx.policy.mode === "monitor";
  // Analyze every string first (engines may be async), then rewrite.
  const strings = [];
  mapStrings(tool.output, (s) => void strings.push(s));
  const results = new Map();
  for (const s of strings) if (!results.has(s)) results.set(s, await ctx.analyzer.analyzeAsync(s));
  const output = mapStrings(tool.output, (s) => {
    const findings = (results.get(s) || []).map((f) => ({ ...f }));
    if (!findings.length) return undefined;
    all.push(...findings);
    return monitor ? undefined : redact(ctx, s, findings);
  });
  if (!all.length) return null;
  const counts = countEntities(all);
  ctx.audit({ module: "pii", surface: "tool", tool: tool.name, action: monitor ? "detect" : "redact", counts });
  if (monitor) return { notice: `MetaScraper detected ${describeCounts(counts)} in ${tool.name} output (monitor mode).` };
  return { output, notice: `MetaScraper protected ${describeCounts(counts)} in ${tool.name} output.` };
}

/** Stops credentials leaving the machine in a commit or push. */
function gitGuard(ev, ctx) {
  if (ev.tool.category !== "exec" || ctx.policy.gitGuard?.secrets === false) return null;
  const intent = gitIntent(String(ev.tool.input?.command || ""));
  if (!intent) return null;
  const cwd = intent.dir ? path.resolve(ev.cwd || ctx.project, intent.dir) : ev.cwd || ctx.project;
  const entities = ctx.policy.gitGuard?.entities || CATEGORIES.CREDENTIALS;
  const hits = [];
  for (const add of outgoingAdditions(cwd, intent)) {
    let text = add.text;
    if (add.untracked) {
      try {
        const full = path.join(cwd, add.file);
        if (fs.statSync(full).size > MAX_MENTION_BYTES) continue;
        text = fs.readFileSync(full, "utf8");
        if (text.includes("\0")) continue;
      } catch {
        continue;
      }
    }
    for (const f of ctx.analyzer.analyze(text, { entities })) {
      const line = add.untracked ? text.slice(0, f.start).split("\n").length : add.line;
      hits.push({ where: `${add.file}:${line}`, entity: f.entity });
    }
  }
  if (!hits.length) return null;
  const counts = countEntities(hits);
  const monitor = ctx.policy.mode === "monitor";
  ctx.audit({ module: "pii", surface: "git", action: monitor ? "detect" : "deny", counts });
  const list = hits
    .slice(0, 10)
    .map((h) => `  ${h.where}  ${ENTITY_INFO[h.entity]?.label || h.entity}`)
    .join("\n");
  if (monitor) return { notice: `MetaScraper found ${describeCounts(counts)} in this ${intent.push ? "push" : "commit"} (monitor mode).` };
  return {
    decision: "deny",
    reason: `MetaScraper stopped this ${intent.push ? "push" : "commit"}: it would publish ${describeCounts(counts)}.\n${list}${hits.length > 10 ? `\n  …and ${hits.length - 10} more` : ""}\nMove the secret to an environment variable or secret manager, then try again.`,
  };
}

export default pii;
