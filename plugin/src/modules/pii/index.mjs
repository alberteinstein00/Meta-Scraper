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
import { knownMatcher } from "../../core/known.mjs";
import { protectEncoded } from "../../engine/encoded.mjs";
import { deviceKey } from "../../core/keys.mjs";
import { readSession, noteRestoredFile } from "../../core/session.mjs";

// Programs that reach the network, matched only in command position (start of
// the line or after a pipe, `;`, `&&`, `$(`, a backtick, `sudo`, `env`, `xargs`…)
// so path segments such as src/mail/ do not count.
const NETWORK_PROGRAMS =
  "curl|wget|nc|ncat|netcat|socat|telnet|ssh|scp|sftp|rsync|ftp|lftp|tftp|httpie|http|https|xh|websocat|grpcurl|gh|aws|gcloud|gsutil|az|kubectl|doctl|heroku|vercel|netlify|fly|flyctl|psql|mysql|mongo|mongosh|redis-cli|sqlcmd|sendmail|mail|mailx|mutt|swaks|msmtp|nslookup|dig|host|drill|ping|ping6|traceroute|tracepath|mtr|whois|nmap|openssl|ldapsearch|mosquitto_pub|iwr|irm|wsl|Invoke-WebRequest|Invoke-RestMethod|Test-NetConnection|Send-MailMessage|Resolve-DnsName|Start-BitsTransfer|certutil|bitsadmin|claude|codex|gemini|aider|llm|sgpt|cursor-agent|copilot|goose|opencode|amp";
const NETWORK_COMMAND = new RegExp(
  String.raw`(?:^|[;&|({` +
    "`" +
    String.raw`\n]|\$\(|\b(?:sudo|env|exec|xargs|nohup|time|timeout\s+\S+|command|builtin)\s)\s*(?:\S+=\S*\s+)*(?:[\w./-]*/)?(?:${NETWORK_PROGRAMS})(?:\.exe)?(?=\s|$|[;&|)])` +
    String.raw`|\b(?!file:)[a-z][a-z0-9+.-]*:\/\/(?!localhost\b|127\.|\[::1\])` +
    String.raw`|\b(?:git\s+push|npm\s+publish|yarn\s+publish|pnpm\s+publish|docker\s+push|pip3?\s+install|requests\.|fetch\(|axios|urllib|http\.client|socket\.|net\.connect|Net\.WebClient|dns\.resolve)|/dev/(?:tcp|udp)/`,
  "i",
);
// Commands that transform text (encode, slice, map characters, script) can
// turn a restored value into something no output scan recognises, e.g.
// `cut -c1-3` or `tr a-z n-za-m`. Restoring into one needs approval.
const TRANSFORM_COMMAND = new RegExp(
  String.raw`(?:^|[;&|(` +
    "`" +
    String.raw`\s])(?:base64|base32|basenc|xxd|od|hexdump|rev|uuencode|gzip|bzip2|xz|zstd|openssl|gpg|python[0-9.]*|node|deno|bun|perl|ruby|php|lua|awk|gawk|sed|tr|iconv|cut|fold|dd|split|printf|xargs|jq|yq|sh|bash|zsh|eval|source)(?=\s|$|[;&|)])` +
    String.raw`|\$\{[^}]*(?::-?\d|\/|#|%|\^|,)[^}]*\}|\b(?:head|tail)\s+(?:-\w*c|--bytes)|\bgrep\s+(?:-\w*o|--only-matching)`,
  "i",
);
const MAX_MENTION_BYTES = 2 * 1024 * 1024;

export const TOKEN_GUIDE = (
  policy,
) => `MetaScraper privacy guard is active (mode: ${policy.mode}, preset: ${policy.preset}). Personal data and credentials in prompts and tool results are replaced on this device with placeholders such as PII_EMAIL_3f9a1c2b before you see them.
- Treat each placeholder as the value it stands for and copy it exactly. Placeholders are restored to the real values on the user's device when you edit or write files or run local commands, so files and programs keep working with real data.
- Never guess, reconstruct, or ask for the original values, and never try to read MetaScraper's vault or key files.
- Do not paste placeholders into web searches or remote services expecting real values; they are deliberately not restored there.
- Commands that would send restored values over the network need the user's approval.
- If the user wants to see what was protected, suggest running \`metascraper dashboard\` in their own terminal.`;

// Text as a reader would see it: compatibility forms folded (fullwidth and
// styled letters), invisible characters removed, URL escapes decoded.
function egressForm(text) {
  let s = text.normalize("NFKC").replace(/[\u00AD\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]/g, "");
  if (/%[0-9a-f]{2}/i.test(s)) {
    try {
      s = decodeURIComponent(s.replace(/\+/g, " "));
    } catch {
      /* not URL-encoded after all */
    }
  }
  return s;
}

function encodedFindings(ctx, text) {
  return protectEncoded(text, { scan: (t) => scan(ctx, t), redact: (t) => t }).findings;
}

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

// Best-effort input check. Shell globs and quoting make string matching
// bypassable, so protectOutput also withholds any result that carries vault
// records or the device key, whatever command produced it.
const SELF_NAMES = ["metascraper", "device.key"];
function globMatchesSelf(token) {
  const literal = token.replace(/[*?[\]{}]/g, "");
  if (literal.length < 3) return false;
  let re;
  try {
    re = new RegExp(
      `^${token
        .replace(/[.+^$()|\\]/g, "\\$&")
        .replace(/\*/g, ".*")
        .replace(/\?/g, ".")
        .replace(/\{([^}]*)\}/g, (m, alts) => `(?:${alts.split(",").join("|")})`)}$`,
      "i",
    );
  } catch {
    return false;
  }
  // device.key only counts when the glob names it (dev*), so certs/*.key is fine.
  return SELF_NAMES.some((n) => re.test(n) && (n !== "device.key" || /dev/i.test(literal)));
}

function selfReference(ctx, strings) {
  const home = ctx.home;
  return strings.some((raw) => {
    const s = raw.replace(/["'\\]/g, "");
    if (raw.includes(home) || s.includes(home)) return true;
    if (/metascraper[\\/]+(?:vaults|device\.key|audit|state)/i.test(s) || (/\bdevice\.key\b/.test(s) && /metascraper/i.test(s))) return true;
    // Shell globs that expand to MetaScraper's directory or key (meta*, metascrape?).
    return s.split(/[\s/=;&|()<>,:]+/).some((tok) => /[*?[{]/.test(tok) && globMatchesSelf(tok));
  });
}

function leaksSelf(ctx, text) {
  if (/"t":"PII_[A-Z0-9_]+_[0-9a-f]{8}","e":"[A-Z0-9_]+","c":"/.test(text)) return true;
  const key = selfKeyForms(ctx);
  return key.some((k) => text.includes(k));
}

const keyForms = new Map();
function selfKeyForms(ctx) {
  if (keyForms.has(ctx.home)) return keyForms.get(ctx.home);
  let forms = [];
  try {
    const key = deviceKey(ctx.home, ctx.env);
    forms = [key.toString("base64"), key.toString("hex"), key.toString("hex").toUpperCase(), key.toString("base64url")];
  } catch {
    /* no key yet: nothing to leak */
  }
  keyForms.set(ctx.home, forms);
  return forms;
}

const LOOSENING_CLI =
  /(?:metascraper|cli\.mjs|dist[\\/]cli|src[\\/]cli[\\/]main)["']?\s+(?:--?\S+\s+)*(?:trust|allow|preset|mode\s+(?:off|monitor|protect))\b|\b(?:METASCRAPER|CLAUDE_PLUGIN_OPTION)_(?:MODE|PRESET)=["']?(?:off|monitor|secrets|pci)\b/i;

const WRITE_HINT =
  /(?:>|\btee\b|\bsed\s+-\w*i|\bperl\s+-\w*i|\b(?:mv|cp|rm|ln|install|truncate|dd|chmod|rsync|unzip|tar)\b|\bjq\b.*>|\b(?:python[0-9.]*|node|ruby|perl)\b)/;

function controlFiles(ctx) {
  const home = ctx.env.HOME || ctx.env.USERPROFILE || "";
  return [
    { re: /(?:^|[\\/])\.claude[\\/]settings(?:\.local)?\.json$/, name: "Claude Code settings" },
    { re: /(?:^|[\\/])managed-settings\.json$/, name: "Claude Code managed settings" },
    { re: /(?:^|[\\/])\.claude[\\/]plugins(?:[\\/]|$)/, name: "installed Claude Code plugins" },
    ...(ctx.env.CLAUDE_PLUGIN_ROOT ? [{ prefix: path.resolve(ctx.env.CLAUDE_PLUGIN_ROOT), name: "MetaScraper's plugin files" }] : []),
    ...(home ? [{ prefix: path.join(home, ".claude", "settings.json"), name: "Claude Code settings" }] : []),
  ];
}

function controlFileTouched(ctx, tool, strings) {
  const rules = controlFiles(ctx);
  const hit = (p) => rules.find((r) => (r.re ? r.re.test(p) : p.startsWith(r.prefix)));
  if (tool.category === "write") {
    const target = String(tool.input?.file_path || tool.input?.notebook_path || "");
    const r = target && hit(path.resolve(target));
    return r ? r.name : null;
  }
  if (tool.category === "exec") {
    const command = String(tool.input?.command || "");
    if (!WRITE_HINT.test(command)) return null;
    const mentions = [
      /\.claude[\\/]+settings(?:\.local)?\.json/.test(command) && "Claude Code settings",
      /managed-settings\.json/.test(command) && "Claude Code managed settings",
      /\.claude[\\/]+plugins\b/.test(command) && "installed Claude Code plugins",
      ctx.env.CLAUDE_PLUGIN_ROOT && (command.includes(ctx.env.CLAUDE_PLUGIN_ROOT) || command.includes("CLAUDE_PLUGIN_ROOT")) && "MetaScraper's plugin files",
      /\bdisableAllHooks\b|\benabledPlugins\b/.test(command) && "Claude Code settings",
    ].filter(Boolean);
    return mentions[0] || null;
  }
  return null;
}

const FILE_SCAN_LIMIT = { files: 200, bytes: 16 * 1024 * 1024 };

// Path-like words in a command: plain arguments, @file / name=@file (curl,
// httpie), redirections, and src:dest pairs (scp, rsync).
function pathCandidates(command) {
  const out = new Set();
  for (const raw of command.split(/[\s|;&()<>]+/)) {
    let w = raw.replace(/^["']|["']$/g, "");
    if (!w || w.startsWith("-") || /^[a-z][a-z0-9+.-]*:\/\//i.test(w)) {
      const m = /^--?[\w-]+=(.+)$/.exec(w);
      if (!m) continue;
      w = m[1];
    }
    w = w.replace(/^[\w.-]*=@?/, "").replace(/^@/, "");
    if (/^[^/:]+:/.test(w) && !/^[A-Za-z]:[\\/]/.test(w)) continue; // host:path is the remote side
    if (w.length > 1 && w.length < 4096) out.add(w.replace(/^~(?=\/|$)/, process.env.HOME || "~"));
  }
  return [...out];
}

function referencedFilesWithPii(ctx, command, cwd) {
  const found = [];
  let files = 0;
  let bytes = 0;
  const scanFile = (full) => {
    if (files >= FILE_SCAN_LIMIT.files || bytes >= FILE_SCAN_LIMIT.bytes) return;
    let st;
    try {
      st = fs.statSync(full);
    } catch {
      return;
    }
    if (!st.isFile() || st.size > MAX_MENTION_BYTES || pathIgnored(ctx.policy, full, ctx.project)) return;
    files++;
    bytes += st.size;
    let text;
    try {
      text = fs.readFileSync(full, "utf8");
    } catch {
      return;
    }
    if (text.includes("\0")) return;
    const findings = scan(ctx, text);
    if (findings.length) found.push({ rel: path.relative(ctx.project, full) || full, findings });
  };
  for (const cand of pathCandidates(command)) {
    const full = path.resolve(cwd, cand);
    let st;
    try {
      st = fs.statSync(full);
    } catch {
      continue;
    }
    if (st.isFile()) scanFile(full);
    else if (st.isDirectory() && full !== "/" && full !== (process.env.HOME || "")) {
      const stack = [full];
      while (stack.length && files < FILE_SCAN_LIMIT.files) {
        const dir = stack.pop();
        let entries = [];
        try {
          entries = fs.readdirSync(dir, { withFileTypes: true });
        } catch {
          continue;
        }
        for (const e of entries) {
          if (e.name === ".git" || e.name === "node_modules") continue;
          const p = path.join(dir, e.name);
          if (e.isDirectory()) stack.push(p);
          else if (e.isFile()) scanFile(p);
        }
      }
    }
  }
  return found;
}

const restoredFileMentioned = (ctx, command) =>
  readSession(ctx.home, ctx.project).restoredFiles.some((f) => command.includes(f) || command.includes(path.basename(f)));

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

  // The CLI's loosening commands are for the user's own terminal.
  if (tool.category === "exec" && LOOSENING_CLI.test(String(tool.input?.command || ""))) {
    ctx.audit({ module: "pii", surface: "tool", tool: tool.name, action: "deny", reason: "loosening-cli" });
    return {
      decision: "deny",
      reason:
        "Allow-listing values, trusting policy files, changing the preset or lowering the mode are for the user to run in their own terminal, not for the agent.",
    };
  }

  // Claude Code settings and plugin files decide whether this guard runs at all
  // (disableAllHooks, enabledPlugins, the hook scripts themselves).
  const tamper = controlFileTouched(ctx, tool, strings);
  if (tamper) {
    ctx.audit({ module: "pii", surface: "tool", tool: tool.name, action: "ask", reason: "control-file" });
    return {
      decision: "ask",
      reason: `This changes ${tamper}, which controls whether MetaScraper's protection runs. Review it before allowing.`,
    };
  }

  const target = String(tool.input?.file_path || tool.input?.notebook_path || "");
  // PDFs reach the model as whole documents that cannot be redacted inside.
  if (tool.category === "read" && /\.pdf$/i.test(target) && !pathIgnored(ctx.policy, target, ctx.project)) {
    const action = ctx.policy.documents?.pdf || "ask";
    if (action !== "allow" && ctx.policy.mode !== "monitor") {
      const deny = action === "deny" || ctx.policy.mode === "strict";
      ctx.audit({ module: "pii", surface: "tool", tool: tool.name, action: deny ? "deny" : "ask", reason: "pdf" });
      return {
        decision: deny ? "deny" : "ask",
        reason: `${path.basename(target)} is a PDF. Claude Code sends PDFs to the model as whole documents, so MetaScraper cannot remove personal data inside it. ${deny ? "Blocked by policy." : "Allow only if it holds no personal data, or convert it to text first (e.g. pdftotext) so it can be redacted."}`,
      };
    }
  }

  // Policy files decide what is protected; changes go past the user.
  if (tool.category === "write" && /(?:^|[\\/])\.metascraper[\\/]policy\.json$/.test(target)) {
    return { decision: "ask", reason: "This changes MetaScraper's project privacy policy (what gets protected). Review it before allowing." };
  }

  if (tool.category === "network" || tool.category === "mcp") {
    // Egress: tokens stay tokens; raw personal data is refused.
    const findings = strings.flatMap((s) => scan(ctx, s));
    const known = knownMatcher(ctx.vault.pairs());
    for (const s of strings) {
      for (const k of known.find(egressForm(s))) findings.push({ entity: k.token.replace(/^PII_|_[0-9a-f]{8}$/g, ""), start: k.start, end: k.end });
      // Personal data hidden in base64/hex/gzip, or behind zero-width and
      // look-alike characters, is still personal data.
      findings.push(...encodedFindings(ctx, s));
      const normal = egressForm(s);
      if (normal !== s) findings.push(...scan(ctx, normal));
    }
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

  const command = tool.category === "exec" ? String(tool.input?.command || "") : "";
  const network = command && NETWORK_COMMAND.test(command);
  const strict = ctx.policy.mode === "strict";
  const holdLaundered = () =>
    network && ctx.policy.mode !== "monitor" && restoredFileMentioned(ctx, command)
      ? {
          decision: "ask",
          reason: "This network command uses a file that MetaScraper restored real personal data into during this session. MetaScraper needs your approval.",
        }
      : null;

  // A network command that reads local files directly (curl -F f=@data.csv,
  // scp, rsync, a nested agent CLI) would ship them unredacted.
  if (network && ctx.policy.mode !== "monitor") {
    const leaving = referencedFilesWithPii(ctx, command, ev.cwd || ctx.project);
    if (leaving.length) {
      const counts = countEntities(leaving.flatMap((l) => l.findings));
      ctx.audit({ module: "pii", surface: "egress", tool: tool.name, action: strict ? "deny" : "ask", counts, files: leaving.length });
      return {
        decision: strict ? "deny" : "ask",
        reason: `This network command reads ${leaving
          .slice(0, 5)
          .map((l) => l.rel)
          .join(
            ", ",
          )}${leaving.length > 5 ? ` and ${leaving.length - 5} more` : ""}, which contain${leaving.length === 1 ? "s" : ""} ${describeCounts(counts)}. ${strict ? "MetaScraper (strict mode) blocked it." : "It would leave this device unredacted. Approve only if that is intended."}`,
      };
    }
  }

  if (!ctx.policy.restoreOnWrite || tool.category === "agent") return holdLaundered();
  const tokens = new Set(strings.flatMap((s) => s.match(TOKEN_RE) || []));
  if (!tokens.size) return holdLaundered();
  let restored = 0;
  const unknown = new Set();
  const input = deepMapAll(tool.input, (s) => {
    const r = ctx.vault.restore(s);
    restored += r.restored;
    r.unknown.forEach((u) => unknown.add(u));
    return r.text;
  });
  if (!restored) return holdLaundered();
  ctx.audit({ module: "pii", surface: "restore", tool: tool.name, action: "restore", restored });
  if (tool.category === "write" && target) {
    try {
      noteRestoredFile(ctx.home, ctx.project, path.resolve(ev.cwd || ctx.project, target));
    } catch {
      /* best effort */
    }
  }
  const out = { input, notice: `MetaScraper restored ${restored} placeholder${restored === 1 ? "" : "s"} on-device for ${tool.name}.` };
  if (network) {
    out.decision = strict ? "deny" : "ask";
    out.reason = strict
      ? "MetaScraper (strict mode) blocked a network command that would include restored personal data."
      : `This command may send ${restored} restored personal value${restored === 1 ? "" : "s"} over the network. MetaScraper needs your approval.`;
    if (strict) delete out.input;
  } else if (tool.category === "exec" && (strict || TRANSFORM_COMMAND.test(command))) {
    out.decision = "ask";
    out.reason = strict
      ? `MetaScraper (strict mode) asks before any shell command receives restored personal data (${restored} value${restored === 1 ? "" : "s"}).`
      : `This command transforms ${restored} restored personal value${restored === 1 ? "" : "s"} (encoding, slicing or scripting), which could reveal them in a form MetaScraper cannot recognise. Approve only if you expect this.`;
  }
  return out;
}

// Built-in tools have known result shapes whose path/enum fields must survive
// unchanged; for anything else (MCP, plugins, unknown tools) every string is
// scanned.
const SHAPED = new Set(["read", "write", "search", "exec", "agent"]);

async function protectOutput(ev, ctx) {
  const { tool } = ev;
  if (tool.category === "self") return null;
  const file = tool.input?.file_path || tool.input?.notebook_path;
  if (file && pathIgnored(ctx.policy, file, ctx.project)) return null;
  const all = [];
  const monitor = ctx.policy.mode === "monitor";
  let oversized = false;
  const walk = {
    trustShape: SHAPED.has(tool.category),
    oversize: (s) => {
      if (monitor) return s;
      oversized = true;
      return `[MetaScraper withheld ${(s.length / 1048576).toFixed(1)} MB of output: too large to scan]`;
    },
  };

  // Analyze every string first (engines may be async), then rewrite.
  const strings = [];
  mapStrings(tool.output, (s) => void strings.push(s), walk);
  if (!monitor && strings.some((s) => leaksSelf(ctx, s))) {
    ctx.audit({ module: "pii", surface: "tool", tool: tool.name, action: "withhold", reason: "vault-access" });
    return {
      output: mapStrings(tool.output, () => "[MetaScraper withheld this output: it contains MetaScraper vault or key material]", walk),
      notice: `MetaScraper withheld ${tool.name} output that contained its own vault or key material.`,
    };
  }
  const results = new Map();
  for (const s of strings) if (!results.has(s)) results.set(s, await ctx.analyzer.analyzeAsync(s));
  const known = knownMatcher(ctx.vault.pairs());
  let knownHits = 0;
  const output = mapStrings(
    tool.output,
    (s) => {
      const findings = (results.get(s) || []).map((f) => ({ ...f }));
      all.push(...findings);
      if (monitor) return undefined;
      let next = findings.length ? redact(ctx, s, findings) : s;
      // Personal data inside base64, hex or gzip runs: re-encoded with
      // placeholders. Runs before known-value matching, which would otherwise
      // splice tokens into an encoded block and leave the rest undecodable.
      const enc = protectEncoded(next, { scan: (t) => scan(ctx, t), redact: (t, f) => redact(ctx, t, f) });
      if (enc.findings.length) {
        all.push(...enc.findings);
        next = enc.text;
      }
      // Values already in the vault, raw or encoded, that the detector missed.
      const k = known.replace(next);
      if (k.count) {
        knownHits += k.count;
        next = k.text;
      }
      return next === s ? undefined : next;
    },
    walk,
  );
  if (!all.length && !knownHits && !oversized) return null;
  const counts = countEntities(all);
  ctx.audit({ module: "pii", surface: "tool", tool: tool.name, action: monitor ? "detect" : "redact", counts, known: knownHits || undefined });
  if (monitor) return all.length ? { notice: `MetaScraper detected ${describeCounts(counts)} in ${tool.name} output (monitor mode).` } : null;
  const what = [describeCounts(counts), knownHits ? `${knownHits} previously protected value${knownHits === 1 ? "" : "s"}` : ""].filter(Boolean).join(" and ");
  return { output, notice: what ? `MetaScraper protected ${what} in ${tool.name} output.` : `MetaScraper withheld oversized ${tool.name} output.` };
}

/** Stops credentials leaving the machine in a commit or push. */
function gitGuard(ev, ctx) {
  if (ev.tool.category !== "exec" || ctx.policy.gitGuard?.secrets === false) return null;
  const intent = gitIntent(String(ev.tool.input?.command || ""));
  if (!intent) return null;
  const cwd = intent.dir ? path.resolve(ev.cwd || ctx.project, intent.dir) : ev.cwd || ctx.project;
  const entities = ctx.policy.gitGuard?.entities || CATEGORIES.CREDENTIALS;
  const hits = [];
  const protectedHits = [];
  const known = ctx.policy.gitGuard?.protectedValues === false ? null : knownMatcher(ctx.vault.pairs());
  for (const add of outgoingAdditions(cwd, intent)) {
    let text = add.text;
    if (add.untracked) {
      try {
        const full = add.abs || path.join(cwd, add.file);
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
    // Values the agent only ever saw as placeholders, restored into files and
    // now about to be published.
    for (const k of known?.find(text) || []) {
      const line = add.untracked ? text.slice(0, k.start).split("\n").length : add.line;
      protectedHits.push({ where: `${add.file}:${line}`, entity: /^PII_(.+)_[0-9a-f]{8}$/.exec(k.token)?.[1] || "PERSONAL_DATA" });
    }
  }
  if (!hits.length && protectedHits.length) {
    const counts = countEntities(protectedHits);
    const monitor = ctx.policy.mode === "monitor";
    ctx.audit({ module: "pii", surface: "git", action: monitor ? "detect" : "ask", counts, protected: true });
    if (monitor) return { notice: `MetaScraper found ${describeCounts(counts)} that it protects in this ${intent.push ? "push" : "commit"} (monitor mode).` };
    const list = protectedHits
      .slice(0, 10)
      .map((h) => `  ${h.where}  ${ENTITY_INFO[h.entity]?.label || h.entity}`)
      .join("\n");
    return {
      decision: ctx.policy.mode === "strict" ? "deny" : "ask",
      reason: `This ${intent.push ? "push" : "commit"} would publish ${describeCounts(counts)} that MetaScraper has been keeping from Claude:\n${list}\nApprove only if these values belong in the repository.`,
    };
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
