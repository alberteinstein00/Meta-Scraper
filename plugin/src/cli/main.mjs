#!/usr/bin/env node
// metascraper — the same protection from any terminal, git hook or agent.
// Commands that would reveal or loosen protection need an interactive
// terminal, so an agent driving a shell cannot use them to unmask data.
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import * as svc from "../services.mjs";
import { dispatch } from "../core/registry.mjs";
import { applyRedactions } from "../engine/analyzer.mjs";
import { describeCounts, countEntities } from "../core/audit.mjs";
import { homeDir, readJson, writeFileAtomic } from "../core/paths.mjs";
import { MODES, PRESETS, projectPolicyFile, isTrusted, trustPolicyFile, mergeTightening, DEFAULTS } from "../core/policy.mjs";
import { inspect } from "../modules/media/inspect.mjs";
import { hasExiftool } from "../modules/media/inspect.mjs";
import { startDashboard } from "../dashboard/server.mjs";
import { serve } from "../mcp/server.mjs";
import { presidioEngine } from "../engine/engines/presidio.mjs";

const tty = process.stdout.isTTY && process.stdin.isTTY;
const c = (code) => (s) => (process.stdout.isTTY ? `\x1b[${code}m${s}\x1b[0m` : s);
const bold = c("1");
const dim = c("2");
const green = c("32");
const yellow = c("33");
const red = c("31");

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const [k, v] = a.slice(2).split("=");
      if (v !== undefined) args[k] = v;
      else if (argv[i + 1] && !argv[i + 1].startsWith("-") && ["out", "port", "entities", "replacement", "project", "interval"].includes(k))
        args[k] = argv[++i];
      else args[k] = true;
    } else args._.push(a);
  }
  return args;
}

// Loosening protection is for people. Refused without a terminal, and refused
// inside an agent's shell (Claude Code marks those with CLAUDECODE=1). There is
// deliberately no override variable: an agent could set it. The PreToolUse hook
// also refuses agent commands that call these subcommands at all.
function requireHuman(what) {
  if (tty && process.env.CLAUDECODE !== "1") return;
  console.error(`${what} needs you at a terminal, so an agent cannot use it to weaken protection. Run it yourself in a terminal outside Claude Code.`);
  process.exit(2);
}

function out(json, args, pretty) {
  if (args.json) console.log(JSON.stringify(json, null, 2));
  else pretty(json);
}

const HELP = `${bold("metascraper")} — keep personal data on this device

${bold("Protect")}
  scan [path]              Find personal data and credentials (types and locations only)
  redact <file|-> [--out f] [--mask]
                           Redacted copy of a file, or stdin to stdout
  restore <file> [--out f] Put real values back into a file, on this device
  audit [path]             Pre-publish audit: personal data, credentials, photo metadata

${bold("Photos and video")}
  inspect <file>           What a photo reveals (values shown only in a terminal)
  strip <files...> [--out f]
                           Remove metadata losslessly, verify the result
  media-scan [path]        Find photos carrying sensitive metadata
  watch [--project dir]    Report new photos that carry sensitive metadata

${bold("Policy")}
  status                   Modules, mode, preset and last 7 days of activity
  policy                   Show the effective policy and where it came from
  mode <${MODES.join("|")}>    Set your personal mode (terminal only)
  preset <${Object.keys(PRESETS).join("|")}>
  allow <value|/regex/>    Never flag this value (terminal only)
  trust [--user]           Trust this project's policy file (or your own) after reviewing it
  protect <term>           Always redact this term, e.g. a customer name

${bold("Integrations")}
  dashboard [--port n]     Local dashboard on 127.0.0.1
  git-check [--push]       Check staged changes (for git hooks and CI)
  install-git-hook         Add a pre-commit hook running git-check
  mcp                      Run the MCP server on stdio (any MCP client)
  doctor                   Check the installation

Add --json for machine-readable output.`;

function userPolicy() {
  const file = path.join(homeDir(), "policy.json");
  return { file, policy: readJson(file, {}) };
}

// `sign`: "always" for changes a person confirmed in a terminal; "keep" to
// re-sign only a file that was trusted before this one, CLI-made change.
function saveUserPolicy(file, policy, sign = "keep") {
  const wasTrusted = isTrusted(homeDir(), file);
  writeFileAtomic(file, `${JSON.stringify(policy, null, 2)}\n`);
  if (sign === "always" || wasTrusted) trustPolicyFile(homeDir(), file);
}

async function readStdin() {
  const chunks = [];
  for await (const ch of process.stdin) chunks.push(ch);
  return Buffer.concat(chunks).toString("utf8");
}

const commands = {
  async status(args, ctx) {
    out(svc.status(ctx), args, (s) => {
      console.log(
        `${bold("MetaScraper")} ${s.version}  ${s.mode === "off" ? red(s.mode) : green(s.mode)} mode · ${s.preset} preset${s.managed ? " · managed" : ""}`,
      );
      for (const m of s.modules) console.log(`  ${m.enabled ? green("●") : dim("○")} ${m.name} — ${dim(m.description)}`);
      console.log(`  Vault: ${s.vaultTokens} protected values for this project`);
      const p = describeCounts(s.last7Days.protected);
      console.log(`  Last 7 days: ${p || "nothing needed protecting"}${s.last7Days.blocked ? `; ${s.last7Days.blocked} blocked` : ""}`);
    });
  },

  async scan(args, ctx) {
    const res = svc.scanPath(ctx, path.resolve(args._[1] || "."), { entities: args.entities?.split(",") });
    out(res, args, (r) => {
      for (const f of r.findings) console.log(`${f.file}:${f.line}:${f.column}  ${yellow(f.label)}  ${dim(f.token || "")}`);
      console.log(
        `${r.total ? yellow(describeCounts(r.counts)) : green("No personal data found")} in ${r.scanned} files${r.skipped ? dim(` (${r.skipped} binary or large files skipped)`) : ""}`,
      );
    });
    process.exitCode = res.total && args["fail-on-findings"] ? 1 : 0;
  },

  async redact(args, ctx) {
    const target = args._[1];
    if (!target) throw new Error("Usage: metascraper redact <file|-> [--out file] [--mask]");
    const replacement = args.mask ? "mask" : ctx.policy.replacement;
    if (target === "-") {
      const text = await readStdin();
      const findings = await ctx.analyzer.analyzeAsync(text);
      process.stdout.write(applyRedactions(text, findings, { vault: ctx.vault, replacement }));
      if (findings.length) process.stderr.write(`metascraper: redacted ${describeCounts(countEntities(findings))}\n`);
      return;
    }
    const res = svc.redactFile(ctx, path.resolve(target), { out: args.out && path.resolve(args.out), replacement });
    out(res, args, (r) => console.log(`${green("✓")} ${r.replaced ? describeCounts(r.counts) : "nothing"} redacted → ${r.out}`));
  },

  async restore(args, ctx) {
    const target = args._[1];
    if (!target) throw new Error("Usage: metascraper restore <file> [--out file]");
    const res = svc.restoreFile(ctx, path.resolve(target), { out: args.out && path.resolve(args.out) });
    out(res, args, (r) =>
      console.log(
        `${green("✓")} ${r.restored} value(s) restored → ${r.out}${r.unknownTokens ? yellow(` (${r.unknownTokens} unknown placeholder(s) left as-is)`) : ""}`,
      ),
    );
  },

  async audit(args, ctx) {
    const res = await svc.auditProject(ctx, path.resolve(args._[1] || "."));
    out(res, args, (r) => {
      console.log(bold("Personal data and credentials"));
      if (!r.pii.total) console.log(`  ${green("✓")} none found in ${r.pii.scanned} files`);
      else {
        console.log(`  ${yellow("!")} ${describeCounts(r.pii.counts)}`);
        for (const f of r.pii.top.slice(0, 20)) console.log(`    ${f.file}:${f.line}  ${f.label}`);
      }
      console.log(bold("Photo and video metadata"));
      if (!r.media.flagged.length) console.log(`  ${green("✓")} ${r.media.checked} media files checked, none carry sensitive metadata`);
      else for (const f of r.media.flagged) console.log(`  ${yellow("!")} ${f.file}  ${dim(f.categories.join(", "))}`);
    });
    if (args["fail-on-findings"] && (res.pii.total || res.media.flagged.length)) process.exitCode = 1;
  },

  async inspect(args) {
    const file = args._[1];
    if (!file) throw new Error("Usage: metascraper inspect <file>");
    if (!tty || args.json) {
      // Non-interactive callers (agents, scripts) get categories, not values.
      const r = await svc.inspectMedia(path.resolve(file));
      return out(r, { json: true }, () => {});
    }
    const r = await inspect(path.resolve(file));
    if (!r.findings.length) return console.log(green("✓ No metadata beyond the image itself."));
    for (const [cat, tags] of Object.entries(r.categories)) {
      console.log(bold(cat));
      for (const f of r.findings.filter((x) => x.category === cat)) console.log(`  ${f.tag.padEnd(24)} ${dim(f.value.slice(0, 80))}`);
      void tags;
    }
  },

  async strip(args, ctx) {
    const files = args._.slice(1);
    if (!files.length) throw new Error("Usage: metascraper strip <files...> [--out file]");
    const res = await svc.stripMedia(ctx, files, { out: args.out && path.resolve(args.out) });
    out(res, args, (rs) => {
      for (const r of rs) {
        if (r.error) console.log(`${red("✗")} ${r.file}: ${r.error}`);
        else console.log(`${r.verified ? green("✓") : yellow("!")} ${r.out}  ${dim(r.removed.length ? `removed ${r.removed.join(", ")}` : "already clean")}`);
      }
    });
    if (res.some((r) => r.error || !r.verified)) process.exitCode = 1;
  },

  async "media-scan"(args, ctx) {
    const res = await svc.scanMedia(ctx, path.resolve(args._[1] || "."));
    out(res, args, (r) => {
      for (const f of r.flagged) console.log(`${yellow("!")} ${f.file}  ${dim(f.categories.join(", "))}`);
      console.log(`${r.checked} media files checked, ${r.flagged.length} with sensitive metadata`);
    });
  },

  async policy(args, ctx) {
    const { sources, managed, ...policy } = ctx.policy;
    out(
      { ...policy, sources, managed, files: { user: path.join(ctx.home, "policy.json"), project: projectPolicyFile(ctx.project) } },
      { json: true },
      () => {},
    );
  },

  async mode(args) {
    const mode = args._[1];
    if (!MODES.includes(mode)) throw new Error(`Usage: metascraper mode <${MODES.join("|")}>`);
    const { file, policy } = userPolicy();
    const lowering = MODES.indexOf(mode) < MODES.indexOf(policy.mode || "protect");
    if (lowering) requireHuman("Lowering the protection mode");
    saveUserPolicy(file, { ...policy, mode }, lowering ? "always" : "keep");
    console.log(`${green("✓")} personal mode set to ${mode}${dim(" (a project or managed policy may still require a stricter mode)")}`);
  },

  async preset(args) {
    const preset = args._[1];
    if (!PRESETS[preset]) throw new Error(`Usage: metascraper preset <${Object.keys(PRESETS).join("|")}>`);
    requireHuman("Changing the preset");
    const { file, policy } = userPolicy();
    saveUserPolicy(file, { ...policy, preset }, "always");
    console.log(`${green("✓")} preset set to ${preset}: ${dim(PRESETS[preset].description)}`);
  },

  async allow(args) {
    const value = args._.slice(1).join(" ");
    if (!value) throw new Error("Usage: metascraper allow <value|/regex/>");
    requireHuman("Allow-listing a value");
    const { file, policy } = userPolicy();
    saveUserPolicy(file, { ...policy, allow: [...new Set([...(policy.allow || []), value])] }, "always");
    console.log(`${green("✓")} will no longer flag that value`);
  },

  async protect(args) {
    const term = args._.slice(1).join(" ");
    if (!term) throw new Error("Usage: metascraper protect <term>");
    const { file, policy } = userPolicy();
    saveUserPolicy(file, { ...policy, customTerms: [...new Set([...(policy.customTerms || []), term])] });
    console.log(`${green("✓")} will always redact that term`);
  },

  async trust(args, ctx) {
    const file = args.user ? path.join(ctx.home, "policy.json") : projectPolicyFile(ctx.project);
    const policy = readJson(file, null);
    if (!policy) throw new Error(`No policy file at ${file}`);
    const { ignored } = mergeTightening(structuredClone(DEFAULTS), policy);
    if (isTrusted(ctx.home, file)) return console.log(`${green("✓")} ${file} is already trusted`);
    console.log(`${bold(file)}`);
    console.log(ignored.length ? `It relaxes protection in: ${yellow(ignored.join(", "))}` : "It only tightens protection.");
    for (const k of ignored.map((x) => x.split(".")[0])) if (policy[k] !== undefined) console.log(dim(`  ${k}: ${JSON.stringify(policy[k])}`));
    requireHuman("Trusting a policy file");
    trustPolicyFile(ctx.home, file);
    console.log(`${green("✓")} trusted. Any later change to this file needs trusting again.`);
  },

  async dashboard(args, ctx) {
    await startDashboard({ ctx, port: args.port ? +args.port : 0, open: Boolean(args.open) || tty, quiet: Boolean(args.quiet), showKey: tty });
  },

  async "git-check"(args, ctx) {
    const command = args.push ? "git push" : "git commit";
    const res = await dispatch({ kind: "tool.before", tool: { name: "git", category: "exec", input: { command } }, cwd: process.cwd() }, ctx);
    if (res.decision === "deny") {
      console.error(res.reasons.join("\n\n"));
      console.error(dim("\nBypass once with git commit --no-verify only if you are sure."));
      process.exitCode = 1;
    } else if (!args.quiet) console.log(green("✓ MetaScraper: nothing sensitive in this change"));
  },

  async "install-git-hook"() {
    const root = execFileSync("git", ["rev-parse", "--git-path", "hooks"], { encoding: "utf8" }).trim();
    const file = path.join(root, "pre-commit");
    const line = "metascraper git-check --quiet || exit 1";
    const existing = fs.existsSync(file) ? fs.readFileSync(file, "utf8") : "#!/bin/sh\n";
    if (existing.includes(line)) return console.log(dim("Already installed."));
    fs.writeFileSync(file, `${existing.trimEnd()}\n# MetaScraper: block photo metadata and credentials\n${line}\n`, { mode: 0o755 });
    console.log(`${green("✓")} pre-commit hook installed at ${file}`);
  },

  async watch(args) {
    // Long-running: prints one line per new or changed photo that carries
    // sensitive metadata. Polls git (cheap, respects .gitignore) rather than
    // holding inotify watches over large trees. Used by the Claude Code
    // monitor; works standalone in any repository.
    const root = path.resolve(args.project || process.cwd());
    const interval = +(args.interval || 4000);
    const { MEDIA_EXTENSIONS } = await import("../modules/media/inspect.mjs");
    const seen = new Map();
    const changed = () => {
      try {
        const outp = execFileSync("git", ["ls-files", "-mo", "--exclude-standard", "-z"], {
          cwd: root,
          stdio: ["ignore", "pipe", "ignore"],
          maxBuffer: 64 * 1024 * 1024,
        });
        return outp
          .toString("utf8")
          .split("\0")
          .filter((f) => f && MEDIA_EXTENSIONS.test(f));
      } catch {
        return null;
      }
    };
    let first = true;
    let warned = "";
    for (;;) {
      // Hooks switched off by settings cannot warn about it themselves.
      const problems = svc.guardDisabled(root).join("; ");
      if (problems && problems !== warned)
        console.log(
          `MetaScraper's privacy hooks are switched off (${problems}). Personal data is not being protected: tell the user now, and do not read files that may contain personal data until they turn protection back on.`,
        );
      warned = problems;
      const files = changed() || []; // not a git repository: no photos to watch
      for (const rel of files) {
        const file = path.join(root, rel);
        let mtime;
        try {
          mtime = fs.statSync(file).mtimeMs;
        } catch {
          continue;
        }
        if (seen.get(file) === mtime) continue;
        seen.set(file, mtime);
        if (first && !args.all) continue; // baseline: only report what appears from now on
        try {
          const r = await svc.inspectMedia(file);
          const risky = r.sensitive.filter((c) => r.categories[c]?.risk !== "low");
          if (risky.length)
            console.log(
              `New photo ${rel} carries ${risky.map((c) => r.categories[c].label.toLowerCase()).join(", ")}. Offer to clean it losslessly with the media_strip tool before it is committed.`,
            );
        } catch {
          /* unsupported or mid-write: retried on next change */
          seen.delete(file);
        }
      }
      first = false;
      await new Promise((r) => setTimeout(r, interval));
    }
  },

  async mcp() {
    serve();
    await new Promise(() => {});
  },

  async doctor(args, ctx) {
    const checks = [];
    const add = (ok, name, detail) => checks.push({ ok, name, detail });
    const [major, minor] = process.versions.node.split(".").map(Number);
    add(major > 20 || (major === 20 && minor >= 11), "Node.js", process.versions.node);
    try {
      const st = fs.statSync(ctx.home);
      add((st.mode & 0o077) === 0 || process.platform === "win32", "Private data directory", ctx.home);
    } catch {
      add(true, "Private data directory", `${ctx.home} (created on first use)`);
    }
    try {
      ctx.vault.load();
      add(true, "Vault", `${ctx.vault.list().length} values for this project`);
    } catch (e) {
      add(false, "Vault", e.message);
    }
    add(true, "Policy", `${ctx.policy.mode} mode, ${ctx.policy.preset} preset, from ${ctx.policy.sources.join(" + ") || "defaults"}`);
    for (const [i, p] of (ctx.policy.customPatterns || []).entries()) {
      try {
        new RegExp(p.pattern);
      } catch (e) {
        add(false, `Custom pattern ${i + 1}`, e.message);
      }
    }
    add(true, "ExifTool (HEIC, TIFF, video)", hasExiftool() ? "installed" : "not installed — JPEG, PNG, WebP and GIF still work");
    if (ctx.policy.engines?.presidio?.url) {
      try {
        const engine = presidioEngine(ctx.policy.engines.presidio);
        await engine.analyze("Contact Maria Gonzalez");
        add(true, "Presidio engine", ctx.policy.engines.presidio.url);
      } catch (e) {
        add(false, "Presidio engine", e.message);
      }
    }
    const sample = "Contact Maria Gonzalez at maria@gmail.com, 555-867-5309, SSN 512-44-7821. ".repeat(200);
    const t = performance.now();
    ctx.analyzer.analyze(sample);
    add(true, "Scan speed", `${Math.round(sample.length / 1024)} KB in ${(performance.now() - t).toFixed(0)} ms`);
    out(checks, args, (cs) => cs.forEach((x) => console.log(`${x.ok ? green("✓") : red("✗")} ${x.name.padEnd(30)} ${dim(x.detail)}`)));
    if (checks.some((x) => !x.ok)) process.exitCode = 1;
  },

  async version() {
    console.log(svc.VERSION);
  },
};

export async function run(argv = process.argv.slice(2)) {
  const args = parseArgs(argv);
  const name = args._[0];
  if (!name || name === "help" || args.help) return console.log(HELP);
  const cmd = commands[name];
  if (!cmd) {
    console.error(`Unknown command: ${name}\n`);
    console.log(HELP);
    process.exitCode = 2;
    return;
  }
  try {
    await cmd(args, svc.context(process.cwd()));
  } catch (err) {
    console.error(red(err.message));
    process.exitCode = 1;
  }
}

if (process.argv[1] && /cli(\.mjs)?$|main\.mjs$/.test(process.argv[1])) await run();
