// Claude Code adapter: one entry point for every hook event. Translates the
// host's hook JSON into MetaScraper's neutral events and the dispatcher's
// outcome back into hook output. Other hosts get their own small adapter; the
// modules never change.
//
// Failure policy: privacy fails closed. If scanning a tool result throws, the
// result is withheld (in protect/strict) rather than passed through unscanned.
import fs from "node:fs";
import path from "node:path";
import { createContext, dispatch, enabledModules } from "../core/registry.mjs";
import { mapStrings } from "../core/walk.mjs";
import { ensureDir } from "../core/paths.mjs";

const SELF = /^mcp__plugin_metascraper_/;

export function categorize(name, policy) {
  if (SELF.test(name)) return "self";
  if (name.startsWith("mcp__")) {
    const server = name.split("__")[1];
    return policy?.egress?.trustedMcp?.includes(server) ? "other" : "mcp";
  }
  switch (name) {
    case "Read":
    case "NotebookRead":
      return "read";
    case "Write":
    case "Edit":
    case "MultiEdit":
    case "NotebookEdit":
      return "write";
    case "Grep":
    case "Glob":
    case "LS":
      return "search";
    case "Bash":
    case "BashOutput":
    case "PowerShell":
      return "exec";
    case "WebFetch":
    case "WebSearch":
      return "network";
    case "Task":
    case "Agent":
      return "agent";
    default:
      return "other";
  }
}

const WITHHELD = "[MetaScraper withheld this output because it could not be scanned for personal data. Run `metascraper doctor` in a terminal.]";

function logError(home, err) {
  try {
    const dir = ensureDir(path.join(home, "logs"));
    fs.appendFileSync(path.join(dir, "errors.log"), `${new Date().toISOString()} ${err?.stack || err}\n`, { mode: 0o600 });
  } catch {
    /* ignore */
  }
}

function joinNotices(notices) {
  return notices.length ? notices.join("\n") : undefined;
}

export async function handle(input, env = process.env) {
  const project = env.CLAUDE_PROJECT_DIR || input.cwd || process.cwd();
  // Stay well inside the hook timeouts (25 s prompt, 60 s tools) so a slow scan
  // fails closed here rather than timing out, which Claude Code treats as allow.
  const scanBudgetMs = Number(env.METASCRAPER_SCAN_BUDGET_MS) || (input.hook_event_name === "UserPromptSubmit" ? 15000 : 40000);
  const ctx = createContext({ project, session: input.session_id, env, scanBudgetMs });
  const event = input.hook_event_name;
  const strictness = ctx.policy.mode;
  if (!enabledModules(ctx).length) return {};

  try {
    if (event === "SessionStart") {
      const res = await dispatch({ kind: "session.start" }, ctx);
      // Share mode and preset with the CLI the agent runs through Bash.
      if (env.CLAUDE_ENV_FILE) {
        try {
          fs.appendFileSync(env.CLAUDE_ENV_FILE, `export METASCRAPER_MODE=${ctx.policy.mode}\nexport METASCRAPER_PRESET=${ctx.policy.preset}\n`);
        } catch {
          /* optional */
        }
      }
      const names = enabledModules(ctx)
        .map((m) => m.name)
        .join(" + ");
      return {
        systemMessage: `MetaScraper is protecting this session: ${names} (${ctx.policy.mode} mode, ${ctx.policy.preset} preset).`,
        hookSpecificOutput: { hookEventName: "SessionStart", additionalContext: res.context.join("\n\n") },
      };
    }

    if (event === "UserPromptSubmit") {
      const res = await dispatch({ kind: "prompt", text: input.prompt || "" }, ctx);
      if (res.decision === "deny") {
        return { decision: "block", reason: res.reasons.join("\n\n"), hookSpecificOutput: { hookEventName: "UserPromptSubmit", suppressOriginalPrompt: true } };
      }
      return res.notices.length ? { systemMessage: joinNotices(res.notices) } : {};
    }

    if (event === "PreToolUse") {
      const tool = { name: input.tool_name, category: categorize(input.tool_name, ctx.policy), input: input.tool_input, server: input.mcp_server };
      const res = await dispatch({ kind: "tool.before", tool, cwd: input.cwd }, ctx);
      const out = {};
      const specific = { hookEventName: "PreToolUse" };
      if (res.decision === "deny" || res.decision === "ask") {
        specific.permissionDecision = res.decision;
        specific.permissionDecisionReason = res.reasons.join("\n\n");
      }
      if (res.input !== undefined && res.decision !== "deny") specific.updatedInput = res.input;
      if (Object.keys(specific).length > 1) out.hookSpecificOutput = specific;
      if (res.notices.length) out.systemMessage = joinNotices(res.notices);
      return out;
    }

    if (event === "PostToolUse") {
      const tool = { name: input.tool_name, category: categorize(input.tool_name, ctx.policy), input: input.tool_input, output: input.tool_response };
      const res = await dispatch({ kind: "tool.after", tool, cwd: input.cwd }, ctx);
      const out = {};
      if (res.output !== undefined) out.hookSpecificOutput = { hookEventName: "PostToolUse", updatedToolOutput: res.output };
      if (res.notices.length) out.systemMessage = joinNotices(res.notices);
      return out;
    }
  } catch (err) {
    logError(ctx.home, err);
    if (strictness === "monitor") return { systemMessage: `MetaScraper error (monitor mode, nothing blocked): ${err.message}` };
    if (event === "PostToolUse") {
      return {
        systemMessage: "MetaScraper could not scan a tool result and withheld it.",
        hookSpecificOutput: { hookEventName: "PostToolUse", updatedToolOutput: mapStrings(input.tool_response, () => WITHHELD, { oversize: () => WITHHELD }) },
      };
    }
    if (event === "UserPromptSubmit") {
      return {
        decision: "block",
        reason: `MetaScraper could not scan this prompt (${err.message}), so it was not sent. Run \`metascraper doctor\`, or switch to monitor mode to bypass.`,
        hookSpecificOutput: { hookEventName: "UserPromptSubmit", suppressOriginalPrompt: true },
      };
    }
    if (event === "PreToolUse") {
      const category = categorize(input.tool_name, ctx.policy);
      if (strictness === "strict" || category === "network" || category === "mcp") {
        return {
          hookSpecificOutput: {
            hookEventName: "PreToolUse",
            permissionDecision: "deny",
            permissionDecisionReason: `MetaScraper could not check this call for personal data (${err.message}).`,
          },
        };
      }
    }
    return { systemMessage: `MetaScraper error: ${err.message}` };
  }
  return {};
}

async function readStdin() {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks).toString("utf8");
}

export async function main() {
  let input;
  try {
    input = JSON.parse(await readStdin());
  } catch {
    process.stdout.write("{}");
    return;
  }
  const out = await handle(input);
  process.stdout.write(JSON.stringify(out));
}
