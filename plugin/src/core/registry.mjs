// Module registry and event dispatcher.
//
// MetaScraper is a set of privacy modules behind one vendor-neutral event
// model. Adapters (Claude Code hooks today; the CLI, git hooks and other agent
// hosts) translate their native events into these shapes:
//
//   { kind: "session.start" }
//   { kind: "prompt", text, mentions: [paths] }
//   { kind: "tool.before", tool: { name, category, input, server? } }
//   { kind: "tool.after",  tool: { name, category, input, output } }
//
// tool.category is one of: read, write, search, exec, network, mcp, agent,
// self, other. A module never needs to know which agent produced the event.
//
// Modules return a partial Outcome:
//   { decision: "allow"|"ask"|"deny", reason, input, output, notice, context }
// `input`/`output` are chained (each module sees the previous rewrite),
// decisions merge with deny > ask > allow, notices and context concatenate.
import { loadPolicy } from "./policy.mjs";
import { homeDir } from "./paths.mjs";
import { Vault } from "./vault.mjs";
import { record } from "./audit.mjs";
import { createAnalyzer } from "../engine/analyzer.mjs";
import pii from "../modules/pii/index.mjs";
import media from "../modules/media/index.mjs";

export const BUILTIN_MODULES = [pii, media];

const RANK = { allow: 1, ask: 2, deny: 3 };

export function createContext({ project = process.cwd(), session, env = process.env, policy, scanBudgetMs = 0 } = {}) {
  const home = homeDir(env);
  const resolvedPolicy = policy || loadPolicy({ project, env, home });
  let vault;
  let analyzer;
  return {
    home,
    project,
    session,
    env,
    policy: resolvedPolicy,
    get vault() {
      return (vault ||= new Vault({ home, project }));
    },
    get analyzer() {
      return (analyzer ||= createAnalyzer(resolvedPolicy, { budgetMs: scanBudgetMs }));
    },
    audit(event) {
      record(home, { session, project, ...event });
    },
  };
}

export function enabledModules(ctx, modules = BUILTIN_MODULES) {
  if (ctx.policy.mode === "off") return [];
  return modules.filter((m) => ctx.policy.modules?.[m.id]?.enabled !== false);
}

export async function dispatch(event, ctx, modules = BUILTIN_MODULES) {
  const result = { decision: undefined, reasons: [], notices: [], context: [], input: undefined, output: undefined };
  let current = { ...event, tool: event.tool ? { ...event.tool } : undefined };
  for (const mod of enabledModules(ctx, modules)) {
    const handler = mod.on?.[event.kind];
    if (!handler) continue;
    const out = await handler(current, ctx);
    if (!out) continue;
    if (out.decision && (!result.decision || RANK[out.decision] > RANK[result.decision])) result.decision = out.decision;
    if (out.reason) result.reasons.push(out.reason);
    if (out.notice) result.notices.push(out.notice);
    if (out.context) result.context.push(out.context);
    // Once something is refused, later modules may add reasons (so the user
    // sees every problem at once) but no longer rewrite anything.
    if (result.decision === "deny") continue;
    if (out.input !== undefined) {
      result.input = out.input;
      current.tool.input = out.input;
    }
    if (out.output !== undefined) {
      result.output = out.output;
      current.tool.output = out.output;
    }
  }
  return result;
}
