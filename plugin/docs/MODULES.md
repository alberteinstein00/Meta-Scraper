# Writing a module

MetaScraper is a module host. The core gives every module the same:

- **Policy** (`ctx.policy`): the merged, layered configuration.
- **Analyzer** (`ctx.analyzer.analyze(text)` / `analyzeAsync`): the PII engine, including custom terms and patterns and any local engines.
- **Vault** (`ctx.vault.tokenFor(entity, value)`, `ctx.vault.restore(text)`): reversible, encrypted, per project.
- **Audit** (`ctx.audit({ module, surface, action, counts })`): never pass values.

Hosts are adapters that translate their native hooks into neutral events. Modules never see host-specific JSON.

## Events

| Event | Shape | Return |
|---|---|---|
| `session.start` | `{ kind }` | `{ context }`: text added to the agent's context |
| `prompt` | `{ kind, text }` | `{ decision: "deny", reason }` to hold the prompt back, or `{ notice }` |
| `tool.before` | `{ kind, tool: { name, category, input, server? }, cwd }` | `{ input }` to rewrite, `{ decision: "ask" \| "deny", reason }`, `{ notice }` |
| `tool.after` | `{ kind, tool: { name, category, input, output }, cwd }` | `{ output }` to rewrite (keep the shape: use `mapStrings`), `{ notice }` |

`tool.category` is one of `read`, `write`, `search`, `exec`, `network`, `mcp`, `agent`, `self` or `other`, so a module can reason about intent without knowing tool names.

Modules run in order. Rewrites chain, so each module sees the previous module's output. Decisions merge as `deny` > `ask` > `allow`. After a `deny`, later modules can add reasons but no longer rewrite anything.

## Example: a module that keeps internal hostnames out of the model

```js
// src/modules/hosts/index.mjs
import { mapStrings } from "../../core/walk.mjs";

const INTERNAL = /\b[a-z0-9-]+\.(?:corp|internal|lan)\b/gi;

export default {
  id: "hosts",
  name: "Internal host guard",
  description: "Replaces internal hostnames with placeholders.",
  on: {
    "tool.after"(ev, ctx) {
      let n = 0;
      const output = mapStrings(ev.tool.output, (s) =>
        s.replace(INTERNAL, (h) => (n++, ctx.vault.tokenFor("HOSTNAME", h))),
      );
      if (!n) return null;
      ctx.audit({ module: "hosts", surface: "tool", tool: ev.tool.name, action: "redact", counts: { HOSTNAME: n } });
      return { output, notice: `Protected ${n} internal hostname(s).` };
    },
  },
};
```

Register it in `src/core/registry.mjs` (`BUILTIN_MODULES`), give it a policy switch (`modules.hosts.enabled`), add tests next to the others, and run `npm run check`. Restoring its placeholders on writes works automatically, because the PII module restores any vault token.

## Adding a host

An adapter maps the host's hook payloads to the events above and maps the outcome back. `src/adapters/claude-code.mjs` is the reference implementation, at about 150 lines. Any host with pre-tool and post-tool interception and output rewriting can get the full protection. Hosts with fewer hook points can still use the CLI (`metascraper redact -`, `git-check`) and the MCP server (`metascraper mcp`).

## Ideas on the roadmap

- **Documents**: metadata in PDFs and Office files (author, revision history, comments).
- **Screenshots**: on-device OCR to redact personal data in pixels before an image reaches the model.
- **Datasets**: column-aware CSV and Parquet anonymisation with consistent pseudonyms and format-preserving fakes.
- **Clipboard and terminal**: redact what is pasted into or copied out of agent sessions.
- **More hosts**: adapters for other agent CLIs and IDEs with hook APIs.
