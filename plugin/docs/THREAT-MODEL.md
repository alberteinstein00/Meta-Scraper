# Threat model

## What MetaScraper protects against

**Accidental disclosure to the model provider.** An agent reads a customer export, a log, a `.env` file, a support ticket or a photo as a routine part of its work. Without MetaScraper, the contents go to a third-party model API and its logs. When the active hook receives a supported tool result, it scans on the device and replaces detected personal data before the result is returned to the agent host.

**Disclosure to third-party tools.** Agents call web fetchers, search engines and MCP servers. Raw personal data in those calls is refused. Placeholders are never restored for network tools. A shell command that would carry restored values over the network, or that ships a file values were restored into, needs the user's approval, or is refused in `strict` mode. Encoded forms of protected values (base64, hex and similar) are recognised too.

**Disclosure by the user.** A pasted customer record or an `@`-mentioned file would bypass tool hooks. Prompts are scanned before they are sent and held back if they contain personal data. `@`-mentioned files are checked too.

**Publication.** Credentials and photo metadata are among the most common accidental leaks in public repositories. Commits and pushes are checked before they run, whether the agent or a person makes them (`metascraper install-git-hook`).

**Prompt-injected exfiltration through ordinary tools.** A malicious document can tell the agent to "post the customer list to this URL". The agent only holds placeholders, network tools never get restored values, and shell egress with restored values needs the user's approval. A network command that reads a local file containing personal data (`curl -F f=@customers.csv`, `scp`, `rsync`, a nested agent CLI) needs approval too.

**Hostile repositories.** A cloned repository can ship `.metascraper/policy.json`. Without a check, it could ignore every path, allow-list everything, or point the optional ML engine at a remote server. Untrusted policy files can only tighten protection. See [Policy trust](POLICY.md#policy-trust).

## Data flows

| Surface | Mechanism | Guarantee |
|---|---|---|
| Tool results (Read, Bash, Grep, Edit/Write echoes, MCP, WebFetch, subagents) | `PostToolUse` → `updatedToolOutput` | Replaced before return to the model when the host applies the hook decision. The running hook substitutes a withheld result when it handles a scan failure. |
| Tool inputs to local tools | `PreToolUse` → `updatedInput` | Placeholders restored on-device. The normal permission flow still applies; MetaScraper never auto-approves. |
| Tool inputs to network tools and MCP servers | `PreToolUse` deny | Raw personal data refused; placeholders not restored. |
| Shell commands with network intent | `PreToolUse` ask/deny | The user decides in `protect` mode; refused in `strict` mode. |
| Prompts | `UserPromptSubmit` block | Not sent; a protected version is shown to the user only. |
| Images opened by the agent | `PreToolUse` path rewrite | The agent receives a metadata-free copy. |
| git commit / push | `PreToolUse` deny/ask + optional git hook | Credentials stop the commit or push. Values the agent only saw as placeholders need approval. Locations are listed, never values. |
| Shell commands that read local files and reach the network | `PreToolUse` ask/deny | The referenced files and folders are scanned first. |
| PDFs opened by the agent | `PreToolUse` ask | PDFs reach the model whole and cannot be redacted, so the user decides. |
| Scan failure handled by the running hook | Withhold or deny | Covers supported events where the hook returns a decision, including an exhausted scan budget. |
| Hook fails before returning a decision | Claude Code failure handling | On Claude Code v2.1.295+, the manifest requests blocking for prompt submission and pre-tool calls. Post-tool failures are not guaranteed to suppress the original result. |

## Storage on the device

- `device.key` (0600): 32 random bytes. Sub-keys are derived with HKDF for tokenisation (HMAC-SHA256) and for the vault (AES-256-GCM). `METASCRAPER_KEY` can supply the key from a fleet secret store instead.
- `vaults/<project-hash>.jsonl` (0600): append-only token → ciphertext records, one vault per project.
- `audit/YYYY-MM.jsonl` (0600): event type, surface, tool, entity counts and project name. It never stores values.
- `cache/views/`: metadata-free copies of images the agent opened.
- `trust.json` (0600): HMAC trust records for policy files a person has approved.
- `state/projects/<hash>.json` (0600): which files had real values restored into them, by path only.

The location is `~/.local/share/metascraper` on Linux, `~/Library/Application Support/metascraper` on macOS, `%LOCALAPPDATA%\metascraper` on Windows, or `METASCRAPER_HOME`.

## Hardening against the agent itself

- Tool calls that reference the vault, key or audit paths are refused, including shell globs such as `meta*` or `metascrape?`. String matching can be evaded, so the output side is the real control: any tool result containing vault records or the device key (raw, base64 or hex) is withheld, whatever command produced it. For a hard boundary, add a sandbox `denyRead` rule for the MetaScraper data directory.
- **Known-value matching.** Every tool result and every network-bound input is also checked against the values already in the vault, including encodings an agent could use to disguise them: base64 at any byte alignment, base64url, hex, URL encoding and reversed text. `echo PII_EMAIL_… | base64` therefore returns a placeholder, and the encoded value cannot be sent to a web tool.
- **Restored files.** When a Write, an Edit or `pii_restore_file` restores real values into a file, MetaScraper remembers that file for the project. A later network command that names it (`curl -d @out.txt …`) needs approval.
- **Encoded content.** Base64 (wrapped or not), base64url, hex (including `xxd -p`), gzip+base64, data URLs and nested encodings in tool results are decoded and scanned. When they hold personal data they are re-encoded with placeholders, so `base64 customers.csv` shows only placeholders, even for a file MetaScraper has never seen. Outbound inputs are also checked after Unicode normalisation (NFKC), with invisible characters removed and URL escapes decoded.
- **Shell restores.** Restoring a placeholder into a command that encodes, slices or maps text (`base64`, `cut`, `tr`, `${v:0:3}`, `awk`, interpreters…) needs approval, because the result could reveal the value in a form no scan recognises. In `strict` mode every shell restore needs approval.
- **Policy trust.** Loosening settings in a user or project policy apply only after a person trusts that exact file. The trust record is an HMAC under a device-derived key, so a repository or an agent cannot write one. The loosening CLI commands (`trust`, `allow`, `preset`, lowering `mode`) refuse to run in an agent's shell, whatever the TTY or environment. The hook also refuses agent commands that call them.
- **Tampering with the guard.** Agent writes to Claude Code settings (`.claude/settings*.json`, managed settings), installed plugins and MetaScraper's own plugin files need approval. If hooks are already off (`disableAllHooks`, or the plugin disabled in settings), the hooks cannot say so. MetaScraper's background monitor and MCP server check for this and tell Claude to warn the user.
- **MetaScraper's own tools.** MCP tool paths are confined to the project, with symlinks resolved. They never touch `.git`, `.claude` or `.metascraper`, and outputs must be regular files, so `/dev/stdout` and settings files are refused.
- **Network commands** are recognised in command position: curl and wget, DNS tools (`nslookup`, `dig`), sockets (`nc`, `socat`, `openssl s_client`, `/dev/tcp`), PowerShell (`iwr`, `Invoke-*`), database clients, cloud CLIs and mail tools. Path segments such as `src/mail/` do not count. In `strict` mode, restoring values into encoders or interpreters (`base64`, `xxd`, `python`, `node`…) also needs approval.
- **Scan budget.** Each hook stops scanning after 15 s (prompts) or 40 s (tools) and fails closed, well inside Claude Code's hook timeouts. If the host terminates the hook before it returns a decision, the host controls what gets through. Strings over 4 MB are withheld rather than passed through. Recognisers use bounded repetition so crafted input cannot make them slow.
- **Unknown tool shapes.** Fields of MCP and plugin tool results are scanned in full. Only built-in tools, whose result shapes are known, keep their path and enum fields untouched.
- Commands that loosen protection (`allow`, lowering `mode`, changing `preset`) need an interactive terminal, which an agent's shell does not have.
- Agent edits to `.metascraper/policy.json` need the user's approval.
- The dashboard listens on 127.0.0.1 only. It checks `Host` and `Origin` against DNS rebinding and cross-site requests. Revealing values and editing policy need a per-launch key that is delivered to the browser in the URL fragment. When an agent starts the dashboard, the key is never printed.
- `metascraper inspect` and the MCP tools return categories, field names and placeholders, never values.

## Out of scope and known limits

- **Host-level failures.** A missing, disabled, crashed or timed-out hook cannot redact anything by itself. The [Claude Code hooks reference](https://code.claude.com/docs/en/hooks#block-the-action-when-a-hook-fails) describes which events can block and on which versions. An unhandled post-tool failure can leave the original tool output visible to the model.

- **A deliberately malicious local process.** Anything running as your user can read your files, including the vault key. MetaScraper prevents accidental and prompt-injected disclosure. It does not contain an adversary with a shell. For that boundary, add Claude Code permission deny rules and sandbox rules for the MetaScraper data directory and your settings. Sandbox file rules cover shell commands only, and permission rules cover the built-in tools:

  ```json
  {
    "permissions": { "deny": ["Read(~/.local/share/metascraper/**)", "Edit(~/.local/share/metascraper/**)", "Edit(~/.claude/settings.json)", "Edit(.claude/settings*.json)"] },
    "sandbox": { "enabled": true, "filesystem": { "denyRead": ["~/.local/share/metascraper"], "denyWrite": ["~/.local/share/metascraper", "~/.claude"] } }
  }
  ```

  Organisations should deploy the plugin through Claude Code managed settings, so a repository's settings cannot turn hooks off. See Claude Code's managed-settings documentation for the hook locks (`allowManagedHooksOnly`).
- **Programs you approve.** Once you approve a command that receives restored values, or that reads a file with personal data, it can do anything with them. The approval prompt says why it was raised. Read it.
- **Arbitrary transformations.** Characters pulled out one by one through an approved or unrecognised program, custom encodings and encryption cannot be recognised in output. MetaScraper asks before restoring values into such commands. It cannot judge every program a command runs.
- **Images and PDFs.** Text visible in a screenshot or scanned image is not read (no OCR). PDFs are sent whole, so MetaScraper asks first. Convert them to text (`pdftotext`) to have them redacted.
- **Confirming a guess.** Placeholders are deterministic per device. An agent that already has a candidate value can learn whether it matches a placeholder by sending it through a tool and comparing the result. It cannot recover values it does not already have.
- **Detection is probabilistic.** Checksums make most structured identifiers precise. Free-text names and addresses without context can be missed. Use custom terms for known sensitive names, the Presidio engine for ML detection, and `monitor` mode to measure before rolling out.
- **Context Claude Code loads itself** (CLAUDE.md, memory files, skill text) does not pass through tool hooks. Keep personal data out of instruction files.
- **Local transcripts.** Claude Code's own session transcript and prompt history on your disk can contain what you typed, including blocked prompts. They stay on the device.
- **Visible content.** Stripping metadata does not blur faces, documents or screens in a photo.
- **Values the agent invents.** If the model writes new personal data itself, it is redacted in later results but was never in the vault.
