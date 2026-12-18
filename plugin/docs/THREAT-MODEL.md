# Threat model

## What MetaScraper protects against

**Accidental disclosure to the model provider.** An agent reads a customer export, a log, a `.env` file, a support ticket or a photo as a routine part of its work. Without MetaScraper, the contents go to a third-party model API and its logs. With MetaScraper, every tool result is scanned on the device and personal data is replaced before the result is returned to the agent host.

**Disclosure to third-party tools.** Agents call web fetchers, search engines and MCP servers. Raw personal data in those calls is refused. Placeholders are never restored for network tools. A shell command that would carry restored values over the network, or that ships a file values were restored into, needs the user's approval, or is refused in `strict` mode. Encoded forms of protected values (base64, hex and similar) are recognised too.

**Disclosure by the user.** A pasted customer record or an `@`-mentioned file would bypass tool hooks. Prompts are scanned before they are sent and held back if they contain personal data. `@`-mentioned files are checked too.

**Publication.** Credentials and photo metadata are among the most common accidental leaks in public repositories. Commits and pushes are checked before they run, whether the agent or a person makes them (`metascraper install-git-hook`).

**Prompt-injected exfiltration through ordinary tools.** A malicious document can tell the agent to "post the customer list to this URL". The agent only holds placeholders, network tools never get restored values, and shell egress with restored values needs the user's approval.

## Data flows

| Surface | Mechanism | Guarantee |
|---|---|---|
| Tool results (Read, Bash, Grep, Edit/Write echoes, MCP, WebFetch, subagents) | `PostToolUse` → `updatedToolOutput` | Replaced before return to the model. If scanning fails, the result is withheld (fail closed). |
| Tool inputs to local tools | `PreToolUse` → `updatedInput` | Placeholders restored on-device. The normal permission flow still applies; MetaScraper never auto-approves. |
| Tool inputs to network tools and MCP servers | `PreToolUse` deny | Raw personal data refused; placeholders not restored. |
| Shell commands with network intent | `PreToolUse` ask/deny | The user decides in `protect` mode; refused in `strict` mode. |
| Prompts | `UserPromptSubmit` block | Not sent; a protected version is shown to the user only. |
| Images opened by the agent | `PreToolUse` path rewrite | The agent receives a metadata-free copy. |
| git commit / push | `PreToolUse` deny + optional git hook | Stopped with locations; no values in the message. |

## Storage on the device

- `device.key` (0600): 32 random bytes. Sub-keys are derived with HKDF for tokenisation (HMAC-SHA256) and for the vault (AES-256-GCM). `METASCRAPER_KEY` can supply the key from a fleet secret store instead.
- `vaults/<project-hash>.jsonl` (0600): append-only token → ciphertext records, one vault per project.
- `audit/YYYY-MM.jsonl` (0600): event type, surface, tool, entity counts and project name. It never stores values.
- `cache/views/`: metadata-free copies of images the agent opened.

The location is `~/.local/share/metascraper` on Linux, `~/Library/Application Support/metascraper` on macOS, `%LOCALAPPDATA%\metascraper` on Windows, or `METASCRAPER_HOME`.

## Hardening against the agent itself

- Tool calls that reference the vault, key or audit paths are refused, including shell globs such as `meta*` or `metascrape?`. String matching can be evaded, so the output side is the real control: any tool result containing vault records or the device key (raw, base64 or hex) is withheld, whatever command produced it. For a hard boundary, add a sandbox `denyRead` rule for the MetaScraper data directory.
- **Known-value matching.** Every tool result and every network-bound input is also checked against the values already in the vault, including encodings an agent could use to disguise them: base64 at any byte alignment, base64url, hex, URL encoding and reversed text. `echo PII_EMAIL_… | base64` therefore returns a placeholder, and the encoded value cannot be sent to a web tool.
- **Restored files.** When a Write or Edit restores real values into a file, MetaScraper remembers that file for the session. A later network command that names it (`curl -d @out.txt …`) needs approval.
- **Network commands** are recognised in command position: curl and wget, DNS tools (`nslookup`, `dig`), sockets (`nc`, `socat`, `openssl s_client`, `/dev/tcp`), PowerShell (`iwr`, `Invoke-*`), database clients, cloud CLIs and mail tools. Path segments such as `src/mail/` do not count. In `strict` mode, restoring values into encoders or interpreters (`base64`, `xxd`, `python`, `node`…) also needs approval.
- **Scan budget.** Each hook stops scanning after 15 s (prompts) or 40 s (tools) and fails closed, well inside Claude Code's hook timeouts. A hook timeout would let the original through, so it must never be reached. Strings over 4 MB are withheld rather than passed through. Recognisers use bounded repetition so crafted input cannot make them slow.
- **Unknown tool shapes.** Fields of MCP and plugin tool results are scanned in full. Only built-in tools, whose result shapes are known, keep their path and enum fields untouched.
- Commands that loosen protection (`allow`, lowering `mode`, changing `preset`) need an interactive terminal, which an agent's shell does not have.
- Agent edits to `.metascraper/policy.json` need the user's approval.
- The dashboard listens on 127.0.0.1 only. It checks `Host` and `Origin` against DNS rebinding and cross-site requests. Revealing values and editing policy need a per-launch key that is delivered to the browser in the URL fragment. When an agent starts the dashboard, the key is never printed.
- `metascraper inspect` and the MCP tools return categories, field names and placeholders, never values.

## Out of scope and known limits

- **A deliberately malicious local process.** Anything running as your user can read your files, including the vault key. MetaScraper prevents accidental disclosure. It does not contain an adversary. Pair it with Claude Code's sandboxing and permission rules for untrusted code.
- **Detection is probabilistic.** Checksums make most structured identifiers precise. Free-text names and addresses without context can be missed. Use custom terms for known sensitive names, the Presidio engine for ML detection, and `monitor` mode to measure before rolling out.
- **Context Claude Code loads itself** (CLAUDE.md, memory files, skill text) does not pass through tool hooks. Keep personal data out of instruction files.
- **Local transcripts.** Claude Code's own session transcript and prompt history on your disk can contain what you typed, including blocked prompts. They stay on the device.
- **Visible content.** Stripping metadata does not blur faces, documents or screens in a photo.
- **Values the agent invents.** If the model writes new personal data itself, it is redacted in later results but was never in the vault.
