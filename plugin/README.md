# MetaScraper Privacy

**Reduce accidental disclosure to the model.** MetaScraper is an on-device privacy layer for AI coding agents. Detected names, emails, government IDs, card numbers and credentials are replaced with placeholders before the agent sees them, and restored only on your machine when the agent acts. Photos lose their GPS position, owner names and device serial numbers before they are viewed or committed.

It ships as a Claude Code plugin. The core runs on a vendor-neutral event model, so the same modules also work through the `metascraper` CLI, git hooks and any MCP client.

```
 you / files / tools                     MetaScraper (on this device)                         model provider
 ─────────────────────                   ─────────────────────────────────                    ──────────────
 "email maria@gmail.com"  ── prompt ──▶  held back, protected version offered     ──────▶    (nothing sent)
 Read customers.csv       ── result ──▶  maria@gmail.com → PII_EMAIL_dff33af7     ──────▶    sees placeholder
 Edit … PII_EMAIL_dff33af7 ◀─ input ──   placeholder → maria@gmail.com on disk    ◀──────    writes placeholder
 Read holiday.jpg         ── file ───▶   copy without GPS / names / serials       ──────▶    sees pixels only
 git commit / push        ── check ──▶   stopped if keys or photo metadata leave
```

## What you get

| | |
|---|---|
| **PII guard** | 38 entity types with checksum validation and context scoring: names, emails, phones, addresses, SSN/ITIN, payment cards, IBAN, routing and account numbers, passports and licences, UK NINO/NHS, Canadian SIN, Aadhaar/PAN, Australian TFN, Singapore NRIC, Spanish NIF, Medicare MBI, NPI, MRN, dates of birth, GPS coordinates, IP/MAC addresses, crypto wallets, plus 30+ credential formats (AWS, GitHub, Stripe, Slack, OpenAI, Anthropic, Google, private keys, JWTs, connection strings, bearer tokens, assigned secrets). |
| **Reversible tokens** | The same value always maps to the same placeholder, so the agent can still reason ("the customer in `orders.csv` is the one in `support.log`"). Originals are AES-256-GCM encrypted in a per-project vault on your device. |
| **Media guard** | Lossless metadata removal for JPEG, PNG, WebP and GIF, built in with no dependencies. HEIC, AVIF, TIFF and video work through ExifTool when it is installed. Orientation and colour profiles are kept, and every result is re-inspected before it counts as clean. |
| **Git guard** | Commits and pushes that would publish credentials or photo metadata are stopped, with file:line locations and the command that fixes them. |
| **Dashboard** | Local web UI on 127.0.0.1: activity, protected values (revealed in your browser only), policy editor, a live detector playground and a drag-and-drop photo cleaner. Neutral design, light and dark. |
| **Policy** | Modes (`protect`, `strict`, `monitor`, `off`), presets (`standard`, `hipaa`, `gdpr`, `pci`, `secrets`), per-entity switches, allow lists, always-protect terms, custom patterns, and team policy committed in the repo. An organisation-managed policy overrides all of these. |
| **Audit log** | What was protected, where and how, by entity type and count. It never stores the values. |

## Install

```
/plugin marketplace add alberteinstein00/Meta-Scraper
/plugin install metascraper@meta-scraper
```

Use Claude Code 2.1.295+ and Node.js 20.11+. Earlier Claude Code versions do not support blocking prompt submission or a tool call when its hook crashes or times out; do not rely on that protection there. A failed post-tool hook cannot guarantee the original result is withheld. See the [threat model](docs/THREAT-MODEL.md). Nothing to `npm install`: the plugin ships pre-built bundles. Settings (mode, preset, always-protect terms, optional local Presidio URL) are asked for at install and can be changed in `/plugin`.

### What the plugin adds

| Part | Name |
|---|---|
| Hooks | One dispatcher on `SessionStart`, `UserPromptSubmit`, `PreToolUse`, `PostToolUse` (~30 ms per call) |
| MCP server | `privacy`: `pii_scan`, `pii_redact_file`, `pii_restore_file`, `media_inspect`, `media_scan`, `media_strip`, `privacy_audit`, `privacy_status`, `dashboard_open` |
| Commands | `/metascraper:status`, `/metascraper:scan`, `/metascraper:clean-photos`, `/metascraper:redact`, `/metascraper:dashboard` |
| Skills | `privacy-guard`, `photo-metadata`, `privacy-audit` |
| Agent | `privacy-auditor` for pre-publish reviews |
| Monitor | `photo-watch`: flags new photos that carry metadata as they appear |
| CLI | `metascraper` on the agent's `PATH` (and yours, if you link `bin/metascraper`) |

## Everyday use

You don't have to do anything. In a session:

- **Reading files**: Claude sees `PII_EMAIL_dff33af7` where the file says `maria@gmail.com`. A one-line notice tells you what was protected.
- **Editing files**: Claude writes placeholders and your files get real values. `Edit` works because the placeholder is restored before the tool runs.
- **Prompts**: a prompt containing personal data is held back. You get a protected version to send instead.
- **Network**: raw personal data headed to WebFetch, WebSearch or an MCP server is refused. A shell command that would send restored values (curl, an API client) asks you first, or is refused in `strict` mode.
- **Photos**: Claude opens a metadata-free copy. A commit containing photos with location or names is stopped until you run `metascraper strip …`.

From a terminal:

```sh
metascraper status                 # what's on, what was protected this week
metascraper scan src/              # find personal data and credentials (types + locations)
metascraper audit --fail-on-findings   # pre-publish check, CI-friendly exit code
cat app.log | metascraper redact - > app.safe.log
metascraper strip assets/*.jpg     # lossless, verified
metascraper inspect photo.heic     # what a photo reveals (values shown in a terminal only)
metascraper dashboard              # local UI, unlocked for you
metascraper install-git-hook       # same checks for humans and other agents
metascraper mcp                    # the MCP server for any other MCP client
```

## Configure

Change your personal settings in the dashboard, with `metascraper mode|preset|allow|protect`, or in `/plugin`. To set team rules, commit `.metascraper/policy.json`:

```json
{
  "mode": "strict",
  "preset": "gdpr",
  "customTerms": ["Project Falcon", "Globex"],
  "customPatterns": [{ "entity": "EMPLOYEE_ID", "pattern": "\\bEMP-\\d{6}\\b" }],
  "allow": ["support@ourcompany.com", "/@ourcompany\\.dev$/"],
  "ignorePaths": ["test/fixtures/synthetic/**"]
}
```

A repository policy can raise protection but not lower it below a developer's own mode. Lists are additive. Entries that relax protection (`allow`, `ignorePaths`, engines and similar) apply only after each developer reviews the file and runs `metascraper trust` in their own terminal. A cloned repository therefore can't switch protection off, and any later change to the file needs trusting again. An organisation can enforce settings through `/etc/metascraper/policy.json` (or `METASCRAPER_MANAGED_POLICY`), which overrides every other layer. See [docs/POLICY.md](docs/POLICY.md).

Need ML-grade name and location detection? Run [Microsoft Presidio](https://microsoft.github.io/presidio/) locally (`docker run -p 5002:3000 mcr.microsoft.com/presidio-analyzer`) and set the Presidio URL. Results are merged with the built-in engine. Non-loopback URLs are refused unless you explicitly allow an on-premises server.

## Accuracy and limits

The built-in engine runs patterns, then checksums (Luhn, mod-97, Verhoeff, ABA, NHS mod-11 and others), then context words, then allow lists. Number-only identifiers such as passports, bank accounts and MRNs are only flagged with context words nearby, so arbitrary numbers in code are left alone. The test suite holds a corpus of positive cases and everyday developer text (UUIDs, hashes, versions, ports, test cards, example domains) that must stay unflagged.

Names are the hardest entity. The built-in engine finds them by context (honorifics, labels, greetings, email headers) and a given-name lexicon. Names with no context and unusual spelling can slip through. Add the Presidio engine if names are your main risk.

Read [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) for exactly what is and isn't protected. The short version: MetaScraper prevents accidental disclosure to the model and to remote tools. It is not a sandbox against a deliberately malicious local process. The threat model lists the Claude Code permission and sandbox rules that add that boundary.

## Extending

MetaScraper is a module host. PII and media are the first two modules. Each module handles neutral events (`prompt`, `tool.before`, `tool.after`, `session.start`) and gets the shared policy, vault, analyzer and audit log. Hosts are thin adapters. See [docs/MODULES.md](docs/MODULES.md).

## Develop

```sh
npm ci
npm run check     # build bundles, verify dist/ is current, run the tests
```

`dist/` is committed so installed plugins need no build step. CI fails if it is stale. Edit `src/`, never `dist/`.
