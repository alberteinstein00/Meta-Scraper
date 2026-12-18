# Policy reference

The effective policy is merged from these layers, lowest precedence first:

1. Built-in defaults.
2. **User**: `<data dir>/policy.json`, written by `metascraper mode|preset|allow|protect` or the dashboard.
3. **Plugin settings**: `CLAUDE_PLUGIN_OPTION_*` from `/plugin` settings, or `METASCRAPER_MODE`, `METASCRAPER_PRESET`, `METASCRAPER_TERMS`, `METASCRAPER_PRESIDIO_URL`.
4. **Project**: `.metascraper/policy.json`, committed with the repository. The stricter of the user's mode and the project's mode applies. Lists (`allow`, `customTerms`, `customPatterns`, `ignorePaths`) are combined across layers. Loosening entries apply only once the file is trusted (see below).
5. **Managed**: `/etc/metascraper/policy.json` (`C:\ProgramData\metascraper\policy.json` on Windows) or `METASCRAPER_MANAGED_POLICY`. It overrides everything.

While running, the hook stops scanning after a time budget and returns a protective decision: 15 s for prompts and 40 s for tool calls. `METASCRAPER_SCAN_BUDGET_MS` overrides it, and it must stay below the hook timeouts in `hooks/hooks.json`.

Run `metascraper policy` to see the result and which layers it came from.

## Policy trust

A policy file can always *tighten* protection: raise the mode, add protected terms and patterns, lower thresholds, block more entities, or deny PDFs. Entries that *loosen* it apply only once a person has trusted that exact file content:

- `allow`, `ignorePaths`, `engines`, `egress.trustedMcp`
- warn-only actions, disabled modules or guards
- a narrower preset, raised thresholds, entities set to `allow`

Run `metascraper trust` (project file) or `metascraper trust --user` in your own terminal. It shows what the file relaxes before recording trust. Saving from the dashboard trusts what you saved. Any later change to the file, whether from a `git pull`, an editor or an agent, needs trusting again. Until then MetaScraper ignores the loosening entries and says so at session start.

Trust records are HMACs under a key derived from the device key. A repository cannot ship them, and an agent cannot write them. The commands that loosen protection (`trust`, `allow`, `preset`, lowering `mode`) refuse to run inside an agent's shell. Managed policy files are always trusted, because only an administrator can write them.

Custom patterns with nested quantifiers (`(a+)+`), or longer than 500 characters, are refused, because one slow regular expression could hold the hook until it timed out.

## Keys

| Key | Default | Meaning |
|---|---|---|
| `mode` | `protect` | `off`, `monitor` (detect and log only), `protect`, `strict` (also refuses network commands carrying restored values). |
| `preset` | `standard` | `standard`, `hipaa` (+ all dates), `gdpr` (+ private IP/MAC at lower threshold), `pci` (payment + credentials only), `secrets` (credentials only). |
| `threshold` | `0.5` | Minimum confidence, 0–1. Lower catches more and raises more false alarms. |
| `replacement` | `token` | `token` (reversible placeholders) or `mask` (`[EMAIL]`, one-way). |
| `entities` | `{}` | Per-entity override: `"EMAIL": "allow"` or `{ "action": "redact", "threshold": 0.3 }`. |
| `allow` | `[]` | Values never flagged: exact strings, or `/regex/flags`. |
| `customTerms` | `[]` | Terms always redacted: strings, or `{ "term": "Globex", "entity": "ORGANIZATION" }`. |
| `customPatterns` | `[]` | `{ "entity", "pattern", "flags"?, "score"?, "group"?, "context"?: [], "contextRequired"? }` |
| `ignorePaths` | `[]` | Globs whose file reads aren't redacted, for example synthetic fixtures. |
| `prompt.action` | `block` | `block` or `warn` (send unchanged, show a notice). |
| `prompt.scanMentionedFiles` | `true` | Check `@`-mentioned files. |
| `egress.action` | `deny` | `deny` or `warn` for raw personal data headed to network tools and MCP servers. |
| `egress.trustedMcp` | `[]` | MCP server names treated as local, for example a local database server. |
| `restoreOnWrite` | `true` | Restore placeholders in local tool inputs. |
| `documents.pdf` | `ask` | `ask`, `deny` or `allow` before a PDF is sent to the model whole (it cannot be redacted). |
| `modules.<id>.enabled` | `true` | Turn a module off. |
| `media.gitGuard` | `true` | Stop commits and pushes containing photos with sensitive metadata. |
| `media.keepColorProfile` | `true` | Keep ICC profiles when stripping. |
| `media.keepOrientation` | `true` | Keep the EXIF orientation flag when stripping. |
| `gitGuard.secrets` | `true` | Stop commits and pushes containing credentials. |
| `gitGuard.protectedValues` | `true` | Ask before a commit or push publishes values the agent only saw as placeholders. |
| `gitGuard.entities` | credentials | Entity types checked in outgoing changes. |
| `engines.presidio.url` | `""` | Local Presidio Analyzer to merge with the built-in engine. |
| `engines.presidio.allowRemote` | `false` | Allow a non-loopback Presidio URL, for an on-premises server you control. |

## Entity types

`PERSON`, `EMAIL`, `PHONE`, `STREET_ADDRESS`, `POSTCODE`, `COORDINATES`, `DATE_OF_BIRTH`, `DATE`, `CREDIT_CARD`, `IBAN`, `US_BANK_ACCOUNT`, `ABA_ROUTING`, `CRYPTO_WALLET`, `US_SSN`, `US_ITIN`, `US_PASSPORT`, `DRIVER_LICENSE`, `UK_NINO`, `UK_NHS`, `CA_SIN`, `IN_AADHAAR`, `IN_PAN`, `AU_TFN`, `SG_NRIC`, `ES_NIF`, `MEDICAL_RECORD`, `US_NPI`, `MEDICARE_MBI`, `IP_ADDRESS`, `MAC_ADDRESS`, `API_KEY`, `AWS_ACCESS_KEY`, `PRIVATE_KEY`, `JWT`, `PASSWORD`, `AUTH_TOKEN`, `CONNECTION_STRING`, `CUSTOM`, plus any entity names your custom patterns define.

## Example: a managed fleet policy

```json
{
  "mode": "strict",
  "preset": "hipaa",
  "egress": { "action": "deny" },
  "engines": { "presidio": { "url": "http://127.0.0.1:5002" } },
  "customTerms": ["Mercy General", "Project Atlas"]
}
```
