# Policy reference

The effective policy is merged from these layers, lowest precedence first:

1. Built-in defaults.
2. **User**: `<data dir>/policy.json`, written by `metascraper mode|preset|allow|protect` or the dashboard.
3. **Plugin settings**: `CLAUDE_PLUGIN_OPTION_*` from `/plugin` settings, or `METASCRAPER_MODE`, `METASCRAPER_PRESET`, `METASCRAPER_TERMS`, `METASCRAPER_PRESIDIO_URL`.
4. **Project**: `.metascraper/policy.json`, committed with the repository. The stricter of the user's mode and the project's mode applies. Lists (`allow`, `customTerms`, `customPatterns`, `ignorePaths`) are combined across layers.
5. **Managed**: `/etc/metascraper/policy.json` (`C:\ProgramData\metascraper\policy.json` on Windows) or `METASCRAPER_MANAGED_POLICY`. It overrides everything.

The hook stops scanning after a time budget and fails closed: 15 s for prompts and 40 s for tool calls. `METASCRAPER_SCAN_BUDGET_MS` overrides it, and it must stay below the hook timeouts in `hooks/hooks.json`.

Run `metascraper policy` to see the result and which layers it came from.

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
| `modules.<id>.enabled` | `true` | Turn a module off. |
| `media.gitGuard` | `true` | Stop commits and pushes containing photos with sensitive metadata. |
| `media.keepColorProfile` | `true` | Keep ICC profiles when stripping. |
| `media.keepOrientation` | `true` | Keep the EXIF orientation flag when stripping. |
| `gitGuard.secrets` | `true` | Stop commits and pushes containing credentials. |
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
