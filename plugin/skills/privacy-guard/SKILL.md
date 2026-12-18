---
name: privacy-guard
description: Work correctly with MetaScraper's on-device privacy protection. Use when you see placeholders like PII_EMAIL_3f9a1c2b, when a prompt or tool call was blocked for personal data, when the user asks to share, export, anonymise or redact data, logs or datasets, or asks what personal data or secrets a project contains.
---

# Working with MetaScraper's privacy guard

MetaScraper runs on the user's device. It replaces personal data and credentials with placeholders before you see them, and restores them on the device when you act. You never need the real values to do useful work.

## Placeholders

- A placeholder such as `PII_EMAIL_3f9a1c2b` stands for one real value. The same value always gets the same placeholder, across files, tools and sessions, so you can reason about identity ("the customer in `orders.csv` is the one in `support.log`").
- Copy placeholders exactly when you edit files, write files or run local commands. MetaScraper restores the real values on the device before the tool runs, so files and programs get real data.
- Never guess, reconstruct or ask the user for an original value. Don't try to read MetaScraper's vault, key or audit files; those calls are refused.
- Don't put placeholders into web searches or remote APIs that expect real data. They are deliberately not restored for network tools. Say what you need instead.
- A shell command that would send restored values over the network (curl, an API client) asks the user for approval. Explain why before running it.

## When something is blocked

- **Prompt held back**: the user sees a protected version to send. If they ask, tell them they can send that version as-is.
- **Network call refused**: the input contained raw personal data. Remove it or use placeholders.
- **Commit or push stopped**: credentials or photo metadata would be published. Move secrets to environment variables or a secret manager. Clean photos with `media_strip`. Then retry.

## Tools (MCP server `privacy`)

| Need | Tool |
|---|---|
| What personal data or secrets are in this file or folder? | `pii_scan` |
| Share a log, dataset or document safely | `pii_redact_file` (token = reversible on this device, mask = one-way) |
| Generated a file with placeholders that should hold real data | `pii_restore_file`. Values go to disk; you only get counts. |
| Full pre-publish review | `privacy_audit` |
| What's protecting this session | `privacy_status` |
| User wants to see protected values or change settings | `dashboard_open`, or tell them to run `metascraper dashboard` in their own terminal |

Results contain entity types, locations and placeholders, never values. Report findings by type and location ("2 email addresses in `fixtures/users.json`, lines 4 and 9").

## Settings the user controls

Modes are `protect` (default), `strict`, `monitor` (log only) and `off`. Presets are `standard`, `hipaa`, `gdpr`, `pci` and `secrets`. Settings live in plugin settings, `metascraper` CLI commands, the dashboard, or a project's `.metascraper/policy.json`, which a team can commit. Loosening protection takes an interactive terminal on purpose, so don't try to change it for the user. Tell them the command.
