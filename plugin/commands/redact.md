---
description: Make a redacted copy of a file that's safe to share
argument-hint: "<file> [mask]"
allowed-tools: mcp__plugin_metascraper_privacy__pii_redact_file
---
Create a redacted copy of the file in `$ARGUMENTS` with `pii_redact_file`. If the arguments include "mask", use one-way masking (`replacement: "mask"`). Otherwise use reversible placeholders. Report the output path and what was replaced, by type. Remind the user that token mode can be reversed only on this device with `pii_restore_file`.
