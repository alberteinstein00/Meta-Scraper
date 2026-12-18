---
description: Scan files for personal data, credentials and photo metadata
argument-hint: "[path]"
allowed-tools: mcp__plugin_metascraper_privacy__privacy_audit, mcp__plugin_metascraper_privacy__pii_scan, mcp__plugin_metascraper_privacy__media_scan
---
Run a privacy scan of `$ARGUMENTS` (the project root if empty) with `privacy_audit`. Report credentials first, then personal data, then photo metadata, by type, file and line, never values. End with the fixes you can make, and ask before changing anything.
