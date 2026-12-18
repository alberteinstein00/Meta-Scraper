---
description: Remove location, names and device metadata from photos
argument-hint: "[file or folder]"
allowed-tools: mcp__plugin_metascraper_privacy__media_scan, mcp__plugin_metascraper_privacy__media_inspect, mcp__plugin_metascraper_privacy__media_strip
---
Find photos in `$ARGUMENTS` (the project root if empty) that carry sensitive metadata: use `media_inspect` for a single file, `media_scan` for a folder. List them with the categories found. Then clean them with `media_strip`. This was an explicit request, so don't ask again. Report which were verified clean and anything that needs ExifTool.
