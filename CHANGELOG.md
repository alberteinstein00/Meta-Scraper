# Change Log

All notable changes to the "metascraper" extension will be documented in this file.

Check [Keep a Changelog](http://keepachangelog.com/) for recommendations on how to structure this file.

## Claude Code plugin [1.0.0]

- New `plugin/`: MetaScraper Privacy, a modular on-device privacy plugin for Claude Code, also usable from the `metascraper` CLI, git hooks and any MCP client.
- PII guard: 38 entity types with checksum validation and context scoring, plus 30+ credential formats. Tool results are tokenized before the model sees them, placeholders are restored on-device for local tools, prompts with personal data are held back, raw personal data to network tools is refused, and commits that would publish credentials are stopped.
- Media guard: lossless metadata removal for JPEG, PNG, WebP and GIF (ExifTool for HEIC, TIFF, AVIF and video), metadata-free copies when the agent opens a photo, and a git guard for photos.
- Encrypted per-project vault, a local audit log with no values, layered policy (user, plugin settings, project, managed), presets (standard, hipaa, gdpr, pci, secrets) and a local dashboard.

## [0.1.0]

- Add **Strip Metadata from All Media in Folder** command (Command Palette and folder right-click) for batch stripping the whole workspace/folder.
- Add **automatic detection of newly added media**, gated to Git repositories with a remote; configurable via `metascraper.autoDetectNewMedia` and `metascraper.onNewMedia` (strip / ask / do nothing).
- First-run prompt to opt into automatic detection and choose its behavior.
- Extend supported media to GIFs, additional image formats (`.tif`, `.heic`, `.heif`, `.bmp`) and video (`.mp4`, `.mov`, `.m4v`).

## [0.0.2]

- Initial release