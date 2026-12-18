---
name: privacy-audit
description: Run a pre-publish privacy review of a repository or folder. Finds personal data, credentials and photo metadata before open-sourcing, a release, sharing a dataset or handing a project to a vendor. Use when the user asks if a repo is safe to publish, wants a privacy or secrets audit, or is preparing a public release.
---

# Pre-publish privacy audit

1. Run `privacy_audit` on the target (default: project root). It covers git-tracked and untracked files, personal data, credentials and photo metadata.
2. Group the findings for the user:
   - **Credentials** (API keys, private keys, passwords, tokens) are the most urgent. Treat them as exposed if they were ever committed, and recommend rotating them, not only deleting them. Git history keeps old values.
   - **Personal data** in fixtures, logs, seeds and docs. Suggest synthetic replacements, or `pii_redact_file` for logs and datasets.
   - **Photos** with location, names or device identity. Offer `media_strip`.
3. Report types, files and line numbers only, never values.
4. Offer to fix what can be fixed safely: strip photos, move secrets to environment variables, replace fixture data with clearly fake values, and add `.metascraper/policy.json` or `metascraper install-git-hook` so it stays clean.
5. For a large repository, delegate to the `privacy-auditor` agent.
