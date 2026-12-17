# Changelog

## Unreleased

### Admin console 0.1.0

- New self-hosted admin console (`console/`): reads machines' signed backups from your own S3, Cloud Storage, Azure Blob or folder; verifies each machine's chain end to end; flags broken, restarted (new key) and stale machines; audit log with CSV export; signs organisation policy with AWS KMS, Cloud KMS or Key Vault and keeps every version; emergency stop; evidence pack with a control index; admin activity log; admin and auditor roles. Server-rendered pages with no scripts and a strict Content-Security-Policy. Console records are signed with the policy key and kept apart from machine backups. 31 tests.
- Deploy templates (`deploy/`): AWS CloudFormation (Fargate, internal ALB with OIDC, S3 Object Lock, KMS), Azure Bicep (internal Container Apps with Entra ID, immutable Blob, Key Vault), Google Cloud Terraform (Cloud Run with IAP, retention-locked bucket, Cloud KMS), and Docker Compose with oauth2-proxy.
- `Console` workflow: tests, template validation, and a multi-arch image published to ghcr.io on `console-v*` tags.

### Log delivery

Log delivery: cloud backups, daily reports and a real-time action log, configurable for a whole organization.

- Backups of the receipt log to S3-compatible storage (AWS, Google Cloud Storage, R2, B2, Wasabi, MinIO), Azure Blob Storage or any folder. Each upload is a signed `atestra-segment-v1` that links to the previous one; `verify-export` now takes a folder of segments and fails on a missing, reordered or edited file. Optional S3 Object Lock retention. SigV4 signing uses only the standard library and is checked against botocore in the tests.
- Reports by email and/or Slack (daily by default) with decisions, denials and approval requests, chain status, backup health and a signed checkpoint. An invalid chain sends an alert at once.
- Real-time log of denials and approval requests (or every call) to Slack seconds after the call, and optionally batched email.
- Settings come from plugin options (`userConfig`), so an admin can set them for everyone in managed settings `pluginConfigs`, or from `delivery-setup` run in a terminal. New `admin/REPORTING.md` for organization rollout.
- Each backup, report and alert is written to the receipt chain as a `delivery` receipt. Secrets are kept out of receipts, reports and error messages.
- Guard: Claude's tools can't read `delivery-secrets.json` or Claude Code's credential store; reading managed settings asks first while delivery options are set; `delivery-now` asks first.
- New `/atestra:report` skill. 23 new tests (80 hook tests in total) against local S3, Azure, SMTP and Slack stand-ins.

## 1.0.0 — 2026-12-17

Security hardening release, after an adversarial review of 0.3.0. Three more rounds of fixes followed independent code reviews. 44 new tests cover the findings and check that everyday commands are not blocked (60 tests in total, including 3 MCP end-to-end tests). See docs/VERIFICATION-1.0.md.

- Fail closed: a crash, hang (watchdog at 10 s), malformed hook input or unreadable output now asks the human instead of letting the call through. PreToolUse also sets `"onFailure": "block"` where Claude Code supports it.
- Built-in guard that can't be edited away: Atestra's data and plugin folders are protected under every spelling (`~`, `$HOME`, relative, any case); its private keys can't be read or grepped; switching Atestra off (`claude plugin disable`, settings edits, `disableAllHooks`) needs your approval.
- Broken policy rules send calls to you instead of being silently skipped.
- Secrets (tokens, passwords, auth headers, URL credentials, private keys) are masked in receipts.
- Shell writes to secrets via `tee`, `cp`, `mv`, `install` and `ln` are denied, including copies into `~/.ssh/`.
- The launcher no longer writes hook input to a temp file, accepts `--data` only inside Claude Code's plugin data folder, and repairs or rebuilds its venv when it breaks or the pinned versions drift.
- Auto mode refusals are closed with a REFUSED_BY_CLAUDE_CODE receipt (PermissionDenied hook); `/atestra:audit` marks calls that never got a result.
- `export` adds a signed checkpoint; new `verify-export --fingerprint` checks a bundle offline and detects truncation.
- `status-json` gives a one-line machine-readable status for dashboards and the planned in-app status band.
- Fixed (from Vercel's security scan): the launcher's start-up checks ran Python from the project folder, so a planted `cryptography.py` or `sitecustomize.py` in a repo could run code when Claude Code started. The launcher now runs from `/` with Python's isolated mode (`-I`) everywhere.
- Fixed (from Vercel's security scan): a command with many relative `cd` steps made the guard's path check grow exponentially. It now tracks one working folder.
- Organisation policy: an admin-installed `/Library/Application Support/Atestra/policy.json` or `/etc/atestra/policy.json` adds rules that can only tighten. Admin starter kit in `admin/` (managed settings plus recommended and strict policies).
- Dependencies pinned: `cryptography==51.0.1`, `mcp==2.3.0`.
- Checked against Claude Code 2.1.144 and 2.1.351 (`plugin validate`, marketplace install).

## 0.3.0 — 2026-12-17

First public release as a Claude Code plugin.

- PreToolUse hook signs every tool call with a per-session agent key, checks it against a policy the agent can't edit, and writes an ECDSA-signed, hash-linked receipt. It denies, asks, or defers; it never auto-approves.
- PostToolUse and PostToolUseFailure hooks bind the SHA-256 of each result (or the error) to its decision.
- Mock procurement MCP tools behind a separate gateway process over mutual TLS; only the gateway can reach the mock backend.
- Skills: `/atestra:audit`, `/atestra:verify`, `/atestra:policy`, `/atestra:status`.
- Kill switch, per-session call cap, project-level rules that can only tighten policy.
- Live-tested in Claude Code 2.1.144 on macOS.

## 0.1.0

Standalone Python proof of concept: challenge-bound signed requests, policy limits, signed receipt chain, 11 tests.
