# Changelog

## 1.2.0 — 2026-12-17

- New `/atestra:update` command: shows the installed and latest Atestra versions and any PyPI security advisories against the installed `cryptography` and `mcp`, with safe update steps. Read-only; it only contacts the network when you run it.
- Daily maintenance: a scheduled GitHub Actions check (pinned-package advisories, new releases, Claude Code releases, canary tests on the newest dependencies) and a Claude Code routine (`maintenance/DAILY-ROUTINE.md`) that prepares tested patch pull requests for a maintainer to merge. Never merges on its own.
- `maintenance/bump.py` moves dependency pins and the version everywhere they appear and writes the changelog entry, so every fix ships as a version Claude Code will pick up.
- Merges that change the version are tagged `v<version>` with a GitHub release, so admins can pin a release with `ref`.
- Admin kit: the managed marketplace entry turns on `autoUpdate`; admin/README explains following patch releases versus pinning a tag.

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
