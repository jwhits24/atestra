# Changelog

## 1.4.2 — 2026-12-17

- Security fixes from Vercel's re-review: the console no longer approves a machine's first key automatically when its backup listing was cut short (a hidden file could be a competing key); URL passwords are masked whole even when the URL follows NAME= or --flag= and its parts are quoted separately. A secret-labelled value that contains a URL (for example a quoted PASSWORD= passphrase) is masked whole.
## Unreleased

- CI: runs on pull requests and main only (not every branch push), cancels superseded pull request runs, and runs one macOS job per pull request with the full macOS matrix daily. Failed runs are summed up once a day in a `ci-digest` issue instead of one email per run.
- The credential guard now also matches paths when the home folder is reached through a link (macOS temp folders under /var -> /private/var), which fixed two macOS-only test failures.
- Report page: a period that crosses midnight (UTC) now names both dates in its heading, instead of only the start date.

## 1.4.1 — 2026-12-17

- Security fixes from the Vercel review of main: credentials labelled before a PEM private key or inside a URL password are now masked whole; HTML reports escape every receipt field and use only known decision codes as CSS classes, so a tampered local log can't inject script; the pre-tool wildcard check no longer builds huge brace expansions (it asks a person instead); orgmap plan --json exits 1 on separation-of-duties conflicts and the access-review CSV can't carry spreadsheet formulas. Console: backups are charged for everything kept in memory and unsigned padding is dropped; out-of-range timestamps no longer break pages; evidence packs skip oversized files and cap their size; too many backup files no longer stop the index (machines with approved keys are always checked).

## 1.4.0 — 2026-12-17

- Signed organisation policy: Atestra now checks the admin console's `_atestra_signature`. Pin the console's policy key with `ATESTRA_POLICY_KEY` in managed settings or `policy-key.txt` next to the installed policy; a policy that is unsigned, edited, signed by another key or unreadable then denies every tool call until fixed. A signed but unpinned policy is still checked for tampering. Pins only add requirements.
- New managed-settings `env` keys from the admin console design: `ATESTRA_POLICY_PRESET` (`recommended` or `strict`, applies a shipped organisation policy with no MDM; only tightens), `ATESTRA_ORG` and `ATESTRA_CONSOLE_URL` (shown in status, reports and failure messages; the organisation is recorded in receipts).
- Receipts record the organisation policy version and signing key. `/atestra:status`, `/atestra:policy` and daily reports show the policy version, signer and pinned key, and flag a failed check.
- Console: Settings shows the managed-settings `env` that pins its policy key; policies may carry a `role` so org-mapping role files can be signed.

## 1.3.0 — 2026-12-17

- Org mapping: roles from your identity provider. `scripts/orgmap.py` maps SCIM or CSV directory exports (groups, department, title, userType) to a catalog of nine restrict-only roles (`roles/catalog.json`), flags separation-of-duties conflicts, writes one Claude Code managed-settings configuration per role for group-based rollout, an access review CSV, and joiner/mover/leaver diffs. The plugin applies `ATESTRA_ROLE` and records the role in every receipt; an unknown role asks about every call. See docs/ORG-MAPPING.md.

## 1.2.0 — 2026-12-17

- New `/atestra:update` command: shows the installed and latest Atestra versions and any PyPI security advisories against the installed `cryptography` and `mcp`, with safe update steps. Read-only; it only contacts the network when you run it.
- Daily maintenance: a scheduled GitHub Actions check (pinned-package advisories, new releases, Claude Code releases, canary tests on the newest dependencies) and a Claude Code routine (`maintenance/DAILY-ROUTINE.md`) that prepares tested patch pull requests for a maintainer to merge. Never merges on its own.
- `maintenance/bump.py` moves dependency pins and the version everywhere they appear and writes the changelog entry, so every fix ships as a version Claude Code will pick up.
- Merges that change the version are tagged `v<version>` with a GitHub release, so admins can pin a release with `ref`.
- Admin kit: the managed marketplace entry turns on `autoUpdate`; admin/README explains following patch releases versus pinning a tag.

## 1.1.0 — 2026-12-17

### Security fixes

Fixes for Vercel's scans of 1.0.0. Ten new tests, each failing before its fix, include randomised checks against real bash word splitting.

- Redaction now splits a command into arguments the way the shell does (quotes, escapes, line continuations) and masks per argument, before the older pattern table runs. Regex-only masking kept missing quoting edge cases that Vercel's scan found one after another.
- Redaction: a password with a backslash-escaped quote inside it (`-p"pa\"ss"`) left the part after the quote in the receipt. Quoted values now run to the real closing quote, or to the end of the text if it never closes, and a backslash-newline is joined the way the shell joins it (only after an odd run of backslashes), so a line break inside a password no longer leaves its tail unmasked.
- Guard: commands longer than 4,096 words skipped any `cd` past that point, so a wildcard could reach Atestra's folder. Commands that long with a wildcard now go to a person.
- Guard: a `cd` inside a subshell, `$(...)`, `bash -c` or after `||` made the guard assume the wrong folder. It now keeps every folder the command could be in, and asks when a `cd` target can't be known (`cd -`, `cd "$D"`, `popd`) before a destructive wildcard.

### Log delivery

### Admin console 0.1.0

- New self-hosted admin console (`console/`): reads machines' signed backups from your own S3, Cloud Storage, Azure Blob or folder; verifies each machine's chain end to end; flags broken, restarted (new key) and stale machines; audit log with CSV export; signs organisation policy with AWS KMS, Cloud KMS or Key Vault and keeps every version; emergency stop; evidence pack with a control index; admin activity log; admin and auditor roles. Server-rendered pages with no scripts and a strict Content-Security-Policy. Console records are signed with the policy key and kept apart from machine backups. 33 tests.
- Deploy templates (`deploy/`): AWS CloudFormation (Fargate, internal ALB with OIDC, S3 Object Lock, KMS), Azure Bicep (internal Container Apps with Entra ID, immutable Blob, Key Vault), Google Cloud Terraform (Cloud Run with IAP, retention-locked bucket, Cloud KMS), and Docker Compose with oauth2-proxy.
- `Console` workflow: tests, template validation, and a multi-arch image published to ghcr.io on `console-v*` tags.

### Log delivery

Log delivery: cloud backups, daily reports and a real-time action log, configurable for a whole organization.

- Backups of the receipt log to S3-compatible storage (AWS, Google Cloud Storage, R2, B2, Wasabi, MinIO), Azure Blob Storage or any folder. Each upload is a signed `atestra-segment-v1` that links to the previous one; `verify-export` now takes a folder of segments and fails on a missing, reordered or edited file. Optional S3 Object Lock retention. SigV4 signing uses only the standard library and is checked against botocore in the tests.
- Reports by email and/or Slack (daily by default) with decisions, denials and approval requests, chain status, backup health and a signed checkpoint. An invalid chain sends an alert at once.
- Real-time log of denials and approval requests (or every call) to Slack seconds after the call, and optionally batched email.
- Settings come from plugin options (`userConfig`), so an admin can set them for everyone in managed settings `pluginConfigs`, or from `delivery-setup` run in a terminal. New `admin/REPORTING.md` for organization rollout.
- Readable copies: the report email carries an HTML report page (verified badge, counts, a "Needs a look" table, every call by session, backups, signed checkpoint) and a CSV for Excel or Google Sheets; each backup segment gets the same `.html` and `.csv` beside it. CSV cells that would run as spreadsheet formulas are kept as text. Option `readable_copies` turns them off.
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
