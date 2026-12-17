# Changelog

## 1.0.1 — 2026-12-17

Fixes three medium findings from Vercel's security scan of 1.0.0. Ten new tests, each failing before its fix, including randomised checks against real bash word splitting (67 tests in `tests/` plus 3 MCP end-to-end tests).

- Redaction now splits a command into arguments the way the shell does (quotes, escapes, line continuations) and masks per argument, before the older pattern table runs. Regex-only masking kept missing quoting edge cases that Vercel's scan found one after another.
- Redaction: a password with a backslash-escaped quote inside it (`-p"pa\"ss"`) left the part after the quote in the receipt. Quoted values now run to the real closing quote, or to the end of the text if it never closes, and a backslash-newline is joined the way the shell joins it (only after an odd run of backslashes), so a line break inside a password no longer leaves its tail unmasked.
- Guard: commands longer than 4,096 words skipped any `cd` past that point, so a wildcard could reach Atestra's folder. Commands that long with a wildcard now go to a person.
- Guard: a `cd` inside a subshell, `$(...)`, `bash -c` or after `||` made the guard assume the wrong folder. It now keeps every folder the command could be in, and asks when a `cd` target can't be known (`cd -`, `cd "$D"`, `popd`) before a destructive wildcard.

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
