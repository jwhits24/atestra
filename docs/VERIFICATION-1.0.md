# Atestra 1.0.0 verification report

Date: 2026-12-17. Scope: the Claude Code plugin in this repository (hook gateway, launcher, skills, mock procurement MCP server). This is a self-review by the maintainers with AI assistance, not an independent audit.

## What was checked

| Check | Result |
| :- | :- |
| Unit and adversarial tests (`tests/`) | 102 pass, 1 skipped when botocore is absent (1.1.0) |
| MCP end-to-end tests (`server/tests/`), separate gateway and mock service over mutual TLS | 3 pass |
| `claude plugin validate .` on Claude Code 2.1.144 and 2.1.351 | Pass on both |
| Install from a local marketplace on 2.1.144 and 2.1.351 | Installs and enables on both |
| Launcher under `dash` and `bash` | Syntax and fail-closed tests pass |
| Dependencies | cryptography 51.0.1 and mcp 2.3.0 (latest on PyPI on the review date) |
| Hook overhead | About 0.12 s per tool call on the test machine |
| Live run inside a signed-in Claude Code session | Done for 0.3.0 on macOS. Not yet repeated for 1.0.0 |

Full output: [tests/TEST_RESULTS.txt](../tests/TEST_RESULTS.txt).

## How the review ran

1. An adversarial pass wrote 16 attack tests against 0.3.0. 13 failed, meaning the attack worked.
2. Each was fixed, then three rounds of independent code review read the fixes looking for bypasses and regressions. They found 20 more issues, and the automated review on PR #1 found 3 more (quoted passwords, `../` wildcards, stray output before the decision). All are fixed with tests.
3. A regression test checks that everyday developer commands (`npm install`, `rm -rf node_modules`, `du -sh ~/*` and others) are not blocked.

## Findings fixed

| Finding (0.3.0 unless noted) | Severity | Fix |
| :- | :- | :- |
| A crash, hang or malformed input in the hook let the tool call through (Claude Code treats a failed hook as non-blocking) | High | Watchdog in `run.sh` turns crash, hang over 10 s or bad output into "ask"; `onFailure: block` on newer Claude Code |
| Data folder reachable as `~/...`, `$HOME/...`, different letter case, split quotes or wildcards | High | Built-in guard checks all of these, resolving wildcards like the shell does |
| Agent could read the gateway signing key with the Read or Grep tools | High | Key files and Grep on the data folder denied |
| Agent could switch Atestra off (`claude plugin disable`, `disableAllHooks`, settings edits, deleting `.claude/atestra.json`) | High | Needs human approval |
| Agent could edit the installed plugin's own code | High | Denied |
| An invalid policy rule was silently skipped | Medium | Sends the call to the human |
| Tokens, passwords and auth headers were stored in receipts | Medium | Masked; the input hash is still recorded |
| Secrets written with `tee`, `cp`, `mv`, `install`, `ln` (and copies into `~/.ssh/`) | Medium | Denied |
| No way to verify an exported log off the machine, or to detect a truncated tail | Medium | Signed checkpoint and `verify-export --fingerprint` |
| Calls refused by Claude Code itself had no closing receipt | Low | PermissionDenied hook (auto mode); audit marks the rest "no result" |
| 1.0 fix, round 2: a newline after Atestra's own read-only command skipped the guard | High | One line only |
| 1.0 fix, round 2: `--data` could point the launcher at a planted interpreter | High | Only Claude Code's plugin data folder accepted, checked as the shell parses it |
| 1.0 fix, round 2: hook input (with secrets) was written to a temp file | Medium | Piped straight to Python |
| 1.0 fix, round 2: upgrades kept the old unpinned venv | Medium | Venv checked against the pins and repaired or rebuilt |
| 1.0 fix, rounds 3 and 4: the first wildcard check blocked ordinary commands and missed short or relative globs | Medium | Rewritten to follow the shell's rules (`cd`, braces, dot-files) |
| Vercel security scan: launcher start-up probes imported Python modules from the project folder (code execution when a session starts in a hostile repo) | High | Launcher runs from `/` with `python -I`; test plants modules and checks none run |
| Vercel security scan: many relative `cd` steps made path checking exponential | Medium | One working folder tracked; test checks 60 relative `cd` steps finish quickly |
| 1.0 review: `ATESTRA_ORG_POLICY` could replace an admin-installed org policy | Medium | Installed file always wins |
| 1.1.0, Vercel security scan: escaped quotes in a quoted password left its tail unmasked | Medium | Quoted values parsed with escapes and unclosed quotes |
| 1.1.0, Vercel security scan: a backslash-newline inside a password left its tail unmasked | Medium | Line continuations joined before masking, respecting backslash parity (a second scan finding on the first fix); randomised test against bash's double-quote rules |
| 1.1.0, Vercel security scan: a newline inside an earlier quoted argument hid a later `mysql -p` password | Medium | Shell-accurate argument splitting before masking; 3,000 random commands checked against real bash |
| 1.1.0, Vercel security scan: `cd` after the first 4,096 words was ignored | Medium | Longer commands with a wildcard ask a person |
| 1.1.0, Vercel security scan: `cd` in a subshell made the guard track the wrong folder | Medium | Every possible folder kept; unknown `cd` targets before a destructive wildcard ask |

## Known limits (not fixed in 1.0)

See [SECURITY.md](../SECURITY.md). The main ones: Atestra runs as the same OS user as Claude Code, so a program Claude writes and runs can still reach its keys; rules match text and can be evaded by obfuscation; refusals at Claude Code's interactive prompt run no hook; keys are software keys with no hardware claim.

## Open questions answered

- **Does Atestra ever auto-approve?** No. It denies, asks, or passes the call to Claude Code's normal permission flow.
- **What happens if Atestra breaks?** Every call goes to you for approval until it is fixed.
- **Can a repository loosen my policy?** No. `.claude/atestra.json` can only add deny or ask rules, and changing it needs your approval.
- **Can Claude turn Atestra off?** Not without your approval in a normal setup. An organisation can deploy it through managed settings so users can't either.
- **Can an auditor check the log without trusting my machine?** Yes, with `export` and `verify-export --fingerprint`, provided the fingerprint was recorded somewhere Claude can't write.
- **Is there an in-app status display?** Not yet. Claude Code plugins can't set the user's status line, but a plugin "mod" can draw a status band and pane. `run.sh status-json` provides the data; the mod itself needs a recent Claude Code and is planned next.
