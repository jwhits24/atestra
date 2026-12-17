# Security

Atestra has not had an independent security audit. Please don't rely on it as your only safeguard.

## Reporting

If you find a way to bypass the policy, forge or silently alter receipts, or make Atestra let through something it should have stopped, please report it privately through GitHub's **Report a vulnerability** button on this repository (Security tab), rather than a public issue: https://github.com/jwhits24/atestra/security/advisories/new. Known limitations listed below don't need a private report.

What to expect:

- **Acknowledgement within 7 days.** Atestra is maintained by one person, so it may be sooner or a little later, but every report gets a reply.
- **A fix or a plan within 30 days** for a confirmed issue, and a fix released within 90 days. Fixes ship as a patch release with a CHANGELOG entry that names the issue.
- **Coordinated disclosure.** We publish a GitHub security advisory (with a CVE where one applies) once a fix is out, and credit you unless you ask not to be named.
- **Supported versions.** Only the latest release gets security fixes. Claude Code updates installed copies when the version changes.

## Supply chain

- Releases are tagged by CI, and the plugin zip attached to a GitHub release carries signed build provenance (GitHub artifact attestations, signed with Sigstore). Check a zip (from GitHub or atestra.io, which serves the same reproducible build) with `gh attestation verify atestra-plugin-<version>.zip --repo jwhits24/atestra`.
- GitHub Actions are pinned by commit SHA and CI installs Python packages with `--require-hashes`.
- CodeQL and [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/jwhits24/atestra) run on `main`. These are automated checks, not an audit.

## Threat model

Atestra is built to catch an AI coding agent that makes a dangerous or unwanted tool call, whether by mistake, by following instructions planted in a file or web page (prompt injection), or by trying to work around a rule. It records what was asked, what was decided and what ran, in a form that can be checked later.

It does not defend against a person or program that already has full control of your user account. Such an attacker can read Atestra's keys and rewrite its database. The signed, hash-linked receipts make that tampering detectable if you have recorded the gateway key fingerprint and a recent receipt count and head hash somewhere the attacker can't write (see "Verify an audit trail offline" in the README).

## What v1.0 enforces

- **Fail closed.** If the hook gateway crashes, hangs for more than 10 seconds, is given malformed input, or returns unreadable output, the call is sent to you for approval. The launcher enforces this with its own watchdog, and the hook also sets `"onFailure": "block"` for Claude Code versions that support it. Older Claude Code versions ignore that field; the watchdog still applies.
- **A broken policy rule never weakens the policy.** An invalid regex or wrong type in a rule sends matching calls to you.
- **Built-in guard** (cannot be removed by editing `policy.json`): denies tool calls that name Atestra's data folder or installed plugin folder in the common spellings (absolute, `~`, `$HOME`, relative to home, any letter case, split by shell quotes, or reached by a wildcard; wildcards are resolved the way the shell would, including `cd`, `{a,b}` and the dot-file rule, so ordinary commands like `du -sh ~/*` are not blocked), denies reading its private keys and searching its data folder, and asks before anything that could switch Atestra off (`claude plugin disable/uninstall`, edits to `.claude/settings*.json`, `~/.claude.json`, `.claude/atestra.json`, `disableAllHooks`, `enabledPlugins`). Atestra's own read-only commands (`run.sh audit|verify|export|verify-export|policy|status`) are allowed only when they are the whole command, on one line, with no brace expansion, and any `--data` (as the shell will read it) names the real data folder.
- **Secrets stay out of the log.** Tokens, passwords (including `curl -u`, `mysql -p`, `sshpass -p`, `PGPASSWORD`), bearer and basic auth headers, URL credentials and PEM private keys are masked in receipt summaries and error excerpts. The SHA-256 of the full input is still recorded.
- **Every decision gets a closing receipt where Claude Code allows it**: EXECUTED, FAILED, or REFUSED_BY_CLAUDE_CODE (auto mode denials, via the PermissionDenied hook).
- **Offline verification.** `export` produces a bundle with a signed checkpoint (count and head hash); `verify-export --fingerprint` detects edits, reordering, removal and truncation against a pinned key.
- **Pinned dependencies.** Atestra's private venv is held to `cryptography==51.0.1` and `mcp==2.3.0` and is rebuilt at session start if it drifts. Pins are checked daily against PyPI's security advisories and moved in a patch release when a fix is out (see README, Updates and patching) (for example after an upgrade from 0.3.0). A system Python is used only if its `cryptography` is 42 or newer.
- **Hook input never touches disk.** The launcher pipes it straight to the gateway; only the decision is buffered, inside the 0700 data folder.

## Known limitations

- **Same OS user.** The hook gateway, the agent keys and Claude Code run as the same user. The guard blocks direct and obvious attempts, but code Claude writes and then runs (a script that builds the path at run time, for example) can still reach the keys and database. Real isolation needs the gateway in a separate account or service; that is the top roadmap item.
- **Pattern rules.** Default rules are regular expressions over command text. Obfuscated or indirect commands (variables, `eval`, encoded strings, scripts written to disk and run later) can get past them.
- **Interactive refusals.** When you reject a call at Claude Code's own permission prompt, Claude Code runs no hook, so that decision has no closing receipt. `/atestra:audit` marks such calls "no result". Auto mode refusals are closed with REFUSED_BY_CLAUDE_CODE.
- **Timeouts on old Claude Code.** On versions without `onFailure`, a hook killed by Claude Code's own 15-second timeout lets the call through. Atestra's watchdog answers at 10 seconds to stay ahead of that, but a machine that is too overloaded to run the watchdog could still miss it. Use a current Claude Code.
- **Software keys only** (`software_demo_only`, `software_persistent_key`). There is no TPM or remote attestation in this release, and nothing here claims hardware assurance.
- **Organisation policy signatures need a pinned key.** With `ATESTRA_POLICY_KEY` or `policy-key.txt` set, only a policy the admin console's key signed applies, and anything else denies every call. Without a pin, an unsigned policy is protected only by being root-owned. A pinned machine accepts any version that key ever signed (no rollback protection yet). See [admin/README.md](admin/README.md#signed-policy-from-the-admin-console).
- **Users can turn it off.** Without managed settings, a user can disable the plugin or all hooks. Organisations should deploy it through managed settings (README, "Rolling it out to a team").
