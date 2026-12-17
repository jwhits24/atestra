# Atestra for Claude Code

[![CI](https://github.com/jwhits24/atestra/actions/workflows/ci.yml/badge.svg)](https://github.com/jwhits24/atestra/actions/workflows/ci.yml) [![CodeQL](https://github.com/jwhits24/atestra/actions/workflows/codeql.yml/badge.svg)](https://github.com/jwhits24/atestra/actions/workflows/codeql.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/jwhits24/atestra/badge)](https://scorecard.dev/viewer/?uri=github.com/jwhits24/atestra) [![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18323/badge)](https://www.bestpractices.dev/projects/18323) ![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue) ![Security: not independently audited](https://img.shields.io/badge/security-not%20independently%20audited-yellow)

![Atestra demo: Claude Code tool calls are allowed, denied or sent for approval, each decision becomes a signed receipt, and editing a receipt makes verification fail](site/public/demo/atestra-demo.gif)

<sub>Real output from the plugin's hooks (no edits). Recorded with [docs/demo/record.py](docs/demo/record.py), which sends the same hook JSON Claude Code sends; [text transcript](site/public/demo/transcript.txt).</sub>

Verifiable authority for your coding agent. Atestra puts an authorization gateway in front of every tool call Claude Code makes:

1. The call (tool name, exact arguments) becomes a challenge-bound action signed by the session's agent key.
2. The gateway checks the signature, a single-use 60-second nonce, revocation, and a policy the agent is not allowed to edit.
3. The decision (ALLOWED, DENIED, or sent to you for approval) is written as an ECDSA P-256 signed, hash-linked receipt.
4. After the tool runs, a second receipt binds the SHA-256 of its result.

Atestra only ever narrows what Claude can do. An ALLOWED call still goes through Claude Code's normal permission prompts. If Atestra itself crashes, hangs or gets malformed input, the call goes to you for approval; it is never silently let through.

## Install

In Claude Code:

```
/plugin marketplace add jwhits24/atestra
/plugin install atestra@atestra
```

Then restart Claude Code (or run `/reload-plugins`). Works in Claude Code and Cowork (hooks don't run in claude.ai chat). Requires Python 3.9+, which macOS and most Linux systems already have.

## Try it with mock procurement tools

The plugin adds an `atestra` MCP server with mock procurement tools (`list_vendors`, `list_purchase_orders`, `create_purchase_order`, `cancel_purchase_order`, `atestra_status`). Each call is signed by the agent, checked by a gateway that runs as its own process over mutual TLS, and written to a signed receipt. Only the gateway can reach the mock procurement service. Try asking Claude:

> List our vendors, then order $300 of laptop docks from approved-supplier, $100 of gift cards from unvetted-traders, and $9,000 of servers.

One order goes through and two are denied with reasons. Nothing real is purchased. In Claude Code the tools appear as `mcp__plugin_atestra_atestra__<tool>`. The MCP tools need Python 3.10+; the hooks work on 3.9+.

## Commands

- `/atestra:audit` shows this session's receipts and whether the chain verifies.
- `/atestra:verify` checks every receipt signature and hash link across all sessions.
- `/atestra:policy` shows the active policy and how to change it.
- `/atestra:status` shows setup state, the kill switch and the gateway key fingerprint.
- `/atestra:update` checks whether a newer Atestra release is out and whether its Python packages have known security advisories, and tells you how to update. It only reads; it never updates anything itself.
- `/atestra:report` shows backup, report and real-time alert health, and queues a report and backup now.

## Backups, daily reports and real-time alerts

Atestra can send its signed receipt log off the machine, so an admin keeps a copy Claude can't edit:

- **Backups** to Amazon S3, Google Cloud Storage, Azure Blob Storage, Cloudflare R2, Backblaze B2, Wasabi, MinIO, or a synced OneDrive, Dropbox, Google Drive or iCloud folder. Each upload is a signed segment that links to the one before it; `verify-export FOLDER` checks the whole history offline and catches a missing or edited file. S3 Object Lock is supported for write-once retention.
- **Daily reports** by email and/or Slack: calls by decision, every denial and approval request with its reason, chain status, backup health and a signed checkpoint.
- **A real-time action log** in Slack (and optionally batched email): denials and approval requests as they happen, or every call.

What they look like (recorded from a sample session; every message is the exact text Atestra sent, shown in generic chat and mail windows rather than a real workspace, see [docs/demo/reports](docs/demo/reports)):

| Real-time Slack alerts | Email reports | Daily report page |
| --- | --- | --- |
| ![Atestra posting denials and approval requests to a chat channel as they happen, then the daily report](site/public/demo/atestra-slack-alerts.gif) | ![Atestra's real-time emails arriving in an inbox, then the daily report email with its attachments](site/public/demo/atestra-email-reports.gif) | ![The daily report's HTML page: record intact, totals, calls that need a look, and every tool call](site/public/demo/atestra-daily-report.gif) |

All of it is off until someone sets it up. **Organizations** set it once for everyone in Claude Code managed settings, together with installing the plugin, so a new employee gets it with no setup and can't turn it off: see [admin/REPORTING.md](admin/REPORTING.md). **Individuals** use `/plugin`, select Atestra, Configure options, or run `sh scripts/run.sh delivery-setup` in their own terminal. Credentials are never written to receipts, reports or errors, and Atestra's guard keeps Claude away from where they are stored. Uploads and email use only Python's standard library.

## Verify an audit trail offline

```
sh scripts/run.sh export > receipts.json
sh scripts/run.sh verify-export receipts.json --fingerprint <gateway key fingerprint from /atestra:status>
```

The export carries the gateway's public key and a signed checkpoint (receipt count and head hash). `verify-export` needs only Python and the `cryptography` package, so an auditor can run it on their own machine. Pin the fingerprint: anyone who controls the gateway key can re-sign a whole chain, so record the fingerprint (and, from time to time, the count and head that `/atestra:verify` prints) somewhere Claude can't write.

## Check a release

Each GitHub release attaches the plugin zip with a checksum and signed build provenance (GitHub artifact attestations, signed with Sigstore). The zip is a reproducible build, so the copy atestra.io serves for the same version has the same SHA-256. To confirm a zip was built by this repository's release workflow:

```
gh attestation verify atestra-plugin-<version>.zip --repo jwhits24/atestra
```

The repository also runs CodeQL and [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/jwhits24/atestra), and holds the [OpenSSF Best Practices](https://www.bestpractices.dev/projects/18323) passing badge (a self-assessment against a public checklist). These are automated checks of the code and the project's practices. They are not a security audit, and Atestra has not had one.

## Default policy

Denied: recursive delete of `/` or `~`, piping a download into a shell, force pushes, raw disk writes, writes to `.env`, keys and cloud credentials (by the file tools, shell redirection, `tee`, `cp`, `mv`, `install` or `ln`), and any attempt to touch Atestra's own policy, keys, receipts or installed code, in the common spellings (absolute, `~`, `$HOME`, any letter case, split by quotes, or reached by a wildcard, following the shell's own rules for `cd`, braces and dot-files). Sent to you for approval: anything that could switch Atestra off (`claude plugin disable/uninstall`, edits to `.claude/settings*.json`, `~/.claude.json` or `.claude/atestra.json`, `disableAllHooks`), `git push`, package publishes, `terraform apply/destroy`, `kubectl apply/delete`, production deploys, and anything that reads or touches private keys or cloud credentials. Reading `.env` is allowed.

These guard rules are built in and can't be removed by editing the policy. A policy rule that is broken (bad regex or wrong type) sends calls to you rather than being skipped.

Edit `policy.json` in the plugin data folder (path shown by `/atestra:policy`). A repository can add deny or ask rules in `.claude/atestra.json`; it can never loosen your policy. Set `"revoked": true` to deny every tool call.

## What it runs, stores and sends

- **Runs:** `scripts/run.sh` (a POSIX shell launcher) and `scripts/atestra.py` (readable Python, the whole gateway) on every tool call, as PreToolUse and PostToolUse hooks. Typical overhead is a fraction of a second per call.
- **Runs, for the MCP tools:** `server/atestra_mcp.py` (stdio MCP server), which starts the gateway (`server/service.py`) and the mock procurement service (`server/downstream.py`) as two local processes on random localhost ports with mutual TLS, and stops them when it exits.
- **Installs:** at session start, if no suitable Python is found, it creates a venv in the plugin data folder (`${CLAUDE_PLUGIN_DATA}/venv`) and runs `pip install cryptography==51.0.1`, then `pip install "mcp==2.3.0"` for the MCP tools, from PyPI (pypi.org, files.pythonhosted.org). Apart from that, the plugin reaches the network only for backups, reports and alerts you set up (below). The MCP services listen on localhost only.
- **Stores, locally only:** the MCP gateway's local PKI, registry, receipts and mock orders under `${CLAUDE_PLUGIN_DATA}/server/`; `policy.json`, a gateway receipt-signing key, one agent key per Claude Code session (PEM, file mode 0600), and `atestra.db` (SQLite) holding receipts. Receipts include the tool name, a short summary of its input (the command, file path, URL or query; for other tools, such as MCP tools or the Agent tool, the first 200 characters of its arguments, which can include part of a prompt; tokens, passwords, bearer headers and private keys are masked), the SHA-256 of the full input, and the SHA-256 of the tool's result. Full file contents and tool output are not stored.
- **Installs:** at session start, if no suitable Python is found, it creates a venv in the plugin data folder (`${CLAUDE_PLUGIN_DATA}/venv`) and runs `pip install cryptography==51.0.1`, then `pip install "mcp==2.3.0"` for the MCP tools, from PyPI (pypi.org, files.pythonhosted.org). Apart from that, the plugin reaches the network only for backups, reports and alerts you set up (below), and for `/atestra:update` when you run it. The MCP services listen on localhost only.
- **Checks for updates, only when you run `/atestra:update`:** reads the latest version number from raw.githubusercontent.com and asks pypi.org for advisories against the installed `cryptography` and `mcp` versions. It sends no data about you or your receipts.
- **Stores, locally only:** the MCP gateway's local PKI, registry, receipts and mock orders under `${CLAUDE_PLUGIN_DATA}/server/`; `policy.json`, a gateway receipt-signing key, one agent key per Claude Code session (PEM, file mode 0600), and `atestra.db` (SQLite) holding receipts. Receipts include the tool name, a short summary of its input (the command or file path, with tokens, passwords, bearer headers and private keys masked), the SHA-256 of the full input, and the SHA-256 of the tool's result. Full file contents and tool output are not stored.
- **Sends:** nothing by default. No telemetry, no accounts, no Atestra servers. If you or your admin turn on backups, reports or the real-time log, Atestra sends receipts and summaries only to the storage, mail server and Slack webhook configured, and records each send as a receipt. Otherwise your audit log leaves your machine only if you export it with `sh scripts/run.sh export`.
- **Network hosts:** PyPI (`pypi.org`, `files.pythonhosted.org`) for the pinned installs above. Only if you set them up: your S3-compatible storage (`*.amazonaws.com`, `storage.googleapis.com`, `*.r2.cloudflarestorage.com`, `*.backblazeb2.com`, `*.wasabisys.com`, `*.digitaloceanspaces.com`, or the endpoint you enter), your Azure Blob container (`*.blob.core.windows.net`), your Slack webhook (`hooks.slack.com`) and your mail server. These are listed under `network.hosts` in `plugin.json`.
- **Keeps data:** until you delete it. Claude Code removes the plugin data folder when you uninstall Atestra (unless you pass `--keep-data`).

Full details are in [PRIVACY.md](PRIVACY.md).

## Rolling it out to a team

Claude Code's managed settings can install Atestra for everyone and stop users from switching it off:

```json
{
  "extraKnownMarketplaces": { "atestra": { "source": { "source": "github", "repo": "jwhits24/atestra" }, "autoUpdate": true } },
  "enabledPlugins": { "atestra@atestra": true },
  "allowManagedHooksOnly": true
}
```

With `allowManagedHooksOnly`, user, project and ordinary plugin hooks are blocked, but hooks from plugins force-enabled in managed `enabledPlugins` still run, so Atestra keeps working and a user's own `disableAllHooks` can't turn it off. Ready-made files, including recommended and strict organisation policies, are in [admin/](admin/README.md). See Claude Code's [settings](https://code.claude.com/docs/en/settings) and [hooks](https://code.claude.com/docs/en/hooks-reference) docs; check your Claude Code version supports these keys before relying on them.

For hundreds of people, don't set permissions by hand: [org mapping](docs/ORG-MAPPING.md) gives each person a role (developer, data, platform, security, business, auditor, contractor, restricted) from your identity provider's groups and attributes, and writes the per-group managed settings that deliver it. Joiners, movers and leavers follow your IdP through SCIM.

To add daily reports, the real-time log and backups for every employee in the same file, see [admin/REPORTING.md](admin/REPORTING.md).

## Admin console

For organisations: a self-hosted [console](console/README.md) that each company runs in its own AWS, Azure or Google Cloud account, behind its own sign-in (Okta, Entra ID or Google, with MFA). It reads the signed backups machines upload to your bucket, flags machines whose history is broken, restarted or stale, shows the audit log, signs organisation policy with a key in your cloud's key service (machines that pin that key refuse any policy it didn't sign), and exports an evidence pack an auditor can check offline. Templates for each cloud and for a single server are in [deploy/](deploy/README.md). Nobody else hosts your data; the only shared console is a read-only demo with sample data.
## Updates and patching

Atestra is patched on a daily cycle:

1. **Every day**, a GitHub Actions job ([daily-maintenance.yml](.github/workflows/daily-maintenance.yml)) checks the pinned Python packages against PyPI's security advisories, looks for new releases of them and of Claude Code, and runs the whole test suite against the newest dependencies. Findings go to one tracking issue labelled `maintenance`.
2. **A scheduled Claude Code session** follows [maintenance/DAILY-ROUTINE.md](maintenance/DAILY-ROUTINE.md): when something needs fixing it moves the pin or makes the fix, bumps the patch version with [maintenance/bump.py](maintenance/bump.py), runs every test, and opens a pull request. It never merges, never weakens a test or a rule, and never adds a dependency or network call.
3. **A maintainer reviews and merges.** The merge tags a release (`v1.1.1` and so on) and the site rebuilds the plugin zip.
4. **Your copy updates** the next time Claude Code refreshes the marketplace. Claude Code only updates a plugin when its version changes, so every fix ships as a new patch version.

To get patches on your own machine, turn on auto-update for the `atestra` marketplace under `/plugin` → **Marketplaces**, or run `claude plugin marketplace update atestra` and `claude plugin update atestra@atestra`, then `/reload-plugins`. On the next session start Atestra rebuilds its private venv on the new pins. Run `/atestra:update` at any time to see where you stand.

Admins choose between following patch releases automatically or pinning a release tag and moving it deliberately; see [admin/README.md](admin/README.md#updates).

## Roadmap

Atestra is an open research project, not a product. Where it's headed, roughly in order:

1. **Isolation.** Run the hook gateway as its own process (as the MCP gateway already does) under a separate OS user, so Claude's shell can't reach its keys.
2. **Hardware-held keys.** Validate TPM-backed signing on real Linux hardware, with proper key certification. Until that's tested, nothing here claims hardware assurance.
3. **More agents.** The same gateway in front of other agents and real MCP servers, not just Claude Code.
4. **Human approvals and enforced policy signatures.** The [admin console](console/README.md) now signs policy with an off-machine key and exports evidence; next, the plugin checks that signature itself, and per-machine revocation. An optional in-app status band (a Claude Code mod) that shows on/off, this session's counts and chain state, fed by `run.sh status-json`.
5. **Independent adversarial review.**

Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## What this is and isn't

Atestra is open source (Apache-2.0). In this plugin the agent signer and the gateway run on the same machine as the same user with software keys (`software_demo_only`). That demonstrates the protocol, enforced policy and tamper-evident audit trail; it is not a process isolation boundary, it makes no hardware (TPM) claim, and it has not had a security audit. Pattern rules catch obvious cases, not every way to express a command. Don't rely on it as your only safeguard.
