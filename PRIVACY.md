# Atestra privacy policy

Last updated: 17 December 2026

Atestra is an open-source (Apache-2.0) plugin for Claude Code. It runs entirely on your own machine. There is no Atestra service, account or server, and the project collects nothing from you.

## What Atestra records

To do its job, Atestra writes a signed receipt for each tool call Claude Code makes while the plugin is enabled. A receipt holds:

- the tool name and the decision (allowed, denied, or sent to you for approval) with its reason;
- a short summary of the call's input, at most 200 characters, with tokens, passwords, auth headers, URL credentials and private keys masked. For shell, file and web tools this is the command, file path, URL, search pattern or query. For other tools (for example MCP tools, or the Agent tool that starts a subagent) it is the first 200 characters of the call's arguments, which can include part of a task prompt or text the tool was given;
- the SHA-256 hash of the full input and of the tool's result, not the input or result itself;
- for a failed call, the first 300 characters of the error message, masked the same way;
- the working directory, the time, the Claude Code session ID and the session's agent ID.

It does not store tool output, Claude's replies or your conversation, and it never stores a file's full contents or a tool's full input beyond the 200-character summary above.

## Where it is stored and for how long

Receipts, keys and policy live in Claude Code's plugin data folder on your machine (`~/.claude/plugins/data/atestra-.../`). They stay there until you delete them. Claude Code deletes that folder when you uninstall the plugin, unless you uninstall with `--keep-data`.

## What leaves your machine

Nothing, by default. Atestra sends no telemetry and no analytics.

- **Package installs.** At session start, if a suitable Python package isn't already installed, Atestra downloads pinned versions of `cryptography` and `mcp` from the Python Package Index (pypi.org, files.pythonhosted.org). PyPI sees an ordinary download request.
- **Backups, reports and alerts, only if you or your administrator turn them on.** Atestra then sends receipts and report summaries to the destinations you configure: your own S3-compatible bucket (AWS, Google Cloud Storage, Cloudflare R2, Backblaze B2, Wasabi, DigitalOcean Spaces, MinIO), your own Azure Blob container, a folder you choose, your own mail server, or a Slack incoming webhook you created. Those destinations belong to you or your organisation, and their own terms and privacy policies apply. The credentials you enter are stored in Claude Code's credential store or a 0600 file in the plugin data folder, and are never written to receipts, reports or error messages.
- **Export.** `sh scripts/run.sh export` writes your receipts to a file you choose.

## Children

Atestra is a developer tool and is not intended for people under 18.

## Changes and contact

Changes to this policy are made in this file and recorded in the repository's history. Questions or concerns: open an issue at https://github.com/jwhits24/atestra/issues, or use GitHub's private **Report a vulnerability** button for anything sensitive.
