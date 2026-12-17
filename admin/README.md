# Admin starter kit

Starting settings for an organisation rolling Atestra out with Claude Code. There are two layers:

1. **Claude Code managed settings** ([managed-settings.json](managed-settings.json)) install Atestra for everyone, stop users switching it off, and set a few baseline permissions.
2. **An Atestra organisation policy** ([recommended](atestra-org-policy.recommended.json) or [strict](atestra-org-policy.strict.json)) adds rules on top of each user's own Atestra policy. It can only tighten: its rules are checked first, it can only deny or ask (never allow), its kill switch wins, and the lower call cap applies.

## Which policy to pick

| | Recommended | Strict |
| :- | :- | :- |
| For | Most teams, developers working day to day | Regulated work, shared or sensitive machines, first rollout to a cautious team |
| Calls per session | 1,000 | 300 |
| Denied | Turning off security controls, erasing history | Also `sudo`, privileged Docker, `chmod 777` |
| Asks a person first | `sudo`, uploading files with `curl`, `scp`/`rsync`/`sftp` to remote hosts, `nc`, privileged Docker, `chmod 777`, `DROP`/`TRUNCATE`, `git reset --hard`/`clean`/`filter-*`, cloud deletes, MCP tools from other servers | Every network tool, package installs, remote git, web fetch and search, cloud and infra tools, reading secrets files, MCP tools from other servers |

Atestra's own built-in defaults (no `rm -rf /`, no reading or writing keys and `.env` files, no editing Atestra itself) apply under both. Start with recommended; move to strict for teams that need it. Change the `version` field whenever you edit a policy, so receipts show which one applied.

## Rolling it out

1. **Managed settings.** Deploy `managed-settings.json` through your MDM or config tool to Claude Code's managed settings location (macOS `/Library/Application Support/ClaudeCode/managed-settings.json`, Linux `/etc/claude-code/managed-settings.json`). Check the [settings docs](https://code.claude.com/docs/en/settings) for your Claude Code version. If you already have a managed settings file, merge the keys in rather than replacing it.
2. **Organisation policy.** Copy the policy you chose to:
   - macOS: `/Library/Application Support/Atestra/policy.json`
   - Linux: `/etc/atestra/policy.json`

   Make it owned by root and not writable by users (`chown root`, `chmod 644`). Atestra reads it on every tool call, so changes apply straight away.
3. **Check it.** On a test machine, run `/atestra:policy` in Claude Code. It shows the organisation policy path and flags it if the file can't be read. If the file is broken, Atestra asks about every call rather than falling back to the user's own policy.

An installed file always wins over the `ATESTRA_ORG_POLICY` environment variable, which only applies on machines with no installed file (handy for trying a template on your own machine).

## Different rules for different teams

To give developers, data teams, contractors, auditors and others different limits without setting anyone up by hand, use [org mapping](../docs/ORG-MAPPING.md). It reads your identity provider's directory and generates one managed-settings configuration (Enterprise group settings) or one organisation policy file (MDM) per role, built on the files here.

## What the managed settings do

- Add the Atestra marketplace and force-enable the plugin (`enabledPlugins`).
- `allowManagedHooksOnly`: blocks user and project hooks, but hooks from force-enabled plugins still run, so a user's `disableAllHooks` can't switch Atestra off.
- `disableBypassPermissionsMode`: users can't start Claude Code with permission checks skipped.
- Deny reading `.env` files, SSH keys, cloud credentials and kube config; deny editing installed plugins and Claude Code settings.
- Ask before `git push`, `npm publish`, `terraform apply`/`destroy` and `kubectl apply`/`delete`.

## Limits to know

- **Same OS user.** Atestra runs as the same user as Claude Code. Its guard blocks direct attempts to read its keys or edit its files, but a script Claude writes and runs could still reach them. Root-owned org policy files are safe from that; the user's own policy and receipts are not. See [SECURITY.md](../SECURITY.md).
- **Pattern rules.** Rules match command text. They catch ordinary use and obvious attempts, not every possible way to write a command.
- **The org policy is not signed yet.** It is protected by file permissions. Admin-signed policy is on the roadmap.
- **Reporting.** Receipts stay on each machine. Export them with `sh scripts/run.sh export` and check them anywhere with `verify-export`. Central reporting is on the roadmap.

These files support evidence for logging and oversight controls; deploying them does not by itself make an organisation compliant with any standard.
