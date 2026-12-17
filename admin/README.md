# Admin starter kit

Starting settings for an organisation rolling Atestra out with Claude Code. There are two layers:

1. **Claude Code managed settings** ([managed-settings.json](managed-settings.json)) install Atestra for everyone, stop users switching it off, and set a few baseline permissions.
2. **An Atestra organisation policy** ([recommended](atestra-org-policy.recommended.json) or [strict](atestra-org-policy.strict.json)) adds rules on top of each user's own Atestra policy. It can only tighten: its rules are checked first, it can only deny or ask (never allow), its kill switch wins, and the lower call cap applies.

Optionally, a third: **reporting and backups** ([REPORTING.md](REPORTING.md)), set as plugin options in the same managed settings.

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

- Add the Atestra marketplace with auto-update on, and force-enable the plugin (`enabledPlugins`).
- `allowManagedHooksOnly`: blocks user and project hooks, but hooks from force-enabled plugins still run, so a user's `disableAllHooks` can't switch Atestra off.
- `disableBypassPermissionsMode`: users can't start Claude Code with permission checks skipped.
- Deny reading `.env` files, SSH keys, cloud credentials and kube config; deny editing installed plugins and Claude Code settings.
- Ask before `git push`, `npm publish`, `terraform apply`/`destroy` and `kubectl apply`/`delete`.

## Updates

Atestra ships fixes as patch releases (1.1.1, 1.1.2, ...), prepared by a daily check and reviewed by a maintainer before they merge. Each release is tagged `v<version>` on GitHub with its changelog. Pick one of two ways to take them:

- **Follow patch releases (default in `managed-settings.json`).** `"autoUpdate": true` on the managed marketplace entry makes Claude Code refresh it in the background and update Atestra when a new version is out. Users can't turn this off, because the managed entry sets it. New versions load at the next session start, or after `/reload-plugins`.
- **Pin a release and move it yourself.** Add a `ref` to the managed source and set `"autoUpdate": false`, for example `"source": { "source": "github", "repo": "jwhits24/atestra", "ref": "v1.1.0" }`. When you have reviewed a newer release, change the `ref`. If you also use `strictKnownMarketplaces`, its entry must carry the same `ref`.

To run two channels (an early group on patch releases and everyone else on a pinned tag), give each group its own managed settings, as Claude Code's [organisation plugin docs](https://code.claude.com/docs/en/plugins/org#assign-release-channels-to-user-groups) describe. Any user can run `/atestra:update` to see their installed version, the latest release, and whether the installed Python packages have known advisories.

## Limits to know

- **Same OS user.** Atestra runs as the same user as Claude Code. Its guard blocks direct attempts to read its keys or edit its files, but a script Claude writes and runs could still reach them. Root-owned org policy files are safe from that; the user's own policy and receipts are not. See [SECURITY.md](../SECURITY.md).
- **Pattern rules.** Rules match command text. They catch ordinary use and obvious attempts, not every possible way to write a command.
- **The org policy is not signed yet.** It is protected by file permissions. Admin-signed policy is on the roadmap.
- **Reporting.** By default receipts stay on each machine. To get a daily report and a real-time log by email or Slack, and backups to your own cloud storage, add the plugin options in [REPORTING.md](REPORTING.md) to the same managed settings.

These files support evidence for logging and oversight controls; deploying them does not by itself make an organisation compliant with any standard.
