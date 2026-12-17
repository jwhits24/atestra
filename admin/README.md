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

## Signed policy from the admin console

The [admin console](../console/README.md) signs every policy it publishes with your organisation's key (AWS KMS, Cloud KMS or Key Vault) and puts the signature inside the file under `_atestra_signature`. Atestra 1.4.0 and later checks it:

1. Install the signed `policy.json` from the console's Policy page at the organisation policy path, as above.
2. Pin the key. Copy the fingerprint from the console's Settings page and either add it to the `env` of your managed settings, or put it alone in `policy-key.txt` next to the installed `policy.json` (root-owned, like the policy):

   ```json
   { "env": { "ATESTRA_POLICY_KEY": "<policy key fingerprint>", "ATESTRA_ORG": "Example Co", "ATESTRA_CONSOLE_URL": "https://atestra.example.com" } }
   ```

Once a key is pinned, Atestra applies the organisation policy only if that key signed it. If the file is unsigned, edited after signing, signed by another key or unreadable, or a pin is malformed, **every tool call is denied** until it is fixed, and the reason points people at your console. If a key is pinned but no policy is installed yet, Atestra asks a person about every call. Pins only add requirements: if both are set, both must match. A signed policy that isn't pinned is still checked for tampering.

`/atestra:status` and `/atestra:policy` show the policy version, who signed it and when, and the pinned key; receipts record the policy version and key; daily reports show the same and flag a failed check.

### Settings your managed settings can pass

| `env` key | What it does |
| :- | :- |
| `ATESTRA_POLICY_KEY` | Fingerprint of the console's policy signing key. Turns on signature checks (above) |
| `ATESTRA_POLICY_PRESET` | `recommended` or `strict`: applies that shipped organisation policy on every machine with no file to install. Use it when you have no MDM. Stacks with an installed policy and can only tighten. An unknown name asks a person about every call |
| `ATESTRA_ROLE` | A role from [org mapping](../docs/ORG-MAPPING.md) |
| `ATESTRA_ORG` | Your organisation's name, recorded in receipts and shown in status and reports |
| `ATESTRA_CONSOLE_URL` | Your console's `https://` address, shown in status and reports and in the message people see when a policy check fails |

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
- **Signed policy needs a pin.** Without `ATESTRA_POLICY_KEY` or `policy-key.txt`, an unsigned org policy still applies and is protected only by file permissions. Pin the key once your signed policy is installed.
- **No rollback protection yet.** A pinned machine accepts any policy your key ever signed, including an older one. Only root can install the file, so this matters only if your MDM or a root user installs an old version.
- **Reporting.** By default receipts stay on each machine. To get a daily report and a real-time log by email or Slack, and backups to your own cloud storage, add the plugin options in [REPORTING.md](REPORTING.md) to the same managed settings.

These files support evidence for logging and oversight controls; deploying them does not by itself make an organisation compliant with any standard.
