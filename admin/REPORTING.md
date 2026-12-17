# Daily reports, real-time logs and backups for your organization

This guide is for the admin who sets up Claude Code for employees. With one managed settings file, every new employee gets Atestra installed and switched on the first time they open Claude Code, and you get:

- **A daily report** by email and/or Slack for each machine: tool calls by decision, every denial and approval request with its reason, whether the receipt chain verifies, backup health, and a signed checkpoint.
- **A real-time action log** in Slack (and, if you want, batched email): denied calls and approval requests as they happen, or every call.
- **Backups of the signed receipt log** to your own storage: Amazon S3, Google Cloud Storage, Azure Blob Storage, Cloudflare R2, Backblaze B2, Wasabi, MinIO, or a synced folder.

Employees don't set anything up and can't switch reporting off.

Atestra records evidence. It doesn't by itself make a system compliant with ISO/IEC 42001 or the EU AI Act. It does produce the kind of records those ask for: event logs (ISO/IEC 42001 A.6.2.8), operational monitoring (A.6.2.6), and logs kept at least six months (EU AI Act Art. 19 and 26(6)).

## 1. Managed settings

Add a `pluginConfigs` block to the managed settings you deploy with the [starter kit](README.md) ([managed-settings.json](managed-settings.json)), through the claude.ai admin console (server-managed settings), your MDM, or a `managed-settings.json` file on each machine. [managed-settings.reporting.json](managed-settings.reporting.json) has just that block to merge in. All together it looks like this; replace the example values.

```json
{
  "extraKnownMarketplaces": {
    "atestra": {
      "source": { "source": "github", "repo": "jwhits24/atestra" },
      "autoUpdate": true
    }
  },
  "enabledPlugins": {
    "atestra@atestra": true
  },
  "allowManagedHooksOnly": true,
  "pluginConfigs": {
    "atestra@atestra": {
      "options": {
        "report_email_to": "it-security@example.com",
        "report_email_from": "atestra@example.com",
        "smtp_host": "smtp.office365.com",
        "smtp_port": 587,
        "smtp_security": "starttls",
        "smtp_username": "atestra@example.com",
        "smtp_password": "APP-PASSWORD",
        "slack_webhook_url": "https://hooks.slack.com/services/T000/B000/XXXX",
        "report_every_hours": 24,
        "realtime_events": "denied_and_approvals",
        "backup_type": "s3",
        "backup_target": "example-ai-audit-logs",
        "backup_region": "eu-central-1",
        "backup_access_key_id": "AKIA...",
        "backup_secret": "SECRET-ACCESS-KEY",
        "backup_object_lock_days": 190
      }
    }
  }
}
```

`allowManagedHooksOnly` blocks user and project hooks but keeps hooks from plugins your managed settings force-enable, so an employee's own `disableAllHooks` can't switch Atestra off (check your Claude Code version supports it). To install from the website instead of GitHub, use `"source": { "source": "url", "url": "https://atestra.io/marketplace.json" }`.

Leave out any section you don't want. With no `report_email_to`, no email; with no `slack_webhook_url`, no Slack; with `backup_type` left out or `none`, no backups. Restart Claude Code (or wait for managed settings to sync), then run `/atestra:report` on a test machine to see the settings it picked up and send a test report.

## 2. Options

| Option | What it does |
| :- | :- |
| `report_email_to` | Comma-separated recipients of the daily report |
| `report_email_from`, `smtp_host`, `smtp_port`, `smtp_security`, `smtp_username`, `smtp_password` | Mail server. `smtp_security` is `starttls` (port 587) or `ssl` (port 465) |
| `slack_webhook_url` | A Slack [incoming webhook](https://api.slack.com/messaging/webhooks) for one channel. Gets the daily report and the real-time log |
| `report_every_hours` | Report interval, default 24 (daily) |
| `realtime_events` | `off`, `denied`, `denied_and_approvals` (default) or `all` |
| `realtime_email` | `true` to also email the real-time log, batched at most every 5 minutes |
| `include_details` | `false` to leave commands and file paths out of reports and alerts (tool names and reasons stay). Secrets in commands are always masked |
| `readable_copies` | `true` (default) attaches a readable HTML report and a CSV of every tool call to the report email, and saves an `.html` and `.csv` next to each backup segment. `false` sends only the signed JSON |
| `machine_label` | How a machine appears in reports. Defaults to `user@hostname` |
| `backup_type` | `none`, `s3`, `azure_blob` or `folder` |
| `backup_target` | S3 bucket name, Azure container URL (`https://ACCOUNT.blob.core.windows.net/CONTAINER`, no token), or a folder path |
| `backup_region`, `backup_endpoint` | S3 region, and the endpoint for non-AWS services (see below) |
| `backup_prefix` | Folder inside the bucket, default `atestra/` |
| `backup_access_key_id`, `backup_secret` | S3 access key and secret, or for Azure a SAS token in `backup_secret` |
| `backup_object_lock_days` | With S3 Object Lock enabled on the bucket, each backup is write-once for this many days (GOVERNANCE mode) |
| `backup_every_hours` | Backup interval, default 24 |

### Storage providers

| Provider | `backup_type` | `backup_region` | `backup_endpoint` | Credentials |
| :- | :- | :- | :- | :- |
| Amazon S3 | `s3` | your region | blank | IAM access key with `s3:PutObject` on one bucket |
| Google Cloud Storage | `s3` | `auto` | `https://storage.googleapis.com` | HMAC key for a service account with object create only |
| Cloudflare R2 | `s3` | `auto` | `https://ACCOUNT_ID.r2.cloudflarestorage.com` | R2 API token, Object Write |
| Backblaze B2, Wasabi, DigitalOcean Spaces, MinIO | `s3` | the service's region | the service's S3 endpoint | Write-only application key |
| Azure Blob Storage | `azure_blob` | | | Container SAS token with Create and Write only |
| OneDrive, Dropbox, Google Drive, iCloud, a network share | `folder` | | | None: the sync client uploads |

## 3. What lands in your storage

Each backup is one gzipped JSON file:

```
atestra/<user@host>/<gateway key fingerprint>/<year>/<month>/receipts-<first>-<last>-<time>.json.gz
```

Every file holds the receipts since the previous one and a checkpoint signed by that machine's gateway key, and links to the file before it by hash. To check a machine's whole history offline, download its folder and run:

```
sh scripts/run.sh verify-export path/to/folder --fingerprint <gateway key fingerprint>
```

It reports VALID only if every file verifies and the files join into one unbroken chain from the first receipt, so a deleted or edited file is caught. Pin the fingerprint from the first report you received for that machine.

## 4. Credentials and what employees (and Claude) can see

- Claude Code passes plugin options to Atestra's hooks as environment variables. They are not in the environment of commands Claude runs.
- Atestra's built-in guard denies Claude's tools access to Claude Code's credential store (`~/.claude/.credentials.json`, Keychain lookups), to Atestra's data folder, and, while options are set, asks before Claude reads managed settings files.
- Settings you deliver as a `managed-settings.json` file are readable by the employee's own account, because Claude Code runs as that user. Treat these credentials as visible to employees. Use credentials that can only write: an S3 key limited to `s3:PutObject` on one bucket (with Object Lock so nothing can be overwritten), an Azure SAS with create and write only, a mail account that only sends, and a webhook for one Slack channel.
- Credentials never go into receipts, reports, alerts or error messages.

## 5. Limits

- Reports, backups and alerts run when Claude Code does: at session start and end, and right after a denial or approval request. A machine that doesn't use Claude Code sends nothing, and its report for the period goes out with its next session.
- The agent and the gateway run as the same OS user with software keys. Someone with that user's access can stop Atestra or delete its local data. Off-machine backups and reports are how you find out: a later checkpoint with fewer receipts, a missing backup file, or a machine that stops reporting.
- Hooks don't run in Claude on the web or the Claude apps' chat, only in Claude Code and Cowork on the employee's machine.
