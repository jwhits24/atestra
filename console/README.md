# Atestra admin console

A small web app each organisation runs **in its own cloud**. It reads the signed receipt backups that Atestra uploads from every machine to your storage, checks them, and gives admins and auditors one place to see what AI agents did, publish a signed organisation policy, and export evidence.

There is no Atestra server in the middle. Your logs stay in your bucket, your signing key stays in your cloud's key service, and people sign in through your own identity provider with your MFA rules.

To deploy it, pick a template in [deploy/](../deploy/README.md). To look around first, run the demo with sample data:

```
pip install -r console/requirements.txt
cd console && python -m atestra_console demo      # http://127.0.0.1:8080
```

`requirements.txt` and `requirements-cloud.txt` list the direct pins. CI and the container image install from hash-locked copies (`requirements-lock.txt`, `requirements-image-lock.txt`) with `pip install --require-hashes`. After changing a pin, rebuild them with the `uv pip compile` command at the top of each lock file.

## What it does

| Page | What you get |
| :- | :- |
| Overview | Machines, how many need attention, tool calls and denials in the last 7 days, current policy |
| Machines | One row per machine and gateway key. **Healthy** means its backups verify as one unbroken signed chain from receipt 1, its key is approved, and it backed up recently. **Broken** names the first problem (edited receipt, missing backup, wrong key). **New key** flags a machine whose history restarted; an admin approves it. **Stale** means no backup for 48 hours |
| Audit log | Every receipt from verified backups: search, filter by decision or machine, CSV download (formula-safe) |
| Policy | Edit the organisation policy, check it the way the plugin will read it, sign it with your cloud key and publish a new numbered version. Download `policy.json` for your MDM. Emergency stop publishes a version with `"revoked": true` |
| Evidence | One zip with every backup file, a verification report, every signed policy, admin activity and a control index for ISO/IEC 42001 and the EU AI Act, with instructions to check it all offline |
| Admin activity | Every publish, key approval and export, written as its own create-only record |
| Settings | Storage, signing key fingerprint, sign-in mode, roles, and the managed-settings options that point machines at this storage |

Roles: **admins** (`ATESTRA_ADMINS`) can publish policy and approve keys; **auditors** (`ATESTRA_AUDITORS`) can view and export. Anyone else who gets past sign-in is refused. Entries are emails or `@domain`.

## How it keeps its own records honest

- **Stateless.** Everything comes from your storage: machine backups under `atestra/`, the console's own records under `atestra-console/` (policies, key approvals, activity). Restart or redeploy it at will.
- **Machines can't write the console's records.** Keep them where machines' credentials don't reach: a separate container or folder (`ATESTRA_CONSOLE_STORAGE`, as the Azure and Docker Compose templates do), or the same bucket with machines limited to the `atestra/` prefix (as the AWS and Google Cloud templates do).
- **Only what your key signed counts.** Every policy version, key approval and activity record is signed with your organisation's policy key. A policy signed by any other key is never current or downloadable, a forged approval never approves a key, and the Overview and Admin activity pages flag anything unsigned.
- **Create-only writes.** The console never overwrites or deletes. Each template gives it write access to `atestra-console/` only and turns on write-once retention, so even a compromised console can't rewrite history.
- **Nothing trusted until it verifies.** Every backup file must verify on its own before it counts, so an unsigned or malformed file can only mark its machine broken; it can't change a fingerprint, a backup time or the rest of the organisation's view. On S3 the console reads each file's first version and flags any file whose content was replaced later. A machine's first key is approved automatically only if that machine has never had an approved key and shows exactly one; any other key waits for an admin.
- **Signed policy.** Each version carries an `_atestra_signature` block (ECDSA P-256 from AWS KMS, Cloud KMS or Key Vault). Machines check it when you pin the key (Settings shows the managed-settings `env` to add). Check any copy offline:

  ```
  python -m atestra_console verify-policy policy.json --fingerprint <policy key fingerprint from Settings>
  ```

- **No scripts in the pages**, so the Content-Security-Policy forbids them. Every change is a POST with a per-user token and a same-origin check.

## Configuration

Set by your deployment template as environment variables.

| Variable | Values |
| :- | :- |
| `ATESTRA_AUTH` | `alb` (AWS load balancer OIDC), `iap` (Google IAP), `easyauth` (Azure Container Apps), `proxy` (oauth2-proxy), `demo` |
| `ATESTRA_ADMINS`, `ATESTRA_AUDITORS` | Comma-separated emails or `@domain` |
| `ATESTRA_ALB_ARN`, `AWS_REGION` | For `alb`: the load balancer whose signature is accepted |
| `ATESTRA_IAP_AUDIENCE` | For `iap`: `/projects/NUMBER/locations/REGION/services/SERVICE` |
| `ATESTRA_PROXY_HEADER` | For `proxy`: header with the signed-in email, default `X-Forwarded-Email` |
| `ATESTRA_STORAGE` | `s3`, `gcs`, `azure_blob` or `folder` |
| `ATESTRA_BUCKET`, `ATESTRA_S3_REGION`, `ATESTRA_S3_ENDPOINT` | Bucket (S3 and GCS); region and endpoint for S3-compatible services |
| `ATESTRA_AZURE_CONTAINER_URL` | `https://ACCOUNT.blob.core.windows.net/CONTAINER` |
| `ATESTRA_STORAGE_PATH` | For `folder`, default `/data` |
| `ATESTRA_CONSOLE_STORAGE` and `ATESTRA_CONSOLE_BUCKET`, `ATESTRA_CONSOLE_AZURE_CONTAINER_URL`, `ATESTRA_CONSOLE_STORAGE_PATH` | Optional separate storage for the console's own records, same forms as above. Default: the backups storage |
| `ATESTRA_SIGNER` | `aws_kms`, `gcp_kms`, `azure_keyvault`, or `file` (local trials only). This key is also the console's root of trust: changing it makes earlier records show as unsigned |
| `ATESTRA_KMS_KEY_ID` | KMS key ARN, Cloud KMS key version name, or Key Vault key URL |
| `ATESTRA_SESSION_SECRET` | Secret for form tokens; the templates generate it |
| `ATESTRA_BACKUP_PREFIX`, `ATESTRA_CONSOLE_PREFIX` | Defaults `atestra/` and `atestra-console/` |
| `ATESTRA_STALE_HOURS`, `ATESTRA_REFRESH_SECONDS` | Defaults 48 and 60 |
| `ATESTRA_ORG`, `ATESTRA_CONSOLE_URL` | Optional. Copied into the managed-settings `env` shown on Settings, so machines' receipts, status and reports name your organisation and link back here |

Cloud credentials come from the platform's workload identity (ECS task role, Cloud Run service account, Azure managed identity). The console never needs a stored key.

## Limits

- **Machines vouch for themselves.** Each machine's gateway key is a software key on that machine. The console proves a machine's history wasn't edited after upload and shows when a history restarts; it can't prove a machine's records are complete if someone with that machine's account stops Atestra. Gaps and stale machines are how that shows up.
- **The write credential is shared.** Machines upload with one write-only key that employees can read from managed settings. With write-once storage they can't change or delete backups, and they can't write the console's records, but they could upload junk that shows up as a broken machine or a new machine with a self-made key. Investigate anything unexpected.
- **Policy reaches machines through your MDM.** Machines that pin your policy key (`ATESTRA_POLICY_KEY` in managed settings, shown on Settings, or `policy-key.txt`) refuse any policy your key didn't sign and deny every call until a good one is installed; see [admin/README.md](../admin/README.md#signed-policy-from-the-admin-console). Emergency stop takes effect when your MDM installs the new file. Without MDM, `ATESTRA_POLICY_PRESET` applies a shipped preset, but a custom policy still needs a file on each machine. A pinned machine accepts any version your key signed, so it does not stop an old version being reinstalled.
- **Scale.** The console reads every backup into memory on start and every minute after. That suits hundreds of machines, not tens of thousands.
- **Tested** against generated backups and real plugin backups, with the local signer, and AWS KMS against a local emulator. It has not yet been run against live AWS, Google Cloud or Azure, and has not had a security audit.
