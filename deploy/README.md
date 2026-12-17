# Deploy the Atestra console in your own cloud

Each organisation runs its own console. Pick the template for where you already are:

| Where | Template | What it creates | How |
| :- | :- | :- | :- |
| **AWS** | [aws/](aws/README.md) | Fargate in your private subnets, internal load balancer with OIDC sign-in, S3 bucket with Object Lock, KMS signing key | One `aws cloudformation deploy` command |
| **Azure** | [azure/](azure/README.md) | Container Apps on a private virtual network with Entra ID sign-in, Blob container with an immutability policy, Key Vault key | **Deploy to Azure** button, or one `az` command |
| **Google Cloud** | [gcp/](gcp/README.md) | Cloud Run behind Identity-Aware Proxy, Cloud Storage bucket with a retention policy, Cloud KMS key | **Open in Cloud Shell**, then `terraform apply` |
| **One server** | [docker-compose/](docker-compose/README.md) | Console plus oauth2-proxy for any OIDC provider, local key file | `docker compose up` |

Every cloud template follows the same design:

```
 employees' machines ──(write-only key)──►  your bucket (write-once, 6+ months)
                                                 ▲ read            │ create-only under atestra-console/
 admins and auditors ─► your sign-in (IdP + MFA) ─► console ───────┘
                                                      │ sign only
                                                      ▼
                                          your key service (KMS / Key Vault)
```

- **Private.** The console has no public address (on Google Cloud, IAP checks every request before it reaches the console).
- **Your sign-in.** Okta, Entra ID or Google, with MFA enforced by your identity provider. The console only sees a signed identity.
- **Your keys.** The policy signing key is created in your key service and can't be exported. The console's identity can ask for signatures and nothing else.
- **Your logs.** Backups are write-once for at least six months (EU AI Act Art. 19 and 26(6) ask for six months or more). Machines get a credential that can only add new files.
- **Least privilege.** The console reads backups and can create, never overwrite or delete, its own records. Machines' credentials can't write the console's records: on Azure and Docker Compose they're in a separate container or volume, and on AWS and Google Cloud the machines' write permission covers only the `atestra/` prefix. The console also signs each of its records with the policy key and ignores any record it didn't sign.

After deploying:

1. Open the console and check **Settings**: it shows the storage, the policy key fingerprint and the managed-settings options for your machines. Write the fingerprint down somewhere the console can't change.
2. Create the machines' write-only credential (each template's README says how) and add the backup options to Atestra's entry in your Claude Code managed settings ([admin guide](../admin/REPORTING.md)).
3. Publish an organisation policy from **Policy**, download `policy.json`, and have your MDM install it at `/Library/Application Support/Atestra/policy.json` (macOS) or `/etc/atestra/policy.json` (Linux).

Atestra supports evidence for ISO/IEC 42001 and EU AI Act controls. Deploying it doesn't by itself make an organisation compliant with either.

## Public demo

The console has a read-only demo mode with generated sample data (`python -m atestra_console demo`). That is the only console anyone else hosts; never point a demo at real records.
