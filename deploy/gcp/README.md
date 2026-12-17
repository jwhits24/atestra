# Atestra console on Google Cloud

[main.tf](main.tf) is a Terraform configuration. It creates:

- **Console:** a Cloud Run service with Identity-Aware Proxy turned on. IAP signs people in with their Google identity (including Okta or Entra ID users through your Cloud Identity or Workspace SSO, with your MFA rules) and checks every request before it reaches the console. The console verifies IAP's signed header, issuer and audience.
- **Logs:** a Cloud Storage bucket with uniform access, public access prevention and a retention policy (default 190 days; optionally locked).
- **Machines' account:** a service account that can only create objects under `atestra/`.
- **Policy signing key:** a Cloud KMS `EC_SIGN_P256_SHA256` key (optionally in Cloud HSM). The console's service account can only sign and read the public key.
- **Image:** an Artifact Registry remote repository that mirrors the public console image from ghcr.io, since Cloud Run pulls from Artifact Registry.

## Deploy

[![Open in Cloud Shell](https://gstatic.com/cloudssh/images/open-btn.svg)](https://shell.cloud.google.com/cloudshell/editor?cloudshell_git_repo=https://github.com/jwhits24/atestra&cloudshell_workspace=deploy/gcp)

```
terraform init
terraform apply \
  -var project_id=my-project -var region=europe-west1 \
  -var admins=security-lead@example.com -var auditors=@example.com \
  -var 'iap_members=["group:ai-oversight@example.com"]'
```

If your project has no organisation, configure an OAuth consent screen and client for IAP first (Google's IAP docs explain how).

Then:

1. Create the machines' HMAC key with the `machine_writer_hmac_command` output. Put the access ID and secret in Atestra's managed settings with `backup_type: s3`, `backup_target: <backup_bucket>`, `backup_region: auto`, `backup_endpoint: https://storage.googleapis.com`.
2. Open the `console_url` output and follow [the steps after deploying](../README.md).

## Notes

- `lock_retention = true` is permanent: the retention period can then never be shortened or removed, and the bucket can't be deleted until every object has aged out.
- To build the image yourself: `gcloud builds submit --tag REGION-docker.pkg.dev/PROJECT/REPO/atestra-console:0.1.0 -f console/Dockerfile .` from the repository root (or use Cloud Build with a `cloudbuild.yaml`), then `-var image=...`.
