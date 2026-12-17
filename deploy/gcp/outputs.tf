output "console_url" {
  value       = google_cloud_run_v2_service.console.uri
  description = "Open this; IAP signs you in."
}

output "backup_bucket" {
  value       = google_storage_bucket.logs.name
  description = "backup_target for the plugin's managed settings."
}

output "machine_writer_hmac_command" {
  value       = "gcloud storage hmac create ${google_service_account.machine_writer.email}"
  description = "Run once; put the access ID and secret in the plugin's managed settings."
}

output "policy_signing_key" {
  value = "${google_kms_crypto_key.policy_signing.id}/cryptoKeyVersions/1"
}
