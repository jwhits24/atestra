# Atestra admin console, self-hosted in your Google Cloud project.
# Cloud Run behind Identity-Aware Proxy (Google sign-in, or Okta / Entra ID through your
# Cloud Identity or Workspace SSO, with your MFA rules), a write-once Cloud Storage bucket for
# machine backups, and a non-exportable Cloud KMS key that signs organisation policy.
#
#   terraform init && terraform apply -var project_id=... -var admins=you@example.com -var 'iap_members=["group:ai-oversight@example.com"]'

terraform {
  required_version = ">= 1.6"
  required_providers {
    google = { source = "hashicorp/google", version = ">= 7.0" }
    random = { source = "hashicorp/random", version = ">= 3.6" }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}

data "google_project" "this" {}

locals {
  apis    = ["run.googleapis.com", "iap.googleapis.com", "cloudkms.googleapis.com", "secretmanager.googleapis.com", "storage.googleapis.com", "artifactregistry.googleapis.com"]
  image   = var.image != "" ? var.image : "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.ghcr.repository_id}/jwhits24/atestra-console:${var.console_version}"
  bucket  = google_storage_bucket.logs.name
  service = "atestra-console"
}

resource "google_project_service" "apis" {
  for_each           = toset(local.apis)
  service            = each.value
  disable_on_destroy = false
}

# ---------------------------------------------------------------- storage

resource "google_storage_bucket" "logs" {
  name                        = "${var.project_id}-atestra-logs"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false
  retention_policy {
    retention_period = var.retention_days * 86400
    is_locked        = var.lock_retention
  }
  depends_on = [google_project_service.apis]
}

# Machines get an HMAC key for this account (gcloud storage hmac create, see the README).
resource "google_service_account" "machine_writer" {
  account_id   = "atestra-machine-writer"
  display_name = "Atestra machines: write new backups only"
}

resource "google_storage_bucket_iam_member" "machine_writer" {
  bucket = local.bucket
  role   = "roles/storage.objectCreator"
  member = "serviceAccount:${google_service_account.machine_writer.email}"
  condition {
    title      = "backups-prefix-only"
    expression = "resource.name.startsWith(\"projects/_/buckets/${local.bucket}/objects/atestra/\")"
  }
}

# ---------------------------------------------------------------- console identity

resource "google_service_account" "console" {
  account_id   = "atestra-console"
  display_name = "Atestra console"
}

resource "google_storage_bucket_iam_member" "console_read" {
  bucket = local.bucket
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${google_service_account.console.email}"
}

resource "google_storage_bucket_iam_member" "console_own_records" {
  bucket = local.bucket
  role   = "roles/storage.objectCreator"
  member = "serviceAccount:${google_service_account.console.email}"
  condition {
    title      = "console-records-only"
    expression = "resource.name.startsWith(\"projects/_/buckets/${local.bucket}/objects/atestra-console/\")"
  }
}

# ---------------------------------------------------------------- policy signing key

resource "google_kms_key_ring" "atestra" {
  name       = "atestra"
  location   = var.region
  depends_on = [google_project_service.apis]
}

resource "google_kms_crypto_key" "policy_signing" {
  name     = "policy-signing"
  key_ring = google_kms_key_ring.atestra.id
  purpose  = "ASYMMETRIC_SIGN"
  version_template {
    algorithm        = "EC_SIGN_P256_SHA256"
    protection_level = var.hsm ? "HSM" : "SOFTWARE"
  }
  lifecycle { prevent_destroy = true }
}

resource "google_kms_crypto_key_iam_member" "console_sign" {
  crypto_key_id = google_kms_crypto_key.policy_signing.id
  role          = "roles/cloudkms.signerVerifier"
  member        = "serviceAccount:${google_service_account.console.email}"
}

resource "google_kms_crypto_key_iam_member" "console_public_key" {
  crypto_key_id = google_kms_crypto_key.policy_signing.id
  role          = "roles/cloudkms.publicKeyViewer"
  member        = "serviceAccount:${google_service_account.console.email}"
}

# ---------------------------------------------------------------- form-protection secret

resource "random_password" "session" {
  length  = 48
  special = false
}

resource "google_secret_manager_secret" "session" {
  secret_id = "atestra-console-session"
  replication {
    auto {}
  }
  depends_on = [google_project_service.apis]
}

resource "google_secret_manager_secret_version" "session" {
  secret      = google_secret_manager_secret.session.id
  secret_data = random_password.session.result
}

resource "google_secret_manager_secret_iam_member" "console" {
  secret_id = google_secret_manager_secret.session.id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.console.email}"
}

# ---------------------------------------------------------------- image
# Cloud Run pulls from Artifact Registry, so this mirrors the public image from GitHub's registry.
# To build from source instead, set var.image (see the README).

resource "google_artifact_registry_repository" "ghcr" {
  repository_id = "ghcr"
  location      = var.region
  format        = "DOCKER"
  mode          = "REMOTE_REPOSITORY"
  remote_repository_config {
    description = "ghcr.io"
    docker_repository {
      custom_repository { uri = "https://ghcr.io" }
    }
  }
  depends_on = [google_project_service.apis]
}

# ---------------------------------------------------------------- console

resource "google_cloud_run_v2_service" "console" {
  name                = local.service
  location            = var.region
  ingress             = "INGRESS_TRAFFIC_ALL" # IAP checks every request before it reaches the console
  iap_enabled         = true
  deletion_protection = false
  template {
    service_account = google_service_account.console.email
    scaling {
      min_instance_count = 0
      max_instance_count = 2
    }
    containers {
      image = local.image
      ports { container_port = 8080 }
      resources {
        limits = { cpu = "1", memory = "1Gi" }
      }
      env {
        name  = "ATESTRA_AUTH"
        value = "iap"
      }
      env {
        name  = "ATESTRA_IAP_AUDIENCE"
        value = "/projects/${data.google_project.this.number}/locations/${var.region}/services/${local.service}"
      }
      env {
        name  = "ATESTRA_ADMINS"
        value = var.admins
      }
      env {
        name  = "ATESTRA_AUDITORS"
        value = var.auditors
      }
      env {
        name  = "ATESTRA_STORAGE"
        value = "gcs"
      }
      env {
        name  = "ATESTRA_BUCKET"
        value = local.bucket
      }
      env {
        name  = "ATESTRA_SIGNER"
        value = "gcp_kms"
      }
      env {
        name  = "ATESTRA_KMS_KEY_ID"
        value = "${google_kms_crypto_key.policy_signing.id}/cryptoKeyVersions/1"
      }
      env {
        name = "ATESTRA_SESSION_SECRET"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.session.secret_id
            version = "latest"
          }
        }
      }
      startup_probe {
        http_get { path = "/healthz" }
      }
    }
  }
  depends_on = [google_secret_manager_secret_iam_member.console, google_secret_manager_secret_version.session]
}

# IAP calls Cloud Run as its own service agent.
resource "google_cloud_run_v2_service_iam_member" "iap_invoker" {
  name     = google_cloud_run_v2_service.console.name
  location = var.region
  role     = "roles/run.invoker"
  member   = "serviceAccount:service-${data.google_project.this.number}@gcp-sa-iap.iam.gserviceaccount.com"
}

# Who may get past IAP at all. The console's own admin and auditor lists then decide what they can do.
resource "google_iap_web_cloud_run_service_iam_binding" "access" {
  project                = var.project_id
  location               = var.region
  cloud_run_service_name = google_cloud_run_v2_service.console.name
  role                   = "roles/iap.httpsResourceAccessor"
  members                = var.iap_members
}
