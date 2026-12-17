variable "project_id" {
  type        = string
  description = "Google Cloud project to deploy into."
}

variable "region" {
  type    = string
  default = "europe-west1"
}

variable "admins" {
  type        = string
  description = "Emails (or @domain) that may publish policy and approve keys, comma-separated."
}

variable "auditors" {
  type        = string
  default     = ""
  description = "Emails (or @domain) with read-only access and evidence export, comma-separated."
}

variable "iap_members" {
  type        = list(string)
  description = "Who may reach the console through IAP, e.g. [\"group:ai-oversight@example.com\"]. Include every admin and auditor."
}

variable "retention_days" {
  type        = number
  default     = 190
  description = "Days every object is kept before it can be deleted. At least six months."
  validation {
    condition     = var.retention_days >= 183
    error_message = "Keep logs at least six months (183 days)."
  }
}

variable "lock_retention" {
  type        = bool
  default     = false
  description = "Lock the bucket's retention policy. Permanent: it can then never be shortened or removed."
}

variable "hsm" {
  type        = bool
  default     = false
  description = "Keep the policy signing key in a Cloud HSM instead of software."
}

variable "console_version" {
  type    = string
  default = "0.1.0"
}

variable "image" {
  type        = string
  default     = ""
  description = "Override the console image, e.g. one you built with Cloud Build."
}
