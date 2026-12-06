locals {
  # Every API the lab needs, from ONE file shared with scripts/bootstrap.py and the docs.
  required_apis = yamldecode(file("${path.module}/required_apis.yaml")).apis
  services = [for a in local.required_apis : a.service
  if lookup(a, "when", "always") == "always" || (lookup(a, "when", "") == "schedule" && var.simulation_schedule != "") || (lookup(a, "when", "") == "budget" && var.billing_account != "")]
  # Firestore "folders" for security logs; each gets a TTL policy on expire_at.
  # The kill-state collections get one too: only simulation docs carry expire_at there, so
  # live kills and quarantines never expire.
  log_collections = ["sec_events", "sec_decisions", "sec_alerts", "sec_eval_runs",
  "sec_sessions", "sec_users", "sec_kills", "sec_control"]
}

resource "google_project_service" "enabled" {
  for_each           = toset(local.services)
  service            = each.value
  disable_on_destroy = false
}

# ---------------------------------------------------------------- Firestore
resource "google_firestore_database" "lab" {
  name                    = local.names.db # a named database, never "(default)" (naming.tf)
  location_id             = var.firestore_location
  type                    = "FIRESTORE_NATIVE"
  delete_protection_state = "DELETE_PROTECTION_DISABLED"
  deletion_policy         = "DELETE"
  depends_on              = [google_project_service.enabled["firestore.googleapis.com"]]
}

resource "google_firestore_field" "log_ttl" {
  for_each   = toset(local.log_collections)
  database   = google_firestore_database.lab.name
  collection = each.value
  field      = "expire_at"
  ttl_config {}
  # TTL fields don't need an index.
  index_config {}
}

# Service accounts and every IAM grant live in iam.tf.

# ---------------------------------------------------------------- image registry + build source
resource "google_artifact_registry_repository" "lab" {
  location      = var.region
  repository_id = local.names.registry
  format        = "DOCKER"
  labels        = { component = "registry" }
  depends_on    = [google_project_service.enabled["artifactregistry.googleapis.com"]]
}

# Where `gcloud builds submit` stages the source tarball, so the build service account only
# needs read access to this one bucket (not the project-wide <project>_cloudbuild bucket).
resource "google_storage_bucket" "build_source" {
  name                        = local.names.bucket
  labels                      = { component = "build" }
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = true # teardown deletes staged sources with the bucket
  lifecycle_rule {
    condition {
      age = 3
    }
    action {
      type = "Delete"
    }
  }
  depends_on = [google_project_service.enabled["storage.googleapis.com"]]
}
