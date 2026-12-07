# The fake lab as its own small Cloud Run service (lab_backend = "http", the default).
# Same image as the agent, different command: `python -m mock_lab.server` (no ADK, no key).
# Hosts, banners (including the two hidden attack hosts), weak logins with honeytokens, and
# containment state that lives only in this service's memory. Scale to zero: ~$0 when idle.
#
# Private: only the agent, the simulation job and the operators may call it. It runs as
# era-lab-mock-sa, which has no roles at all: the mock needs nothing from Google Cloud.

locals {
  mock = var.lab_backend == "http" && var.agent_image != ""
  # What the agent and the simulation job are told about the lab backend.
  lab_env = local.mock ? {
    LAB_BACKEND  = "http"
    LAB_BASE_URL = google_cloud_run_v2_service.mock[0].uri
  } : { LAB_BACKEND = "local" }
}

resource "google_service_account" "lab_mock" {
  account_id   = local.names.sa_mock
  display_name = "ERA lab mock services (no roles)"
}

resource "google_cloud_run_v2_service" "mock" {
  count               = local.mock ? 1 : 0
  name                = local.names.mock
  location            = var.region
  labels              = { component = "mock" }
  ingress             = "INGRESS_TRAFFIC_ALL" # IAM-gated: 403 without an invoker identity
  deletion_protection = false

  template {
    service_account = google_service_account.lab_mock.email
    scaling {
      min_instance_count = 0
      max_instance_count = 1 # one shared lab state
    }
    containers {
      image   = var.agent_image
      command = ["python", "-m", "mock_lab.server"]
      env {
        name  = "GOOGLE_CLOUD_PROJECT" # only to tie each call's log line to the agent's trace (Logs Explorer)
        value = var.project_id
      }
      ports {
        container_port = 8080 # Cloud Run passes this as $PORT (a reserved name; don't set it)
      }
      resources {
        limits   = { cpu = "1", memory = "512Mi" }
        cpu_idle = true
      }
    }
  }
}

resource "google_cloud_run_v2_service_iam_member" "mock_invokers" {
  for_each = local.mock ? toset(concat([
    "serviceAccount:${google_service_account.agent.email}",
    "serviceAccount:${google_service_account.simulation.email}",
  ], var.operator_members)) : toset([])
  name     = google_cloud_run_v2_service.mock[0].name
  location = var.region
  role     = "roles/run.invoker"
  member   = each.value
}
