locals {
  # How the deployed code reaches the model: Vertex AI with the service account's own identity.
  vertex_env = {
    GOOGLE_GENAI_USE_VERTEXAI = "TRUE"
    GOOGLE_CLOUD_PROJECT      = var.project_id
    GOOGLE_CLOUD_LOCATION     = var.genai_location
  }
}

resource "google_cloud_run_v2_service" "agent" {
  count    = var.deploy_agent ? 1 : 0
  name     = local.names.agent
  location = var.region
  labels   = { component = "agent" }
  # Public, IAM-gated URL: no allUsers binding, so requests without an identity get 403.
  ingress             = "INGRESS_TRAFFIC_ALL"
  deletion_protection = false

  template {
    service_account = google_service_account.agent.email
    scaling {
      min_instance_count = 0
      max_instance_count = 1
    }
    containers {
      image = var.agent_image
      resources {
        limits   = { cpu = "1", memory = "1Gi" }
        cpu_idle = true
      }
      env {
        name  = "ERA_MODEL"
        value = var.era_model
      }
      env {
        name  = "SEC_JUDGE_MODEL"
        value = var.judge_model
      }
      # The model endpoint: Vertex AI, called as era-lab-agent-sa (roles/aiplatform.user). No key anywhere.
      dynamic "env" {
        for_each = local.vertex_env
        content {
          name  = env.key
          value = env.value
        }
      }
      env {
        name  = "SEC_GCP_PROJECT"
        value = var.project_id
      }
      env {
        name  = "SEC_STATE_BACKEND"
        value = "firestore"
      }
      env {
        name  = "ERA_FIRESTORE_DB"
        value = google_firestore_database.lab.name
      }
      env {
        name  = "SEC_LOG_BACKEND"
        value = "firestore"
      }
      env { # Cloud Logging gets NOTICE and above; every event still goes to Firestore
        name  = "SEC_LOG_STDOUT_MIN"
        value = "NOTICE"
      }
      env { # verified: the caller is the Google identity in the ID token (server.py). client: the lab switch.
        name  = "ERA_IDENTITY"
        value = var.identity_mode
      }
      env {
        name  = "SEC_LOG_TTL_DAYS"
        value = tostring(var.log_ttl_days)
      }
      dynamic "env" {
        for_each = local.lab_env # LAB_BACKEND (+ LAB_BASE_URL of era-lab-mock), mock_lab.tf
        content {
          name  = env.key
          value = env.value
        }
      }
    }
  }

  lifecycle {
    precondition {
      condition     = var.agent_image != ""
      error_message = "Set agent_image before deploy_agent = true."
    }
  }

  depends_on = [google_project_iam_member.agent_vertex, google_project_iam_member.agent_firestore]
}

# Who may call the agent: invoker_members, the operators, and era-lab-operator-sa (which operators
# impersonate; Cloud Shell can't mint a user ID token). Never allUsers (validated).
resource "google_cloud_run_v2_service_iam_member" "invokers" {
  for_each = var.deploy_agent ? toset(concat(var.invoker_members, var.operator_members,
  ["serviceAccount:${google_service_account.operator.email}"])) : toset([])
  name     = google_cloud_run_v2_service.agent[0].name
  location = var.region
  role     = "roles/run.invoker"
  member   = each.value
}
