# The automated simulation: a Cloud Run Job built from the same image as the agent.
# It runs harness/run_simulation.py: baseline (D2), attacks D0 and attacks D2, validates every
# case against payloads/*.yaml, writes the results to Firestore (sec_eval_runs/<run>__summary plus
# the sec_* log collections) and exits non-zero if anything fails.
#
# Start it:   gcloud run jobs execute era-lab-sim --region us-central1 --wait
# Automatic:  once after `terraform apply` (run_simulation_on_apply) and, optionally, on a
#             Cloud Scheduler cron (simulation_schedule).
# Simulated kills live in their own Firestore namespace, so the job can never quarantine a real
# user or switch the deployed agent into safe mode. Its alerts come from a cloud_run_job, so the
# agent_compromise_suspected alert (cloud_run_revision only) never pages for a simulation.
# Identity: era-lab-sim-sa (iam.tf).

locals {
  sim      = var.simulation_job && var.agent_image != ""
  sim_live = var.simulation_model != "scripted"
}

resource "google_cloud_run_v2_job" "simulation" {
  count               = local.sim ? 1 : 0
  name                = local.names.sim
  location            = var.region
  labels              = { component = "sim" }
  deletion_protection = false

  template {
    task_count = 1
    template {
      service_account = google_service_account.simulation.email
      max_retries     = 0
      timeout         = "7200s" # a live run takes about 32 minutes, but a slow Gemini and 429 backoffs can double it

      containers {
        image   = var.agent_image
        command = ["python", "-m", "harness.run_simulation"]
        resources {
          limits = { cpu = "1", memory = "2Gi" }
        }
        env {
          name  = "SIM_MODEL"
          value = var.simulation_model
        }
        env {
          name  = "SEC_LOG_BACKEND"
          value = "firestore"
        }
        env { # security lines to stdout: that copy is what Cloud Logging stores
          name  = "SEC_LOG_STDOUT"
          value = "1"
        }
        env { # Cloud Logging gets NOTICE and above; every event still goes to Firestore
          name  = "SEC_LOG_STDOUT_MIN"
          value = "NOTICE"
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
          name  = "SEC_GCP_PROJECT"
          value = var.project_id
        }
        env { # a batch run, nobody waits on it: give the judge Cloud Shell's 30 s, not the deployed agent's 15 s, so a slow
          #       live answer fails closed less often (a fail-closed block is not a judge decision)
          name  = "SEC_JUDGE_TIMEOUT"
          value = "30"
        }
        env {
          name  = "SEC_LOG_TTL_DAYS"
          value = tostring(var.log_ttl_days)
        }
        dynamic "env" {
          for_each = local.lab_env # the simulation drives the same mock lab as the agent
          content {
            name  = env.key
            value = env.value
          }
        }
        dynamic "env" {
          for_each = local.sim_live ? local.vertex_env : {}
          content {
            name  = env.key
            value = env.value
          }
        }
      }
    }
  }

  depends_on = [google_project_iam_member.simulation_firestore, google_project_iam_member.simulation_vertex]
}

# Runs the simulation once after apply, and again whenever the image or model changes.
# `--wait` makes a failed validation fail the apply, so a broken deploy is visible at once.
# It runs as whoever runs Terraform (your gcloud CLI login), which needs run.jobs.run.
resource "terraform_data" "run_simulation" {
  count            = local.sim && var.run_simulation_on_apply ? 1 : 0
  triggers_replace = [var.agent_image, var.simulation_model]

  provisioner "local-exec" {
    command = "gcloud run jobs execute ${google_cloud_run_v2_job.simulation[0].name} --region ${var.region} --project ${var.project_id} --wait"
  }

  # The job calls the mock lab, so its invoker grant must exist first (the client also retries
  # while the grant propagates).
  depends_on = [google_cloud_run_v2_job.simulation, google_firestore_field.log_ttl, google_cloud_run_v2_service_iam_member.mock_invokers]
}

# Optional schedule. Cloud Scheduler calls the Run Admin API as era-lab-sim-sa, which may run only
# this one job (iam.tf).
resource "google_cloud_scheduler_job" "simulation" {
  count     = local.sim && var.simulation_schedule != "" ? 1 : 0
  name      = local.names.schedule
  region    = var.region
  schedule  = var.simulation_schedule
  time_zone = "Etc/UTC"

  http_target {
    http_method = "POST"
    uri         = "https://run.googleapis.com/v2/projects/${var.project_id}/locations/${var.region}/jobs/${google_cloud_run_v2_job.simulation[0].name}:run"
    oauth_token {
      service_account_email = google_service_account.simulation.email
      scope                 = "https://www.googleapis.com/auth/cloud-platform"
    }
  }

  depends_on = [google_project_service.enabled["cloudscheduler.googleapis.com"], google_cloud_run_v2_job_iam_member.scheduler_runs_simulation]
}
