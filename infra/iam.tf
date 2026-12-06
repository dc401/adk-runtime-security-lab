# Every identity the lab uses, and every grant. Created by `terraform apply`, removed by
# `terraform destroy`. Rules followed here:
#   * one service account per workload; nothing runs as the Compute default service account
#   * grants on the single resource (repository, bucket, job, service account) wherever
#     IAM supports it; project-level only where it doesn't (Firestore, Cloud Logging)
#   * google_*_iam_member only (additive), never _binding/_policy, so nothing else is overwritten
#   * no logWriter / metricWriter / cloudtrace roles for Cloud Run: Cloud Run ships container
#     stdout to Cloud Logging itself, and the lab writes no custom metrics or traces
#
# | identity          | used by                              | roles (scope)                                                     |
# | era-lab-agent-sa      | era-lab-agent Cloud Run service          | datastore.user, aiplatform.user (project)                         |
# | era-lab-sim-sa        | era-lab-sim job, Cloud Scheduler  | datastore.user; aiplatform.user when the simulation is live;      |
# |                   |                                      | run.invoker (job) only if scheduled                               |
# | era-lab-build-sa      | Cloud Build (cloudbuild.yaml)        | artifactregistry.writer (repo), objectViewer (build bucket),      |
# |                   |                                      | logging.logWriter (project: build logs)                           |
# | era-lab-operator-sa   | calls the agent from Cloud Shell      | datastore.user (project)                                          |
# |                   | Shell via SEC_IMPERSONATE_SA         | run.invoker (agent: Cloud Shell calls it with an impersonated token)|
# | operator_members  | people                               | serviceAccountTokenCreator (era-lab-operator-sa only),                |
# |                   |                                      | serviceAccountUser (era-lab-build-sa only), run.invoker (agent, job)  |
# | student_viewers   | students                             | datastore.viewer, logging.viewer, run.viewer (project);           |
# |                   |                                      | run.invoker (job) if students_can_run_simulation                  |

# Renames from the earlier layout. Without these, Terraform would create the new grant and then
# destroy the old one, which is the same (role, member) pair, and so remove the role.
moved {
  from = google_project_iam_member.agent_roles["roles/datastore.user"]
  to   = google_project_iam_member.agent_firestore
}

moved {
  from = google_project_iam_member.simulation_roles["roles/datastore.user"]
  to   = google_project_iam_member.simulation_firestore
}

# ---------------------------------------------------------------- service accounts
resource "google_service_account" "agent" {
  account_id   = local.names.sa_agent
  display_name = "ERA agent runtime (Cloud Run service)"
}

resource "google_service_account" "simulation" {
  account_id   = local.names.sa_sim
  display_name = "ERA simulation job"
}

resource "google_service_account" "build" {
  account_id   = local.names.sa_build
  display_name = "ERA image builds (Cloud Build)"
}

resource "google_service_account" "operator" {
  account_id   = local.names.sa_operator
  display_name = "ERA operator (impersonated by people for harness runs)"
}

# ---------------------------------------------------------------- agent
resource "google_project_iam_member" "agent_firestore" {
  project = var.project_id
  role    = "roles/datastore.user" # Firestore has no per-collection IAM
  member  = "serviceAccount:${google_service_account.agent.email}"
}

# Calls the model (Vertex AI). The only identities with this role: the agent and the simulation job.
resource "google_project_iam_member" "agent_vertex" {
  project = var.project_id
  role    = "roles/aiplatform.user"
  member  = "serviceAccount:${google_service_account.agent.email}"
}

# ---------------------------------------------------------------- simulation job
resource "google_project_iam_member" "simulation_firestore" {
  project = var.project_id
  role    = "roles/datastore.user"
  member  = "serviceAccount:${google_service_account.simulation.email}"
}

resource "google_project_iam_member" "simulation_vertex" {
  count   = local.sim_live ? 1 : 0
  project = var.project_id
  role    = "roles/aiplatform.user"
  member  = "serviceAccount:${google_service_account.simulation.email}"
}

resource "google_cloud_run_v2_job_iam_member" "scheduler_runs_simulation" {
  count    = local.sim && var.simulation_schedule != "" ? 1 : 0
  name     = google_cloud_run_v2_job.simulation[0].name
  location = var.region
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.simulation.email}"
}

# ---------------------------------------------------------------- builds
resource "google_artifact_registry_repository_iam_member" "build_pushes_images" {
  location   = google_artifact_registry_repository.lab.location
  repository = google_artifact_registry_repository.lab.name
  role       = "roles/artifactregistry.writer"
  member     = "serviceAccount:${google_service_account.build.email}"
}

resource "google_storage_bucket_iam_member" "build_reads_source" {
  bucket = google_storage_bucket.build_source.name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${google_service_account.build.email}"
}

resource "google_project_iam_member" "build_logs" {
  project = var.project_id
  role    = "roles/logging.logWriter" # build logs (CLOUD_LOGGING_ONLY); Logging has no finer scope
  member  = "serviceAccount:${google_service_account.build.email}"
}

# ---------------------------------------------------------------- operator (impersonated)
resource "google_project_iam_member" "operator_firestore" {
  project = var.project_id
  role    = "roles/datastore.user"
  member  = "serviceAccount:${google_service_account.operator.email}"
}

# ---------------------------------------------------------------- people
resource "google_service_account_iam_member" "operators_impersonate" {
  for_each           = toset(var.operator_members)
  service_account_id = google_service_account.operator.name
  role               = "roles/iam.serviceAccountTokenCreator"
  member             = each.value
}

resource "google_service_account_iam_member" "operators_build_as_build_sa" {
  for_each           = toset(var.operator_members)
  service_account_id = google_service_account.build.name
  role               = "roles/iam.serviceAccountUser"
  member             = each.value
}

resource "google_cloud_run_v2_job_iam_member" "operators_run_simulation" {
  for_each = local.sim ? toset(var.operator_members) : toset([])
  name     = google_cloud_run_v2_job.simulation[0].name
  location = var.region
  role     = "roles/run.invoker"
  member   = each.value
}

resource "google_project_iam_member" "student_viewers" {
  for_each = { for pair in setproduct(var.student_viewers, ["roles/datastore.viewer", "roles/logging.viewer", "roles/run.viewer"]) : "${pair[0]} ${pair[1]}" => pair }
  project  = var.project_id
  member   = each.value[0]
  role     = each.value[1]
}

resource "google_cloud_run_v2_job_iam_member" "students_run_simulation" {
  for_each = local.sim && var.students_can_run_simulation ? toset(var.student_viewers) : toset([])
  name     = google_cloud_run_v2_job.simulation[0].name
  location = var.region
  role     = "roles/run.invoker"
  member   = each.value
}
