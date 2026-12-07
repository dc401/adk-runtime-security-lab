output "agent_service_account" {
  value = google_service_account.agent.email
}

output "image_repo" {
  value = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.lab.repository_id}"
}

output "service_accounts" {
  value = {
    agent      = google_service_account.agent.email
    simulation = google_service_account.simulation.email
    build      = google_service_account.build.email
    operator   = google_service_account.operator.email
  }
}

output "build_command" {
  value = "(from the lab folder) gcloud builds submit . --config cloudbuild.yaml --region ${var.region} --project ${var.project_id} --gcs-source-staging-dir gs://${google_storage_bucket.build_source.name}/source --substitutions _IMAGE=${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.lab.repository_id}/agent:TAG,_BUILD_SA=${local.names.sa_build}"
}

output "operator_sa" {
  value = google_service_account.operator.email
}

output "impersonate_operator" {
  value = "export SEC_IMPERSONATE_SA=${google_service_account.operator.email}"
}

output "simulation_command" {
  value = local.sim ? "gcloud run jobs execute era-lab-sim --region ${var.region} --project ${var.project_id} --wait" : "(no simulation job: set agent_image)"
}

output "mock_lab_url" {
  value = local.mock ? google_cloud_run_v2_service.mock[0].uri : "(lab_backend = local: fake lab runs inside the agent)"
}

output "agent_url" {
  value = var.deploy_agent ? google_cloud_run_v2_service.agent[0].uri : "(not deployed: set deploy_agent = true)"
}

output "names" {
  description = "Every lab resource name (naming.tf): era-<name_suffix>-<component>."
  value       = local.names
}
