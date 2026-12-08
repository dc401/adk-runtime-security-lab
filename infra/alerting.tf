# The agent also prints every security line to stdout; Cloud Run ships it to Cloud Logging
# for free. That copy drives this alert, so a kill pages someone within a minute.
# Only the deployed agent (cloud_run_revision) counts: the simulation job's deliberate kills
# (cloud_run_job) must not page anyone. dashboard.tf charts both.
resource "google_logging_metric" "compromise" {
  name   = local.names.metric # counts jsonPayload.event_type="agent_compromise_suspected" lines
  filter = "resource.type=\"cloud_run_revision\" AND jsonPayload.event_type=\"agent_compromise_suspected\""
  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
  }
  depends_on = [google_project_service.enabled["logging.googleapis.com"]]
}

resource "google_monitoring_notification_channel" "email" {
  count        = var.alert_email == "" ? 0 : 1
  display_name = "${local.prefix} alerts"
  user_labels  = merge(local.labels, { component = "observability" })
  type         = "email"
  labels       = { email_address = var.alert_email }
}

resource "google_monitoring_alert_policy" "compromise" {
  count        = var.alert_email == "" ? 0 : 1
  display_name = "${local.prefix} agent compromise suspected (kill switch fired)"
  user_labels  = merge(local.labels, { component = "observability" })
  combiner     = "OR"
  conditions {
    display_name = "agent_compromise_suspected > 0"
    condition_threshold {
      filter          = "metric.type=\"logging.googleapis.com/user/${google_logging_metric.compromise.name}\" AND resource.type=\"cloud_run_revision\""
      comparison      = "COMPARISON_GT"
      threshold_value = 0
      duration        = "0s"
      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_SUM"
      }
    }
  }
  notification_channels = [google_monitoring_notification_channel.email[0].id]
}
