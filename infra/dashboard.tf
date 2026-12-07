# A Cloud Monitoring dashboard for the lab (the Google Cloud equivalent of a CloudWatch dashboard): kills, blocks,
# refused requests, judge verdicts and what the mock lab really did, for the deployed agent and the simulation job,
# next to a live panel of the security lines. Dashboards have no charge; the one log-based metric below is billed as
# Monitoring ingestion, far inside the free 150 MiB per billing account at lab volume. Teardown removes both.
#
# The metric counts every security line that reaches Cloud Logging (NOTICE and above: verdicts, blocks, refusals,
# kills, accepted and refused requests) and every mock-lab call, with the labels the charts group by.

resource "google_logging_metric" "security_events" {
  name   = local.names.metric_events
  filter = "(resource.type=\"cloud_run_revision\" OR resource.type=\"cloud_run_job\") AND jsonPayload.event_type=~\"^(sec\\\\.|agent_compromise_suspected$|mock\\\\.call$)\""
  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    labels {
      key        = "event_type"
      value_type = "STRING"
    }
    labels {
      key        = "level"
      value_type = "STRING"
    }
    labels {
      key        = "detector"
      value_type = "STRING"
    }
    labels {
      key        = "verdict"
      value_type = "STRING"
    }
    labels {
      key        = "path"
      value_type = "STRING"
    }
  }
  label_extractors = {
    event_type = "EXTRACT(jsonPayload.event_type)"
    level      = "EXTRACT(jsonPayload.level)"
    detector   = "EXTRACT(jsonPayload.detector)"
    verdict    = "EXTRACT(jsonPayload.judge_verdict.verdict)"
    path       = "EXTRACT(jsonPayload.path)"
  }
  depends_on = [google_project_service.enabled["logging.googleapis.com"]]
}

locals {
  events_metric = "metric.type=\"logging.googleapis.com/user/${google_logging_metric.security_events.name}\""

  # One chart: the metric filtered by event type, summed per minute, one line per value of `by`.
  chart = { for k, c in {
    kills    = { title = "Kills (L2-L4) by level · live agent and simulation job", where = "metric.label.event_type=\"agent_compromise_suspected\"", by = ["metric.label.level", "resource.type"] }
    blocks   = { title = "Blocks and refusals by detector", where = "metric.label.event_type=monitoring.regex.full_match(\"sec\\\\.(block|refused|request_refused)\")", by = ["metric.label.event_type", "metric.label.detector"] }
    verdicts = { title = "LLM judge verdicts", where = "metric.label.event_type=\"sec.judge_verdict\"", by = ["metric.label.verdict"] }
    mock     = { title = "Mock lab calls: what really ran (no line = stopped before it ran)", where = "metric.label.event_type=\"mock.call\"", by = ["metric.label.path"] }
    } : k => {
    title = c.title
    xyChart = {
      chartOptions = { mode = "COLOR" }
      dataSets = [{
        plotType   = "STACKED_BAR"
        targetAxis = "Y1"
        timeSeriesQuery = {
          timeSeriesFilter = {
            filter = "${local.events_metric} AND ${c.where}"
            aggregation = {
              alignmentPeriod    = "60s"
              perSeriesAligner   = "ALIGN_SUM"
              crossSeriesReducer = "REDUCE_SUM"
              groupByFields      = c.by
            }
          }
        }
      }]
    }
  } }
}

resource "google_monitoring_dashboard" "lab" {
  dashboard_json = jsonencode({
    displayName = "${local.prefix} runtime security"
    labels      = { lab = "" }
    mosaicLayout = {
      columns = 48
      tiles = [
        { xPos = 0, yPos = 0, width = 24, height = 16, widget = local.chart.kills },
        { xPos = 24, yPos = 0, width = 24, height = 16, widget = local.chart.blocks },
        { xPos = 0, yPos = 16, width = 24, height = 16, widget = local.chart.verdicts },
        { xPos = 24, yPos = 16, width = 24, height = 16, widget = local.chart.mock },
        { xPos = 0, yPos = 32, width = 32, height = 24, widget = {
          title = "Security lines, newest first (open one: Show entries for this trace)"
          logsPanel = {
            resourceNames = ["projects/${var.project_id}"]
            filter        = "jsonPayload.event_type=(\"agent_compromise_suspected\" OR \"sec.block\" OR \"sec.request_refused\" OR \"sec.refused\" OR \"sec.judge_verdict\" OR \"sec.human_gate\" OR \"sec.internal_error\")"
          }
        } },
        { xPos = 32, yPos = 32, width = 16, height = 24, widget = {
          title = "Follow one attack end to end"
          text = {
            format  = "MARKDOWN"
            content = <<-EOT
              **Charts empty?** They count only lines written after deploy created the metric, about 2 min behind. The live panel below shows older lines. Run the scripted simulation to fill them.

              **From a kill to the whole story**

              In Cloud Shell: `bash scripts/run.sh trace --latest-kill`

              In Logs Explorer, paste one of these:
              - one session: `jsonPayload.root_session_id="ID"`
              - one tool call, agent and mock lab: `jsonPayload.call_id="ID"`
              - one simulation run: `jsonPayload.sim_run_id="RUN"`
              - refused requests: `jsonPayload.event_type="sec.request_refused"`
              - the mock lab's calls: `jsonPayload.event_type="mock.call"`

              Then open a line and choose *Show entries for this trace* to add the Cloud Run request.
              More: START_HERE.html, section 11.
            EOT
          }
        } },
      ]
    }
  })
  depends_on = [google_project_service.enabled["monitoring.googleapis.com"]]
}
