# THE naming convention and labels, in one place. Every resource name in this folder comes from local.names.
#
#   era-<name_suffix>-<component>[-sa]       name_suffix defaults to "lab":  era-lab-agent, era-lab-agent-sa, era-lab-db
#
# No default-named resources: a named Firestore database (not "(default)"), explicit service accounts for every
# workload and for Cloud Build (never the Compute or Cloud Build default accounts), a named build bucket (not
# <project>_cloudbuild), a named Artifact Registry repository (not gcr.io). The lab creates no VPC or network:
# Cloud Run uses Google's managed networking without VPC egress. Cloud Logging's _Default bucket is a platform
# bucket every project has; the lab creates no log bucket or sink.
#
# Labels: every resource type that supports labels gets local.labels (provider default_labels in versions.tf) plus
# a component label. Types without labels (service accounts, IAM grants, log metrics, Firestore fields, scheduler
# jobs, budgets) are found by their era- name instead. scripts/check_labels.py fails if a label-capable resource
# lacks its component label or an unknown google_* type appears.

locals {
  prefix = "era-${var.name_suffix}"
  names = {
    agent         = "${local.prefix}-agent"
    mock          = "${local.prefix}-mock"
    sim           = "${local.prefix}-sim"
    schedule      = "${local.prefix}-sim-schedule"
    db            = "${local.prefix}-db"
    registry      = local.prefix
    bucket        = "${var.project_id}-${local.prefix}-build"
    metric        = "${local.prefix}-agent-compromise"
    metric_events = "${local.prefix}-security-events"
    sa_agent      = "${local.prefix}-agent-sa"
    sa_sim        = "${local.prefix}-sim-sa"
    sa_build      = "${local.prefix}-build-sa"
    sa_operator   = "${local.prefix}-operator-sa"
    sa_mock       = "${local.prefix}-mock-sa"
  }
  labels = {
    lab        = "exposure-response-lab"
    managed-by = "terraform"
    env        = var.name_suffix
    created-by = "era-lab"
    owner      = var.owner_label
  }
}
