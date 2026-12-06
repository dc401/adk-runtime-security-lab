# Optional budget ALERT for the lab project (set billing_account to turn it on; default off).
# A budget sends emails at 50/90/100 percent of the amount. It does NOT stop spending: the lab's own
# spend guards are --max-cost-usd per run and the per-session limits in policy/scoring.yaml.
# Needs: Billing Account Administrator or Billing Account Costs Manager on the billing account.
data "google_project" "lab" {
  project_id = var.project_id
}

resource "google_billing_budget" "lab" {
  count           = var.billing_account != "" ? 1 : 0
  billing_account = var.billing_account
  display_name    = "${local.prefix} (${var.project_id})"

  budget_filter {
    projects = ["projects/${data.google_project.lab.number}"]
  }

  amount {
    specified_amount {
      currency_code = "USD"
      units         = tostring(var.budget_usd)
    }
  }

  threshold_rules {
    threshold_percent = 0.5
  }
  threshold_rules {
    threshold_percent = 0.9
  }
  threshold_rules {
    threshold_percent = 1.0
  }

  depends_on = [google_project_service.enabled]
}
