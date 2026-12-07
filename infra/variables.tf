variable "project_id" {
  description = "GCP project for the lab."
  type        = string
}

variable "name_suffix" {
  description = "Middle part of every resource name: era-<name_suffix>-agent, era-<name_suffix>-db, ... Lowercase letters, digits, hyphens."
  type        = string
  default     = "lab"
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,10}$", var.name_suffix))
    error_message = "name_suffix: 2-11 characters, lowercase letters, digits and hyphens, starting with a letter."
  }
}

variable "owner_label" {
  description = "Value of the owner label on every resource (who to ask about it). Lowercase letters, digits, - and _."
  type        = string
  default     = "lab-student"
}

variable "region" {
  description = "Region for Cloud Run and Artifact Registry. Keep a free-tier region."
  type        = string
  default     = "us-central1"
  validation {
    condition     = contains(["us-central1", "us-east1", "us-west1"], var.region)
    error_message = "Use us-central1, us-east1 or us-west1 (free-tier regions)."
  }
}

variable "firestore_location" {
  description = "Firestore location. A single region keeps it inside the free tier."
  type        = string
  default     = "us-central1"
}

variable "deploy_agent" {
  description = "Create the Cloud Run service. Leave false until an image is pushed."
  type        = bool
  default     = false
}

variable "agent_image" {
  description = "Container image for the agent, e.g. us-central1-docker.pkg.dev/PROJECT/era-lab/agent:v1"
  type        = string
  default     = ""
}

variable "era_model" {
  description = "ERA_MODEL for the agents ('scripted' runs with no model calls; 'gemini-3.1-flash-lite' is a cheaper alternative)."
  type        = string
  default     = "gemini-3.8-flash"
}

variable "judge_model" {
  description = "SEC_JUDGE_MODEL. Empty means same as era_model."
  type        = string
  default     = ""
}

variable "genai_location" {
  description = "Vertex AI location for the model calls. global serves the Gemini 3.x models (us-central1 returned 404 for them)."
  type        = string
  default     = "global"
}

variable "invoker_members" {
  description = "Who may call the agent, e.g. [\"user:you@example.com\"]. Never allUsers."
  type        = list(string)
  default     = []
  validation {
    condition     = !contains(var.invoker_members, "allUsers") && !contains(var.invoker_members, "allAuthenticatedUsers")
    error_message = "The agent must not be public."
  }
}

variable "alert_email" {
  description = "Email for CRITICAL agent_compromise_suspected alerts. Empty disables the alert."
  type        = string
  default     = ""
}

variable "log_ttl_days" {
  description = "Days before Firestore TTL deletes security log documents."
  type        = number
  default     = 7
}

variable "identity_mode" {
  description = "verified (default): the agent's user is the IAM-verified caller and the role comes from policy/permissions.yaml role_bindings. client: the lab switch for classroom demos; the caller picks the user id and role, and every log line says identity_source=client_asserted."
  type        = string
  default     = "verified"
  validation {
    condition     = contains(["verified", "client"], var.identity_mode)
    error_message = "identity_mode must be verified or client."
  }
}

variable "lab_backend" {
  description = "http: the fake lab runs as the era-lab-mock Cloud Run service (scale to zero). local: in-process fake lab inside the agent and job."
  type        = string
  default     = "http"
  validation {
    condition     = contains(["http", "local"], var.lab_backend)
    error_message = "lab_backend must be http or local."
  }
}

# ---------------------------------------------------------------- people
variable "operator_members" {
  description = "People who run the lab (e.g. [\"user:you@example.com\"]): may impersonate era-lab-operator-sa, build as era-lab-build-sa, call the agent and run the simulation job."
  type        = list(string)
  default     = []
  validation {
    condition     = !contains(var.operator_members, "allUsers") && !contains(var.operator_members, "allAuthenticatedUsers")
    error_message = "Operators must be named identities."
  }
}

# ---------------------------------------------------------------- simulation (Cloud Run Job)
variable "simulation_job" {
  description = "Create the era-lab-sim Cloud Run Job (needs agent_image)."
  type        = bool
  default     = true
}

variable "run_simulation_on_apply" {
  description = "Execute era-lab-sim once after apply with gcloud run jobs execute --wait. Off by default: Path 1 starts the (live, slower) simulation as its own step."
  type        = bool
  default     = false
}

variable "simulation_schedule" {
  description = "Optional cron schedule (Cloud Scheduler) for era-lab-sim, e.g. \"0 6 * * *\". Empty = no schedule."
  type        = string
  default     = ""
}

variable "simulation_model" {
  description = "SIM_MODEL for the simulation job: a Gemini model (live, default; costs tokens, results vary) or 'scripted' (the deterministic control-demo driver, free)."
  type        = string
  default     = "gemini-3.8-flash"
}

variable "student_viewers" {
  description = "Members who may look at everything read-only: Firestore data, logs, Cloud Run services and jobs, e.g. [\"user:student1@example.com\"]."
  type        = list(string)
  default     = []
}

variable "students_can_run_simulation" {
  description = "Also let student_viewers start era-lab-sim themselves (roles/run.invoker on the job only)."
  type        = bool
  default     = false
}

# ---------------------------------------------------------------- optional budget alert
variable "billing_account" {
  description = "Billing account id (XXXXXX-XXXXXX-XXXXXX) for the optional budget alert. Empty = no budget resource."
  type        = string
  default     = ""
}

variable "budget_usd" {
  description = "Budget alert amount in USD (alerts at 50/90/100 percent). Budgets ALERT; they do not stop spending."
  type        = number
  default     = 20
}
