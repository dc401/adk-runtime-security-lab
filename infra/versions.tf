terraform {
  required_version = ">= 1.9"
  # Local state, but outside this folder: scripts/lab.py passes -backend-config=path=~/.era-lab/state/terraform.tfstate,
  # so a new unzip or a closed Cloud Shell tab never loses it.
  backend "local" {}
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 8.0, < 9.0"
    }
  }
}

provider "google" {
  project        = var.project_id
  region         = var.region
  default_labels = local.labels # lab, managed-by, env, created-by, owner on every label-capable resource (naming.tf)
}
