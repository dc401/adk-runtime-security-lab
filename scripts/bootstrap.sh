#!/usr/bin/env bash
# Prepare your project for the lab (both paths run this first; safe to re-run, creates nothing billable):
# billing on, your permissions, org policies, every API in infra/required_apis.yaml enabled, one Gemini call.
#   bash scripts/bootstrap.sh                 # check and enable
#   bash scripts/bootstrap.sh --dry-run       # check only: shows what it would enable
#   bash scripts/bootstrap.sh --project ID    # another project than `gcloud config get-value project`
set -euo pipefail
cd "$(dirname "$0")/.."
bash scripts/setup.sh >/dev/null
exec .venv/bin/python scripts/bootstrap.py "$@"
