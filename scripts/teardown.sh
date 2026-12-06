#!/usr/bin/env bash
# Delete everything Terraform created, then report what remains.
#   bash scripts/teardown.sh                 # shows the plan, asks you to type teardown
#   bash scripts/teardown.sh --what-if       # shows what it would do, changes nothing
#   bash scripts/teardown.sh --purge-logs    # also delete log names that only the lab wrote to
#   bash scripts/teardown.sh --yes           # no prompt (unattended)
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.local/bin:$PATH"
exec .venv/bin/python scripts/lab.py teardown "$@"
