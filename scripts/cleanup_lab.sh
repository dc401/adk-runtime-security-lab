#!/usr/bin/env bash
# Delete every lab resource in your project by label and era- name, even when Terraform state is broken or gone.
#   bash scripts/cleanup_lab.sh                       # dry run: lists what it would delete, and why
#   bash scripts/cleanup_lab.sh --execute             # asks you to type the project id, then deletes
#   bash scripts/cleanup_lab.sh --execute --reset-local-state   # also backs up and removes local Terraform state
set -euo pipefail
cd "$(dirname "$0")/.."
PY=python3; [[ -x .venv/bin/python ]] && PY=.venv/bin/python
exec "$PY" scripts/cleanup_lab.py "$@"
