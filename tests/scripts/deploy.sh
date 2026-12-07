#!/usr/bin/env bash
# Bootstrap the project (idempotent) and deploy the lab with Terraform. About 12 minutes the first time.
set -euo pipefail
cd "$(dirname "$0")/.."
bash scripts/setup.sh >/dev/null
export PATH="$HOME/.local/bin:$PATH"
.venv/bin/python scripts/lab.py bootstrap
exec .venv/bin/python scripts/lab.py deploy "$@"   # e.g. --keep
