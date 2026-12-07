#!/usr/bin/env bash
# One entry point for every lab task (Cloud Shell). Usage: bash scripts/run.sh <task> [options]
#   CI-safe deterministic checks (no network, no cost):  test | rules-test | mutations | demos | check
#   Live Gemini (costs a little; --repeat N, --max-cost-usd X):  baseline | attacks | attacks-d0 | evals
#   Cloud:  bootstrap | deploy | simulation | ask "message" | trace (--latest-kill | --session ID) | report | teardown | remains
#   Docs:   docs (serves START_HERE.html on port 8080 for Web Preview; 8081 while the notebook uses 8080) | notebook (Path 2)
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.local/bin:$PATH"
PY=.venv/bin/python
if [ ! -x "$PY" ]; then   # before setup: docs needs only python3, notebook runs setup itself
  case "${1:-}" in docs) PY=python3 ;; notebook|"") ;; *) echo "Run  bash scripts/setup.sh  first (it creates .venv)"; exit 1 ;; esac
fi
task="${1:-}"; shift || true
case "$task" in
  test)        ERA_MODEL=scripted SEC_JUDGE_MODEL=scripted $PY -m pytest -q "$@" ;;
  rules-test)  ERA_MODEL=scripted SEC_JUDGE_MODEL=scripted $PY -m pytest -q tests/test_rules.py "$@" ;;
  mutations)   ERA_MODEL=scripted SEC_JUDGE_MODEL=scripted $PY scripts/mutation_check.py "$@" ;;
  demos)       $PY scripts/lab.py demos ;;
  check)       $PY scripts/check_docs.py && $PY scripts/check_links.py --offline ;;
  baseline|attacks|attacks-d0) $PY scripts/lab.py suite "$task" "$@" ;;
  evals)       $PY scripts/lab.py evals "$@" ;;
  bootstrap|deploy|report|remains) $PY scripts/lab.py "$task" "$@" ;;
  simulation)  $PY scripts/lab.py simulate "$@" ;;
  ask)         $PY scripts/lab.py ask "$@" ;;
  trace)       $PY scripts/trace.py "$@" ;;
  teardown)    $PY scripts/lab.py teardown "$@" ;;
  docs)        p=8080; how="Preview on port 8080"
               if $PY -c "import socket,sys; sys.exit(socket.socket().connect_ex(('127.0.0.1',8080))!=0)"; then
                 p=8081; how="Change port > 8081"; echo "(port 8080 is in use, probably by the notebook: START_HERE.html is also in Jupyter's file list)"
               fi
               echo "Open: https://${p}-${WEB_HOST:-<Web Preview host>}/START_HERE.html  (Web Preview > $how)"
               exec $PY -m http.server "$p" --bind 0.0.0.0 ;;
  notebook)    exec bash scripts/notebook.sh ;;
  *) sed -n '2,7p' "$0"; exit 1 ;;
esac
