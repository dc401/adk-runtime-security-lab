#!/usr/bin/env bash
# PATH 1, fully automated: bootstrap -> deploy -> live baseline and attacks -> control demos -> ADK evals
# -> the deployed agent -> cloud simulation -> report -> (asks) teardown. About an hour, mostly unattended.
#   bash scripts/auto_run.sh                     # resumes where it stopped after a Cloud Shell timeout
#   bash scripts/auto_run.sh --restart           # run every step again
#   bash scripts/auto_run.sh --auto-teardown     # unattended: tear down at the end without asking
#   bash scripts/auto_run.sh --max-cost-usd 1.0 --repeat 1
#
# The run itself is DETACHED (setsid nohup): closing the browser tab or losing the connection doesn't stop it. If Cloud
# Shell shuts its machine down after a long idle time, the run stops too: status.sh says where, and this script resumes.
# This terminal only follows its log (~/.era-lab/run.log). Ctrl+C stops following, not the run.
# Check on it any time with  bash scripts/status.sh
set -euo pipefail
cd "$(dirname "$0")/.."
ERA_HOME="${ERA_HOME:-$HOME/.era-lab}"
mkdir -p "$ERA_HOME"
LOG="$ERA_HOME/run.log"; PIDF="$ERA_HOME/run.pid"; ANSWER="$ERA_HOME/teardown.answer"

if [[ -f "$PIDF" ]] && kill -0 "$(cat "$PIDF")" 2>/dev/null; then
  echo "A Path 1 run is already going (pid $(cat "$PIDF")). Following its log; Ctrl+C stops following, not the run."
else
  LAB_SETUP_QUIET_NEXT=1 bash scripts/setup.sh   # prints one line per step; quick when nothing changed
  export PATH="$HOME/.local/bin:$PATH"
  : > "$LOG"
  setsid nohup .venv/bin/python scripts/lab.py auto "$@" >> "$LOG" 2>&1 < /dev/null &
  echo $! > "$PIDF"
  echo "Path 1 started in the background (pid $!). Log: $LOG   Status: bash scripts/status.sh"
fi

# Follow the log; answer its teardown question from here; print a heartbeat so the terminal never looks idle.
pid="$(cat "$PIDF")"; shown=0; last=$(date +%s)
while kill -0 "$pid" 2>/dev/null; do
  total=$(wc -l < "$LOG")
  if (( total > shown )); then
    sed -n "$((shown + 1)),${total}p" "$LOG"; shown=$total; last=$(date +%s)
    if tail -n 2 "$LOG" | grep -q "^QUESTION:"; then
      while read -r -t 0.2 _stale; do :; done   # drop Enter presses typed earlier to keep Cloud Shell awake
      read -r -t 900 reply || reply=""
      printf '%s\n' "$reply" > "$ANSWER"
    fi
  elif (( $(date +%s) - last >= 60 )); then
    echo "   ... still working ($(date +%H:%M)); bash scripts/status.sh shows the step. Away 30+ min? Press Enter here now and then"; last=$(date +%s)
  fi
  sleep 3
done
sed -n "$((shown + 1)),\$p" "$LOG"
echo "Path 1 run ended. bash scripts/status.sh shows how it ended."
cat <<'EOF'

==================================================================================
 CLEAN UP (works the same after Path 1 or Path 2; Terraform state is shared in ~/.era-lab)
   cd ~/adk-runtime-security-lab
   bash scripts/teardown.sh --what-if    # 1. preview: what would be deleted (changes nothing)
   bash scripts/teardown.sh              # 2. terraform destroy; type teardown to confirm (6-8 min)
   bash scripts/run.sh remains           # 3. check: should list no era-* resources
 If teardown fails (state lost or locked), delete by label and era- name, no Terraform:
   bash scripts/cleanup_lab.sh           # dry run: what it would delete, and why
   bash scripts/cleanup_lab.sh --execute # deletes; type the project id to confirm
 Python equivalents: .venv/bin/python scripts/lab.py teardown | remains,
                     .venv/bin/python scripts/cleanup_lab.py [--execute]
 Start again later (after either one): run the same command as before,
   Path 1: bash scripts/auto_run.sh    Path 2: bash scripts/notebook.sh, then Part 7
   Every deploy is a fresh install: old era-lab-* resources are deleted first.
==================================================================================
EOF
