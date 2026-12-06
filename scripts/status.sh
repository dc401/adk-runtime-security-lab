#!/usr/bin/env bash
# Where is my run? Progress, last step, elapsed time, cost so far, and what to run next.
#   bash scripts/status.sh
ERA_HOME="${ERA_HOME:-$HOME/.era-lab}"
STATUS="$ERA_HOME/status.json"; PIDF="$ERA_HOME/run.pid"; LOG="$ERA_HOME/run.log"
if [[ ! -f "$STATUS" ]]; then
  echo "No lab run recorded in $ERA_HOME. Start one: bash scripts/auto_run.sh"
  exit 0
fi
alive=no; [[ -f "$PIDF" ]] && kill -0 "$(cat "$PIDF")" 2>/dev/null && alive=yes
python3 - "$STATUS" "$alive" "$ERA_HOME" <<'PY'
import datetime as dt, json, sys
from pathlib import Path
s = json.load(open(sys.argv[1])); alive = sys.argv[2] == "yes"; home = Path(sys.argv[3])
started = dt.datetime.fromisoformat(s.get("started", s["updated"])); now = dt.datetime.now(dt.timezone.utc)
print(f"run      : {'RUNNING' if alive else 'not running'} (state: {s.get('state')}, step: {s.get('step')})")
print(f"done     : {', '.join(s.get('done', [])) or '-'}")
print(f"elapsed  : {int((now - started).total_seconds() // 60)} min since {started:%H:%M} UTC; last update {s['updated'][11:19]} UTC")
print(f"project  : {s.get('project')}   lab folder: {s.get('lab_folder')}")
costs = [json.loads(p.read_text()).get("cost", {}).get("estimated_usd", 0) for p in Path(s.get("lab_folder", ".")).glob("results/*.summary.json")]
print(f"cost     : about ${sum(costs):.2f} of model use so far (estimate)")
state = home / "state" / "terraform.tfstate"
n = len(json.loads(state.read_text()).get("resources", [])) if state.exists() else 0
print(f"deployed : {n} Terraform resources in {state if state.exists() else '(no state)'}")
if alive:
    print("next     : nothing; it's running. Follow it: bash scripts/auto_run.sh")
elif s.get("state") == "finished" and n == 0:
    print("next     : nothing; the run finished and nothing is deployed.")
elif s.get("state") == "finished":
    print("next     : the lab is still deployed. Remove it: bash scripts/teardown.sh")
else:
    print("next     : resume where it stopped: bash scripts/auto_run.sh   (or remove everything: bash scripts/teardown.sh)")
PY
[[ -f "$LOG" ]] && { echo "--- last lines of $LOG"; tail -n 5 "$LOG"; }
echo "--- clean up (either path): bash scripts/teardown.sh --what-if, then bash scripts/teardown.sh, then bash scripts/run.sh remains"
echo "    if teardown fails: bash scripts/cleanup_lab.sh (dry run), then bash scripts/cleanup_lab.sh --execute"
echo "    start again afterwards: the same command as before (bash scripts/auto_run.sh, or bash scripts/notebook.sh then Part 7)"
