#!/usr/bin/env bash
# PATH 2: the notebook, served from Cloud Shell and opened through Web Preview.
#   cd ~/adk-runtime-security-lab && bash scripts/notebook.sh
# Wait for the green READY box, then click its link. Port 8080 is Web Preview's default, so the
# Web Preview button > "Preview on port 8080" works too (no port to change, no token to paste).
# Who can reach it: Jupyter listens on 127.0.0.1 only, so nothing outside your Cloud Shell VM can connect;
# the Web Preview proxy (which connects from 127.0.0.1) only lets YOUR Google account through, over HTTPS.
# No Jupyter token: behind that proxy Jupyter's login cookie doesn't reach its WebSocket connections
# ("Couldn't authenticate WebSocket connection", 403 on /api/events/subscribe), which leaves JupyterLab blank.
# Safe to re-run any time: it stops a notebook server left over from an earlier run first.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.local/bin:$PATH"
PORT="${PORT:-8080}"
LOG=logs/jupyter.log
mkdir -p logs
port_busy() { .venv/bin/python -c "import socket,sys; s=socket.socket(); s.settimeout(1); sys.exit(0 if s.connect_ex(('127.0.0.1',$1))==0 else 1)"; }

echo "Path 2: starting the notebook (Ctrl+C stops it; run this command again any time)."
if [[ -x .venv/bin/jupyter ]]; then
  echo "[1/3] Checking the Python environment (a few seconds)"
else
  echo "[1/3] First-time setup: Python packages + Jupyter. This takes about 3-5 minutes; progress shows below."
fi
LAB_SETUP_QUIET_NEXT=1 bash scripts/setup.sh --notebook

echo "[2/3] Starting Jupyter on port $PORT (about 10 seconds)"
# JupyterLab defaults for students: Markdown files (the READMEs and docs/LAB_MAP.md the notebook links to) open
# rendered, not as source; no "get Jupyter news?" pop-up. Rewritten on every start, so it is always in place.
mkdir -p .venv/share/jupyter/lab/settings
cat > .venv/share/jupyter/lab/settings/overrides.json <<'JSON'
{
  "@jupyterlab/docmanager-extension:plugin": {"defaultViewers": {"markdown": "Markdown Preview"}},
  "@jupyterlab/apputils-extension:notification": {"fetchNews": "false", "checkForUpdates": false}
}
JSON
# Stop notebook servers from earlier runs of this lab (any port), so an old link can't confuse you.
.venv/bin/jupyter server list --json 2>/dev/null | .venv/bin/python -c '
import json, os, sys
for line in sys.stdin:
    try: s = json.loads(line)
    except ValueError: continue
    if os.path.realpath(s.get("root_dir", "")) == os.path.realpath(os.getcwd()): print(s["port"])
' | while read -r old; do
  echo "      stopping the notebook server from an earlier run (port $old)"
  .venv/bin/jupyter server stop "$old" >/dev/null 2>&1 || true
done || true
# The guide's docs server (bash scripts/run.sh docs) also uses 8080: stop it; the guide opens inside Jupyter too.
if port_busy "$PORT" && pgrep -f "http.server $PORT" >/dev/null; then
  echo "      stopping the guide's docs server on port $PORT (open START_HERE.html from Jupyter's file list instead)"
  pkill -f "http.server $PORT" || true; sleep 1
fi
CHANGE_PORT=""
if port_busy "$PORT"; then
  for p in 8081 8082 8083 8084; do port_busy "$p" || { echo "      port $PORT is used by another program; using $p"; PORT=$p; CHANGE_PORT=1; break; }; done
  port_busy "$PORT" && { echo "Ports 8080-8084 are all in use. Close the other programs (or the other Cloud Shell tabs) and run this again." >&2; exit 1; }
fi

# The link (and the one web origin Jupyter accepts): Cloud Shell sets WEB_HOST;
# the cloudshell CLI is a fallback; outside Cloud Shell, localhost.
NB=lab/tree/notebooks/student_workshop.ipynb
if [[ -n "${WEB_HOST:-}" ]]; then BASE="https://${PORT}-${WEB_HOST}"
elif command -v cloudshell >/dev/null && BASE="$(cloudshell get-web-preview-url -p "$PORT" 2>/dev/null)" && [[ -n "$BASE" ]]; then BASE="${BASE%/}"
else BASE="http://127.0.0.1:${PORT}"; fi
URL="$BASE/$NB"
# Behind Web Preview, Jupyter sees a different Host than the browser's Origin (https://8080-cs-....cloudshell.dev),
# so it would block opening, saving and running notebooks as "cross-origin" (404). Allow exactly that one origin.
.venv/bin/jupyter lab --no-browser --ip=127.0.0.1 --port="$PORT" --port-retries=0 \
  --IdentityProvider.token= --ServerApp.password= --ServerApp.allow_remote_access=True \
  --ServerApp.allow_origin="$BASE" --ServerApp.trust_xheaders=True --ServerApp.root_dir="$PWD" >"$LOG" 2>&1 &
JPID=$!
stop() {   # Ctrl+C, a closed tab, or an error: stop Jupyter without its "Shut down? (y/n)" question
  trap - INT TERM HUP EXIT
  kill -0 "$JPID" 2>/dev/null || return 0
  echo; echo "Stopping Jupyter..."; kill -TERM "$JPID" 2>/dev/null || true; wait "$JPID" 2>/dev/null || true
  echo "Jupyter stopped. To start again:  bash scripts/notebook.sh  (then re-run the cell you were on)"
}
trap stop INT TERM HUP EXIT
for _ in $(seq 1 60); do
  curl -fs -o /dev/null "http://127.0.0.1:$PORT/api/status" && break
  kill -0 "$JPID" 2>/dev/null || { echo "Jupyter did not start. Last lines of $LOG:" >&2; tail -n 20 "$LOG" >&2; exit 1; }
  sleep 1
done
curl -fs -o /dev/null "http://127.0.0.1:$PORT/api/status" || { echo "Jupyter is slow to start; see $LOG" >&2; tail -n 20 "$LOG" >&2; exit 1; }

G=$'\e[1;32m'; B=$'\e[1m'; N=$'\e[0m'
echo "[3/3] Ready."
echo
echo "${G}==================================================================================${N}"
echo "${G} READY: click this link (Ctrl+click, or click then 'Open') to open the notebook:${N}"
echo
echo "${B}$URL${N}"
echo
if [[ -n "$CHANGE_PORT" ]]; then
  echo " Or: Web Preview button (top right) > Change port > $PORT"
else
  echo " Or: Web Preview button (top right) > Preview on port $PORT"
fi
echo
echo " Keep THIS Cloud Shell tab open while you work: closing it or pressing Ctrl+C here"
echo " stops the notebook. Away for more than 30 minutes? Click into this Cloud Shell tab and"
echo " press Enter now and then. Cloud Shell sleeps after 40 minutes idle; then reconnect, run"
echo "   cd ~/adk-runtime-security-lab && bash scripts/notebook.sh"
echo " again and re-run the cell you were on (the cells are safe to re-run)."
echo " Jupyter's own messages go to $LOG"
echo "${G}==================================================================================${N}"
wait "$JPID"
