#!/usr/bin/env bash
# One-time setup in Google Cloud Shell (safe to re-run; a few seconds when nothing changed).
#   bash scripts/setup.sh              # Python venv + requirements + Terraform
#   bash scripts/setup.sh --notebook   # also Jupyter, for Path 2
# Cloud Shell's home folder (5 GB) persists between sessions; the VM itself is recycled after about
# 40 minutes of inactivity, which is why Terraform is installed into ~/.local/bin (it survives).
# Prints one line per step so a long first install never looks frozen (pressing Ctrl+C during pip shows
# "ERROR: Operation cancelled by user"; just run the same command again).
set -euo pipefail
cd "$(dirname "$0")/.."
TF_VERSION=1.9.8
BIN="$HOME/.local/bin"
mkdir -p "$BIN"
export PATH="$BIN:$PATH"
MODE="agent"; [[ "${1:-}" == "--notebook" ]] && MODE="notebook"
say() { echo "setup: $*"; }
# The venv with Jupyter is about 1.4 GB of the 5 GB Cloud Shell home: warn early instead of failing halfway.
avail_kb=$(df -Pk "$HOME" | awk 'NR==2 {print $4}')
# Below 1.5 GB pip fails partway with "No space left on device", so stop before starting (ERA_SKIP_DISK_CHECK=1 overrides).
if [[ ! -d .venv && "${avail_kb:-0}" -lt 2000000 ]]; then
  echo "warning: only $((avail_kb / 1024)) MB free in your Cloud Shell home; the lab needs about 2 GB."
  echo "         Free space first: du -sh ~/* ~/.cache | sort -h  shows what uses it. Old lab copies (each has its own"
  echo "         .venv) and ~/.cache/pip are safe to delete; keep ~/.era-lab (the deployed lab's Terraform state)."
  if [[ "${avail_kb:-0}" -lt 1500000 && "${ERA_SKIP_DISK_CHECK:-0}" != "1" ]]; then
    echo "setup: stopped before installing anything (less than 1.5 GB free). Free space, then run the same command again."
    exit 1
  fi
fi
if [[ ! -x .venv/bin/python ]]; then
  say "creating the Python environment (.venv)"
  python3 -m venv .venv
  .venv/bin/python -m pip install --quiet --disable-pip-version-check --upgrade pip
fi
# Skip pip entirely when the requirements are already installed for this mode (stamp = hash of the files).
reqs=(requirements.txt); [[ "$MODE" == "notebook" ]] && reqs+=(requirements-dev.txt)
hash_of() { cat "$@" | sha256sum | cut -d' ' -f1; }
want="$MODE $(hash_of "${reqs[@]}")"
nb_done="notebook $(hash_of requirements.txt requirements-dev.txt)"   # a notebook install covers the agent one
stamp=.venv/.lab-installed
if grep -qxF -e "$want" -e "$nb_done" "$stamp" 2>/dev/null && { [[ "$MODE" == "agent" ]] || grep -qxF "$want" "$stamp"; }; then
  say "Python packages already installed"
else
  if [[ "$MODE" == "notebook" ]]; then
    say "installing Python packages + Jupyter (first time: about 3-5 minutes; please wait, don't press Ctrl+C)"
  else
    say "installing Python packages (first time: about 2-3 minutes; please wait, don't press Ctrl+C)"
  fi
  for r in "${reqs[@]}"; do
    say "  pip install -r $r"
    set +e   # show one line per package being fetched; pip errors still go to the screen (stderr)
    .venv/bin/python -m pip install --disable-pip-version-check --progress-bar off -r "$r" \
      | awk '/^Collecting /{sub(/ \(from .*/, ""); print "    " $0; fflush()}
             /^Successfully installed/{print "    installed " NF-2 " packages"; fflush()}'
    rc=${PIPESTATUS[0]}; set -e
    [[ $rc -eq 0 ]] || { echo "setup: pip failed (see the error above); run the same command again" >&2; exit 1; }
  done
  echo "$want" > "$stamp"
fi
if ! command -v terraform >/dev/null; then
  say "installing Terraform $TF_VERSION into $BIN (Cloud Shell doesn't include it)"
  tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
  base="https://releases.hashicorp.com/terraform/$TF_VERSION"; zip="terraform_${TF_VERSION}_linux_amd64.zip"
  curl -fsSL -o "$tmp/$zip" "$base/$zip"
  curl -fsSL -o "$tmp/sums" "$base/terraform_${TF_VERSION}_SHA256SUMS"
  (cd "$tmp" && grep " $zip\$" sums | sha256sum -c --quiet)   # stop if the download is not genuine
  unzip -q -o "$tmp/$zip" terraform -d "$BIN"
fi
grep -q '.local/bin' "$HOME/.bashrc" 2>/dev/null || echo 'export PATH="$HOME/.local/bin:$PATH"' >> "$HOME/.bashrc"
[[ -f .env ]] || cp .env.example .env
say "done: $(.venv/bin/python --version), $(terraform version | head -1), venv $(du -sh .venv | cut -f1)"
[[ -n "${LAB_SETUP_QUIET_NEXT:-}" ]] || echo "Next: Path 1  bash scripts/auto_run.sh   |   Path 2  bash scripts/notebook.sh"
