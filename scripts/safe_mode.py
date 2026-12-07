"""Analyst switch for L4 global safe mode (containment disabled app-wide).

  python scripts/safe_mode.py status --project my-lab-project
  python scripts/safe_mode.py on  --project my-lab-project --reason "incident 42"
  python scripts/safe_mode.py off --project my-lab-project
  python scripts/safe_mode.py unquarantine-user me --project my-lab-project
  python scripts/safe_mode.py unquarantine-user operator --project my-lab-project   # era-lab-operator-sa, the
                                                                                   # identity Path 1 and the notebook use

--project uses the deployed lab's Firestore kill state (your gcloud application-default login, or
SEC_IMPERSONATE_SA if set). Without it, SEC_STATE_BACKEND decides; the in-memory store lives inside
the running agent process, so a separate script cannot reach it.
"""
from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from exposure_lab.security.kill_state import make_store  # noqa: E402


def main() -> None:
    """Show or change the kill-switch state."""
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["status", "on", "off", "unquarantine-user"])
    parser.add_argument("user_id", nargs="?")
    parser.add_argument("--reason", default="manual")
    parser.add_argument("--project", help="the deployed lab's project: use its Firestore kill state")
    args = parser.parse_args()
    if args.project:
        os.environ["SEC_STATE_BACKEND"] = "firestore"
        os.environ["SEC_GCP_PROJECT"] = args.project
    if args.command == "unquarantine-user" and not args.user_id:
        parser.error("unquarantine-user needs a user id, e.g. operator (the lab's operator account) or an email")
    if args.user_id == "operator":   # the deployed agent knows the operator account by its verified email
        if not args.project:
            parser.error("unquarantine-user operator needs --project")
        args.user_id = f"era-{os.environ.get('ERA_NAME_SUFFIX', 'lab')}-operator-sa@{args.project}.iam.gserviceaccount.com"
    store = make_store()
    if args.command == "on":
        store.set_global({"safe_mode": True, "reason": args.reason, "at": time.time()})
    elif args.command == "off":
        store.set_global({"safe_mode": False, "reason": args.reason, "at": time.time()})
    elif args.command == "unquarantine-user":
        profile = store.user_profile(args.user_id)
        profile["quarantined"] = False
        store.save_user_profile(args.user_id, profile)
    print(store.global_state())


if __name__ == "__main__":
    main()
