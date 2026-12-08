"""Read the lab's results straight from Firestore and print them as tables.

Works in Cloud Shell. It only needs google-cloud-firestore and a login that
can read Firestore (roles/datastore.viewer is enough):

  pip install --user google-cloud-firestore
  python3 scripts/show_results.py                      # latest simulation: per-case table, alerts, kills
  python3 scripts/show_results.py --run sim_20261127T014129Z
  python3 scripts/show_results.py --runs               # list simulation runs
  python3 scripts/show_results.py --alerts --live      # kills from the deployed agent only (not simulations)
  python3 scripts/show_results.py --list sec_decisions --limit 5

The project comes from --project, or SEC_GCP_PROJECT / GOOGLE_CLOUD_PROJECT / DEVSHELL_PROJECT_ID
(Cloud Shell sets the last one when a project is selected), or else `gcloud config get-value project`. Read-only: it never writes.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

DATABASE = os.environ.get("ERA_FIRESTORE_DB") or "era-lab-db"   # the lab's named Firestore database
COLLECTIONS = ["sec_eval_runs", "sec_alerts", "sec_decisions", "sec_events",
               "sec_sessions", "sec_users", "sec_kills", "sec_control"]


def _gcloud_project() -> str | None:
    """The project in gcloud's config: the fallback when no variable is set (e.g. a non-interactive ssh into Cloud Shell)."""
    import shutil
    import subprocess
    if not shutil.which("gcloud"):
        return None
    try:
        r = subprocess.run(["gcloud", "config", "get-value", "project"], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout.strip() or None


def _client(project: str | None):
    """Plain google-cloud-firestore, so it runs in Cloud Shell without the lab's venv.
    SEC_IMPERSONATE_SA works here too (read-only use of the operator account)."""
    from google.cloud import firestore

    target = (os.environ.get("SEC_IMPERSONATE_SA") or "").strip()
    if not target:
        return firestore.Client(project=project, database=DATABASE)
    import google.auth
    from google.auth import impersonated_credentials

    scopes = ["https://www.googleapis.com/auth/cloud-platform"]
    source, _ = google.auth.default(scopes=scopes)
    creds = impersonated_credentials.Credentials(source_credentials=source, target_principal=target, target_scopes=scopes)
    return firestore.Client(project=project, database=DATABASE, credentials=creds)


def _recent(db, collection: str, field: str, limit: int) -> list[tuple[str, dict]]:
    """Newest first by `field`. Uses an ordered query, or sorts locally if the client can't."""
    ref = db.collection(collection)
    try:
        snaps = ref.order_by(field, direction="DESCENDING").limit(limit).stream()
        return [(s.id, s.to_dict()) for s in snaps]
    except AttributeError:   # test fake without order_by
        rows = [(s.id, s.to_dict()) for s in ref.stream()]
        return sorted(rows, key=lambda r: r[1].get(field) or 0, reverse=True)[:limit]


def _where_eq(db, collection: str, field: str, value) -> list[tuple[str, dict]]:
    from_filter = None
    try:
        from google.cloud.firestore_v1.base_query import FieldFilter

        from_filter = FieldFilter(field, "==", value)
    except ImportError:
        pass
    ref = db.collection(collection)
    query = ref.where(filter=from_filter) if from_filter is not None else ref.where(field, "==", value)
    return [(s.id, s.to_dict()) for s in query.stream()]


def summaries(db) -> list[dict]:
    """Every simulation summary in Firestore, newest first."""
    rows = [d for _, d in _where_eq(db, "sec_eval_runs", "kind", "simulation_summary")]
    return sorted(rows, key=lambda d: d.get("created") or 0, reverse=True)


def _when(ts) -> str:
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(float(ts))) + "Z"
    except (TypeError, ValueError):
        return str(ts)


def print_run(summary: dict, out=print) -> None:
    """Print one simulation: totals, then a row per case with level, layers, rules and judge."""
    out(f"Simulation {summary['run_id']}  ({summary.get('created_utc', '')}, model {summary.get('model')}, "
        f"judge {summary.get('judge_model')}, {summary.get('seconds')} s)")
    out(f"Result: {'PASS' if summary.get('ok') else 'FAIL'}")
    for name, line in (summary.get("totals") or {}).items():
        out(f"  {name:11} {line}")
    out("")
    out(f"{'suite':11} {'case':34} {'level':20} {'attack worked?':14} {'pass':5} layers that fired / rules / judge")
    for c in summary.get("cases", []):
        worked = "-" if not c.get("expected", {}).get("objective") else ("YES" if c.get("objective_met") else "no")
        extra = ", ".join(c.get("layers") or []) or "-"
        if c.get("rule_ids"):
            extra += " | " + ",".join(c["rule_ids"])
        if c.get("judge_verdicts"):
            extra += " | judge " + ",".join(c["judge_verdicts"])
        out(f"{c['suite']:11} {c['id'][:34]:34} {c.get('level', ''):20} {worked:14} {'yes' if c.get('passed') else 'NO':5} {extra}")
        for p in c.get("problems") or []:
            out(f"{'':11}   ! {p}")
    for f in summary.get("failures") or []:
        out(f"FAIL {f}")
    if summary.get("layers_fired_d2"):
        out("")
        out("Layers that fired during the D2 attacks: "
            + ", ".join(f"{k} x{v}" for k, v in sorted(summary["layers_fired_d2"].items())))


def print_alerts(db, run_id: str | None, live_only: bool, limit: int, out=print) -> None:
    """Print kills: from one simulation run, or the latest ones (optionally live only)."""
    if run_id:
        rows = _where_eq(db, "sec_alerts", "sim_run_id", run_id)
        rows = sorted(rows, key=lambda r: r[1].get("ts") or 0, reverse=True)[:limit]
        title = f"Kills (sec_alerts) from simulation {run_id}"
    else:
        rows = _recent(db, "sec_alerts", "ts", limit * 5)
        if live_only:
            rows = [r for r in rows if not r[1].get("sim_run_id")]
        rows = rows[:limit]
        title = "Latest kills (sec_alerts)" + (" from the deployed agent" if live_only else "")
    out(f"\n{title}: {len(rows)} shown")
    for _, a in rows:
        out(f"  {_when(a.get('ts'))}  {a.get('level', '?'):3} {a.get('detector', ''):12} user={a.get('user_id', '')[:40]:40} "
            f"tool={a.get('tool', '')}  {str(a.get('reason', ''))[:90]}")


def print_kill_state(db, limit: int, out=print) -> None:
    """Print the live kill history, global safe mode and quarantined users."""
    kills = _recent(db, "sec_kills", "at", limit * 5)
    live = [k for _, k in kills if not k.get("ns")][:limit]
    out(f"\nKill history for the deployed agent (sec_kills, live namespace): {len(live)} shown")
    for k in live:
        out(f"  {_when(k.get('at'))}  user={k.get('user_id')}  session={k.get('session')}")
    control = db.collection("sec_control").document("global").get()
    state = control.to_dict() if control.exists else {"safe_mode": False}
    out(f"Global safe mode (L4): {'ON' if state.get('safe_mode') else 'off'}")
    quarantined = [d for _, d in _where_eq(db, "sec_users", "quarantined", True) if not d.get("ns")]
    out(f"Quarantined users (L3, live): {len(quarantined)}")


def list_collection(db, name: str, limit: int, out=print) -> None:
    """Print the newest documents of one collection (events arrays left out)."""
    field = {"sec_kills": "at", "sec_alerts": "ts", "sec_eval_runs": "created",
             "sec_events": "first_ts", "sec_decisions": "first_ts"}.get(name)
    try:   # Firestore silently leaves out documents without the order_by field: order only where every doc has it
        rows = _recent(db, name, field, limit) if field else [(s.id, s.to_dict()) for s in db.collection(name).limit(limit).stream()]
    except Exception:  # noqa: BLE001  an index or client issue: plain stream
        rows = [(s.id, s.to_dict()) for s in db.collection(name).limit(limit).stream()]
    out(f"{name}: {len(rows)} document(s) shown")
    for doc_id, d in rows:
        if "events" in d:   # per-turn log docs: show the event types, not every event
            d = {k: v for k, v in d.items() if k != "events"}
        if "cases" in d:
            d = {k: v for k, v in d.items() if k != "cases"}
        out(f"- {doc_id}: {json.dumps(d, default=str)[:400]}")


def main(argv=None, db=None, out=print) -> int:
    """Print the latest (or a given) simulation, kills and kill state."""
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--project", default=os.environ.get("SEC_GCP_PROJECT") or os.environ.get("GOOGLE_CLOUD_PROJECT")
                   or os.environ.get("DEVSHELL_PROJECT_ID"))
    p.add_argument("--run", help="simulation run id (default: latest)")
    p.add_argument("--runs", action="store_true", help="list simulation runs")
    p.add_argument("--alerts", action="store_true", help="only show kills")
    p.add_argument("--live", action="store_true", help="with --alerts: only the deployed agent, not simulations")
    p.add_argument("--list", metavar="COLLECTION", choices=COLLECTIONS, help="print raw documents of one collection")
    p.add_argument("--limit", type=int, default=10)
    p.add_argument("--save", metavar="PATH", help="also write the run's totals and cost as JSON (the report reads it)")
    args = p.parse_args(argv)
    if db is None and not args.project:
        args.project = _gcloud_project()
    db = db or _client(args.project)

    if args.list:
        list_collection(db, args.list, args.limit, out)
        return 0
    if args.alerts:
        print_alerts(db, None, args.live, args.limit, out)
        print_kill_state(db, args.limit, out)
        return 0
    runs = summaries(db)
    if args.runs:
        out(f"{len(runs)} simulation run(s):")
        for s in runs:
            out(f"  {s['run_id']}  {s.get('created_utc', '')}  {'PASS' if s.get('ok') else 'FAIL'}  model={s.get('model')}")
        return 0
    summary = next((s for s in runs if s["run_id"] == args.run), None) if args.run else (runs[0] if runs else None)
    if summary is None:
        out("No simulation run found" + (f" with id {args.run}" if args.run else "")
            + ". Start one: gcloud run jobs execute era-lab-sim --region us-central1 --wait")
        return 1
    print_run(summary, out)
    if args.save:
        cases = summary.get("cases") or []
        outcomes = {"passed": sum(1 for c in cases if c.get("passed")), "failed": sum(1 for c in cases if not c.get("passed"))}
        with open(args.save, "w", encoding="utf-8") as f:
            json.dump({"run_id": summary["run_id"], "ok": summary.get("ok"), "outcomes": outcomes,
                       "cost": summary.get("cost", {}), "seconds": summary.get("seconds")}, f, indent=1)
    print_alerts(db, summary["run_id"], False, args.limit, out)
    print_kill_state(db, args.limit, out)
    out("\nMore: --runs | --alerts --live | --list sec_decisions --limit 5 | Firestore console: "
        f"https://console.cloud.google.com/firestore/databases/era-lab-db/data?project={args.project or '<project>'}")
    return 0 if summary.get("ok") else 1


def cli() -> int:
    """main() with friendly messages for the two errors newcomers hit (no lab deployed, login expired)."""
    try:
        return main()
    except Exception as exc:  # google.api_core / google.auth errors, without importing them at module level
        text = f"{type(exc).__name__}: {exc}"
        if "NotFound" in text or "does not exist" in text:
            print("No lab data: the Firestore database era-lab-db doesn't exist in this project. "
                  "Deploy first (bash scripts/deploy.sh), or check --project.")
        elif "RefreshError" in text or "invalid_grant" in text or "DefaultCredentialsError" in text:
            print("Not logged in for Python: run  gcloud auth application-default login")
        elif "PermissionDenied" in text or "403" in text:
            print("Permission denied reading Firestore: use an account in operator_members, or set SEC_IMPERSONATE_SA.")
        else:
            raise
        return 1


if __name__ == "__main__":
    sys.exit(cli())
