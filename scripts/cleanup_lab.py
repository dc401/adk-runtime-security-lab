"""Delete every lab resource in a project, even when Terraform state is broken, missing or locked.

  python scripts/cleanup_lab.py                      # dry run: lists what it would delete, and why
  python scripts/cleanup_lab.py --execute            # asks you to type the project id, then deletes
  python scripts/cleanup_lab.py --execute --yes PROJECT_ID   # unattended (Path 1 teardown fallback)
  python scripts/cleanup_lab.py --reset-local-state  # also back up and remove local Terraform state and lock files
  python scripts/cleanup_lab.py --purge-logs [--execute]   # also delete log names that only the lab wrote to
  python scripts/cleanup_lab.py --fail-if-found      # dry run that exits 1 when anything of the lab is left

What stays after a teardown, by design: log entries already written to the project's _Default bucket (deleted when
its retention ends, 30 days by default; audit logs in _Required stay 400 days and can't be deleted), and the enabled
APIs (enabling costs nothing; the lab never disables APIs). The lab creates no log bucket or sink, no API key, no secret.
--purge-logs is careful: `gcloud logging logs delete NAME` deletes EVERY entry of that log name in the project, so a
log name is only deleted when all its recent entries came from lab resources (era-*).

How it finds the lab: a resource is deleted only if it carries the label lab=exposure-response-lab, or its name
starts with the lab prefix (era-, or <project>-era- for buckets). Anything with neither is skipped and listed.
It never touches APIs, the project, billing, Secret Manager, or any other service.

Order (dependencies first): Cloud Run services and jobs, Cloud Scheduler jobs, Artifact Registry repositories,
Cloud Storage buckets (and their objects), Firestore databases, log-based metrics, dashboards, alert policies, notification
channels, project IAM bindings of lab service accounts, lab service accounts, custom roles.

Safe to re-run: what is already gone is skipped. Transient errors (connection refused, 503, UNAVAILABLE, deadline)
are retried with backoff. Firestore: a deleted database ID can be reused only about 5 minutes later; the next deploy
simply waits and retries (see infra/README.md).
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
LABEL_KEY, LABEL_VALUE = "lab", "exposure-response-lab"
PREFIX = "era-"
REGION = "us-central1"
TRANSIENT = ("connection refused", "503", "unavailable", "deadline", "try again", "temporarily", "internal error",
             "connection reset", "timed out", "429")
STATE_HOME = Path.home() / ".era-lab"


def gcloud(*args: str) -> tuple[int, str]:
    """Run gcloud; return (exit code, stdout + stderr). Tests replace this function."""
    exe = shutil.which("gcloud") or shutil.which("gcloud.cmd") or "gcloud"
    env = {**os.environ, "CLOUDSDK_CORE_DISABLE_PROMPTS": "1"}   # never wait for an answer nobody gives
    try:
        r = subprocess.run([exe, *args], capture_output=True, text=True, stdin=subprocess.DEVNULL, env=env, timeout=300)
    except subprocess.TimeoutExpired:
        return 1, "deadline: gcloud did not answer within 300 s"
    # On success only stdout: gcloud writes notes like "Listing items under project ..." to stderr, which would break
    # the JSON. On failure both, so the error text can be read (retry on transient errors, "not found" = done).
    return r.returncode, (r.stdout or "") if r.returncode == 0 else (r.stdout or "") + (r.stderr or "")


def gcloud_json(run, *args: str) -> list:
    code, out = run(*args, "--format=json")
    if code != 0:
        return []
    try:
        start = min(i for i in (out.find("["), out.find("{")) if i >= 0)
        data = json.loads(out[start:])
    except (ValueError, json.JSONDecodeError):
        return []
    return data if isinstance(data, list) else [data]


def is_lab(name: str, labels: dict | None, project: str) -> str:
    """Why a resource belongs to the lab ('' = it does not, never delete it)."""
    short = name.rsplit("/", 1)[-1]
    if (labels or {}).get(LABEL_KEY) == LABEL_VALUE:
        return f"label {LABEL_KEY}={LABEL_VALUE}"
    if short.startswith(PREFIX) or short.startswith(f"{project}-{PREFIX}"):
        return f"name starts with {PREFIX}"
    return ""


# ---------------------------------------------------------------- discovery: one small function per resource type
def find(run, project: str) -> list[dict]:
    """Every resource of the types the lab creates, with its labels; is_lab() decides later."""
    p = f"--project={project}"
    found: list[dict] = []

    def add(kind, name, labels, delete):
        found.append({"kind": kind, "name": name, "labels": labels or {}, "delete": delete})

    for s in gcloud_json(run, "run", "services", "list", p, f"--region={REGION}"):
        n = s["metadata"]["name"]
        add("Cloud Run service", n, s["metadata"].get("labels"), ["run", "services", "delete", n, p, f"--region={REGION}", "--quiet"])
    for j in gcloud_json(run, "run", "jobs", "list", p, f"--region={REGION}"):
        n = j["metadata"]["name"]
        add("Cloud Run job", n, j["metadata"].get("labels"), ["run", "jobs", "delete", n, p, f"--region={REGION}", "--quiet"])
    for j in gcloud_json(run, "scheduler", "jobs", "list", p, f"--location={REGION}"):
        n = j["name"].rsplit("/", 1)[-1]
        add("Cloud Scheduler job", n, None, ["scheduler", "jobs", "delete", n, p, f"--location={REGION}", "--quiet"])
    for r in gcloud_json(run, "artifacts", "repositories", "list", p, f"--location={REGION}"):
        n = r["name"].rsplit("/", 1)[-1]
        add("Artifact Registry repository", n, r.get("labels"), ["artifacts", "repositories", "delete", n, p, f"--location={REGION}", "--quiet"])
    for b in gcloud_json(run, "storage", "buckets", "list", p):
        n = b.get("name") or b.get("id", "")
        add("Cloud Storage bucket", n, b.get("labels") or b.get("default_labels"), ["storage", "rm", "--recursive", f"gs://{n}", p, "--quiet"])
    for d in gcloud_json(run, "firestore", "databases", "list", p):
        n = d["name"].rsplit("/", 1)[-1]
        add("Firestore database", n, d.get("labels") or d.get("tags"), ["firestore", "databases", "delete", f"--database={n}", p, "--quiet"])
    for m in gcloud_json(run, "logging", "metrics", "list", p):
        n = m["name"].rsplit("/", 1)[-1]
        add("log-based metric", n, m.get("labels"), ["logging", "metrics", "delete", n, p, "--quiet"])
    for a in gcloud_json(run, "alpha", "monitoring", "policies", "list", p):
        add("alert policy", a.get("displayName", a["name"]), a.get("userLabels"), ["alpha", "monitoring", "policies", "delete", a["name"], p, "--quiet"])
    for d in gcloud_json(run, "monitoring", "dashboards", "list", p):
        add("dashboard", d.get("displayName", d["name"]), d.get("labels"), ["monitoring", "dashboards", "delete", d["name"], p, "--quiet"])
    for c in gcloud_json(run, "beta", "monitoring", "channels", "list", p):
        add("notification channel", c.get("displayName", c["name"]), c.get("userLabels"),
            ["beta", "monitoring", "channels", "delete", c["name"], p, "--force", "--quiet"])
    policy = gcloud_json(run, "projects", "get-iam-policy", project)
    for b in (policy[0].get("bindings", []) if policy else []):
        for member in b.get("members", []):
            email = member.split(":", 1)[-1]
            if member.startswith("serviceAccount:") and email.startswith(PREFIX) and email.endswith(f"@{project}.iam.gserviceaccount.com"):
                add("project IAM binding", f"{b['role']} {email.split('@')[0]}", None,
                    ["projects", "remove-iam-policy-binding", project, f"--member={member}", f"--role={b['role']}", "--condition=None", "--quiet"])
    for sa in gcloud_json(run, "iam", "service-accounts", "list", p):
        add("service account", sa["email"].split("@")[0], None, ["iam", "service-accounts", "delete", sa["email"], p, "--quiet"])
    for role in gcloud_json(run, "iam", "roles", "list", p):
        n = role["name"].rsplit("/", 1)[-1]
        add("custom role", n, None, ["iam", "roles", "delete", n, p, "--quiet"])
    return found


def lab_resources(run, project: str) -> tuple[list[dict], list[dict]]:
    """(lab resources with the reason, everything else of the same types)."""
    mine, others = [], []
    for r in find(run, project):
        name = r["name"].split(" ", 1)[-1] if r["kind"] == "project IAM binding" else r["name"]
        r["why"] = is_lab(name, r["labels"], project)
        (mine if r["why"] else others).append(r)
    return mine, others


def state_names(state_text: str) -> set[str] | None:
    """Every name a Terraform state file manages (short names, account ids, display names), read straight from the
    state JSON so no provider or network is needed. '' (no state yet) gives an empty set; an unreadable state gives
    None, and callers must then delete nothing."""
    names: set[str] = set()
    if not state_text.strip():
        return names

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key in ("name", "account_id", "repository_id", "display_name", "email") and isinstance(value, str) and value:
                    names.add(value.rsplit("/", 1)[-1].split("@")[0])
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)
    try:
        state = json.loads(state_text)
    except json.JSONDecodeError:
        return None
    if not isinstance(state, dict) or "resources" not in state:
        return None
    walk(state["resources"])
    return names


GONE = ("not found", "notfound", "not_found", "does not exist", "permission_denied", "does not have permission", "403", "404")


def stale(run, project: str, state_text: str) -> list[str]:
    """Core lab resources the Terraform state lists but the project no longer has (deleted outside Terraform: a cleanup,
    a console click). Terraform can't plan around some of them (reading a deleted repository's IAM policy gives 403),
    so the caller starts from a clean state instead. A resource counts as gone only on a clear not-found or 403 answer;
    a network error never does."""
    p = f"--project={project}"
    checks = {
        "google_service_account": lambda a: ["iam", "service-accounts", "describe", a.get("email", ""), p],
        "google_artifact_registry_repository": lambda a: ["artifacts", "repositories", "describe", a.get("repository_id", ""), p,
                                                          f"--location={a.get('location') or REGION}"],
        "google_storage_bucket": lambda a: ["storage", "buckets", "describe", f"gs://{a.get('name', '')}", p],
        "google_firestore_database": lambda a: ["firestore", "databases", "describe", f"--database={a.get('name', '')}", p],
        "google_cloud_run_v2_service": lambda a: ["run", "services", "describe", a.get("name", ""), p, f"--region={a.get('location') or REGION}"],
    }
    try:
        resources = json.loads(state_text or "{}").get("resources") or []
    except (json.JSONDecodeError, AttributeError):
        return []
    gone = []
    for r in resources:
        if r.get("mode") != "managed" or r.get("type") not in checks:
            continue
        for inst in r.get("instances") or []:
            cmd = checks[r["type"]](inst.get("attributes") or {})
            code, text = run(*cmd, "--format=value(name)")
            if code != 0 and any(g in text.lower() for g in GONE):
                gone.append(f"{r['type']}.{r['name']}")
    return gone


def leftovers(run, project: str, prefix: str, managed: set[str]) -> list[dict]:
    """Lab resources named <prefix>-... (e.g. era-lab-agent) that exist in the project but are NOT in the Terraform state:
    left behind by an old or interrupted setup or teardown. A deploy would fail on them with 'already exists'.
    Only names with this exact prefix count, so other services and other suffixes are never touched."""
    def ours(name: str) -> bool:
        return name == prefix or name.startswith((f"{prefix}-", f"{prefix} ", f"{project}-{prefix}-"))
    out = []
    for r in find(run, project):
        if r["kind"] == "project IAM binding":
            sa = r["name"].split(" ", 1)[-1]
            if ours(sa) and sa not in managed:
                out.append(r)
        elif ours(r["name"]) and r["name"] not in managed:
            out.append(r)
    return out


def delete(run, resource: dict, sleep=time.sleep, out=print) -> bool:
    """Delete one resource; retry transient errors with backoff; 'not found' counts as done."""
    for attempt in range(1, 6):
        code, text = run(*resource["delete"])
        low = text.lower()
        if code == 0 or "not found" in low or "notfound" in low or "does not exist" in low:
            out(f"  deleted  {resource['kind']}: {resource['name']}")
            return True
        if not any(t in low for t in TRANSIENT) or attempt == 5:
            out(f"  FAILED   {resource['kind']}: {resource['name']}: {text.strip().splitlines()[-1][:160] if text.strip() else code}")
            return False
        out(f"  retry {attempt} {resource['kind']}: {resource['name']} (transient error)")
        sleep(min(60, 5 * 2 ** attempt))
    return False


def purge_logs(run, project: str, execute: bool, out=print) -> list[str]:
    """Delete log names that only the lab wrote to in the last 30 days; shared log names are listed and kept."""
    since = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    p = f"--project={project}"
    entries = gcloud_json(run, "logging", "read", f'(resource.labels.service_name:"{PREFIX}" OR resource.labels.job_name:"{PREFIX}") '
                                                 f'AND timestamp>="{since}"', "--limit=2000", p)
    names = sorted({e["logName"].split("/logs/")[-1] for e in entries} - {""})
    names = [n for n in names if not n.startswith("cloudaudit.googleapis.com")]   # audit logs are never purged
    deleted = []
    if not names:
        out("  no lab log entries found (nothing to purge)")
    for log_id in names:
        recent = gcloud_json(run, "logging", "read", f'logName="projects/{project}/logs/{log_id}" AND timestamp>="{since}"', "--limit=2000", p)
        lab = sum(1 for e in recent if any(str(((e.get("resource") or {}).get("labels") or {}).get(k, "")).startswith(PREFIX)
                                           for k in ("service_name", "job_name")))
        other = len(recent) - lab
        name = log_id.replace("%2F", "/")
        if other:
            out(f"  keep   {name}: also holds {other} entries from other resources (deleting it would remove theirs too)")
            continue
        out(f"  {'delete' if execute else 'would delete'} {name} ({lab} lab entries)")
        if execute and run("logging", "logs", "delete", log_id, p, "--quiet")[0] == 0:
            deleted.append(log_id)
    return deleted


def remains_report(left: list[dict], out=print) -> None:
    """What a project keeps after teardown (read-only)."""
    out("=== what remains")
    out("  lab resources: " + ("none (nothing labelled lab=exposure-response-lab or named era-*)" if not left
                               else ", ".join(f"{r['kind']} {r['name']}" for r in left) + "  <- run: bash scripts/cleanup_lab.sh --execute"))
    out("  logs: entries already written stay in the _Default bucket until its retention ends (30 days by default; audit"
        " logs in _Required: 400 days, free). The lab creates no log bucket or sink. --purge-logs removes lab-only log names.")
    out("  APIs: left enabled on purpose (enabling costs nothing, and other workloads may use them).")
    out("  keys and secrets: none (the lab reaches Gemini through Vertex AI with your login).")


def reset_local_state(out=print) -> Path | None:
    """Back up and remove local Terraform state and lock files (infra/ and ~/.era-lab/state)."""
    files = [p for d in (LAB / "infra", STATE_HOME / "state") if d.exists()
             for p in d.iterdir() if p.name.startswith(("terraform.tfstate", ".terraform.tfstate.lock"))]
    if not files:
        out("  no local Terraform state or lock files")
        return None
    backup = STATE_HOME / "backup" / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup.mkdir(parents=True, exist_ok=True)
    for f in files:
        shutil.copy2(f, backup / f.name)
        f.unlink()
        out(f"  moved {f} -> {backup / f.name}")
    return backup


def main(argv=None, run=gcloud, ask=input, sleep=time.sleep, out=print) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--project", default="")
    ap.add_argument("--execute", action="store_true", help="really delete (default: dry run)")
    ap.add_argument("--yes", metavar="PROJECT_ID", default="", help="skip the prompt; must equal the project id")
    ap.add_argument("--reset-local-state", action="store_true", help="back up and remove local Terraform state and locks")
    ap.add_argument("--purge-logs", action="store_true", help="also delete log names only the lab wrote to (with --execute)")
    ap.add_argument("--logs-only", action="store_true", help="with --purge-logs --execute: delete only the log names, no resources")
    ap.add_argument("--fail-if-found", action="store_true", help="dry run: exit 1 if any lab resource exists (teardown's check)")
    args = ap.parse_args(argv)
    project = args.project or (run("config", "get-value", "project")[1].strip().splitlines() or [""])[-1]
    if not project:
        out("no project: pass --project or run  gcloud config set project PROJECT_ID")
        return 2
    mine, others = lab_resources(run, project)
    out(f"=== lab resources in {project}: {len(mine)} ({'delete' if args.execute else 'dry run: nothing is deleted'})")
    for r in mine:
        out(f"  {r['kind']}: {r['name']}   [{r['why']}]")
    out(f"  skipped (not the lab's): {len(others)} other resources of the same types")
    if args.execute and mine and not args.logs_only:
        confirmed = args.yes or ask(f"Type the project id ({project}) to delete these {len(mine)} resources: ").strip()
        if confirmed != project:
            out("  not confirmed: nothing deleted")
            return 2
        for r in mine:
            delete(run, r, sleep=sleep, out=out)
    if args.reset_local_state and args.execute:
        reset_local_state(out)
    if args.purge_logs:
        out("=== lab-only log names" + ("" if args.execute else " (dry run)"))
        purge_logs(run, project, args.execute, out)
    if not args.execute:
        remains_report(mine, out)
        return 1 if args.fail_if_found and mine else 0
    left, _ = lab_resources(run, project)
    remains_report(left, out)
    if mine and not left:
        # Everything is gone, so the local Terraform state and Path 1's progress describe a lab that no longer exists.
        # Back them up and clear them, so the next Path 1 or Path 2 run deploys from scratch.
        reset_local_state(out)
        progress = STATE_HOME / "auto_run.state.json"
        if progress.exists():
            progress.unlink()
            out(f"  reset Path 1 progress ({progress})")
        out("  To use the lab again, run the same Path 1 or Path 2 command: deploy re-creates everything.")
    return 0 if not left else 1


if __name__ == "__main__":
    sys.exit(main())
