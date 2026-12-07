"""Prepare a Google Cloud project for the lab. Safe to re-run; never disables anything; creates nothing billable.

  python scripts/bootstrap.py                      # project from `gcloud config`; enables what's missing
  python scripts/bootstrap.py --project my-proj    # a specific project
  python scripts/bootstrap.py --dry-run            # only report what it would do
  python scripts/bootstrap.py --no-model-check     # skip the one tiny Gemini call at the end

Checks, in order, with a green (ok) / amber (warn) / red (stop) line each:
  1. your gcloud account and project, and that Application Default Credentials work
  2. your permissions on the project (testIamPermissions on what deploy needs; Owner has all of them)
  3. org policies that commonly block the lab (resource locations, Cloud Run ingress, allowed members)
  4. the APIs from infra/required_apis.yaml (the one list Terraform and the docs also use): enables the
     missing ones in one batch, then polls with backoff until they answer (new projects lag a few minutes)
  5. billing is enabled (with the console link if it isn't)
  6. one tiny Gemini call on Vertex AI with your ADC (about $0.0002)
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import time
from pathlib import Path

import yaml

LAB = Path(__file__).resolve().parents[1]
APIS_FILE = LAB / "infra" / "required_apis.yaml"
CRM = "https://cloudresourcemanager.googleapis.com/v1"
SU = "https://serviceusage.googleapis.com/v1"
# What deploy needs to be allowed to do (checked with testIamPermissions; Owner has all of them).
NEEDED_PERMISSIONS = [
    "resourcemanager.projects.setIamPolicy", "iam.serviceAccounts.create", "iam.serviceAccounts.actAs",
    "serviceusage.services.enable", "run.services.create", "run.jobs.create", "datastore.databases.create",
    "artifactregistry.repositories.create", "storage.buckets.create", "cloudbuild.builds.create",
    "logging.logMetrics.create", "aiplatform.endpoints.predict",
]
ORG_POLICIES = {
    "constraints/gcp.resourceLocations": "the lab uses us-central1 (Cloud Run, registry, bucket, Firestore nam5) and global (Gemini)",
    "constraints/run.allowedIngress": "the lab's Cloud Run services use ingress 'all' (still IAM-locked: anonymous gets 403)",
    "constraints/iam.allowedPolicyMemberDomains": "the lab grants roles to your own user and its service accounts",
}


def required_services(schedule: bool = False, budget: bool = False) -> list[str]:
    """The APIs from infra/required_apis.yaml that apply to this setup."""
    wanted = {"always", *(["schedule"] if schedule else []), *(["budget"] if budget else [])}
    return [a["service"] for a in yaml.safe_load(APIS_FILE.read_text(encoding="utf-8"))["apis"] if a.get("when", "always") in wanted]


class Checklist:
    """Collects ok / warn / stop lines and prints them as they happen."""

    def __init__(self, out=print):
        self.out, self.items = out, []

    def add(self, status: str, text: str) -> None:
        mark = {"ok": "\033[32m ok  \033[0m", "warn": "\033[33mwarn \033[0m", "stop": "\033[31mSTOP \033[0m"}[status]
        self.items.append((status, text))
        self.out(f"  {mark} {text}")

    @property
    def stopped(self) -> bool:
        return any(s == "stop" for s, _ in self.items)


def gcloud_value(*args: str) -> str:
    """A single value from gcloud (empty when gcloud is missing or fails)."""
    exe = shutil.which("gcloud") or shutil.which("gcloud.cmd")
    if not exe:
        return ""
    r = subprocess.run([exe, *args], capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else ""


def check_billing(session, project: str, c: Checklist) -> None:
    r = session.get(f"https://cloudbilling.googleapis.com/v1/projects/{project}/billingInfo", timeout=30)
    if r.status_code == 200 and r.json().get("billingEnabled"):
        c.add("ok", "billing is enabled")
    elif r.status_code == 200:
        c.add("stop", f"billing is NOT enabled: link a billing account at https://console.cloud.google.com/billing/linkedaccount?project={project}")
    else:
        c.add("warn", f"could not read billing (HTTP {r.status_code}); check https://console.cloud.google.com/billing/linkedaccount?project={project}")


def check_permissions(session, project: str, c: Checklist) -> None:
    r = session.post(f"{CRM}/projects/{project}:testIamPermissions", json={"permissions": NEEDED_PERMISSIONS}, timeout=30)
    if r.status_code != 200:
        c.add("warn", f"could not test your permissions (HTTP {r.status_code}); Owner on the project is the simple answer")
        return
    missing = sorted(set(NEEDED_PERMISSIONS) - set(r.json().get("permissions", [])))
    if missing:
        c.add("stop", "you are missing permissions: " + ", ".join(missing) + ". Ask for the Owner role on the project.")
    else:
        c.add("ok", f"you have every permission deploy needs ({len(NEEDED_PERMISSIONS)} checked)")


def check_org_policies(session, project: str, c: Checklist) -> None:
    blocked = []
    for constraint, why in ORG_POLICIES.items():
        r = session.post(f"{CRM}/projects/{project}:getEffectiveOrgPolicy", json={"constraint": constraint}, timeout=30)
        if r.status_code != 200:
            continue
        policy = r.json().get("listPolicy") or {}
        if policy.get("allowedValues") or policy.get("deniedValues") or policy.get("allValues") == "DENY":
            blocked.append(f"{constraint} is restricted ({why})")
    for line in blocked:
        c.add("warn", line + ": if a deploy step fails, ask your admin")
    if not blocked:
        c.add("ok", "no restricting org policy on locations, Cloud Run ingress or allowed members")


def enabled_services(session, project: str) -> set[str]:
    names, token = set(), ""
    while True:
        r = session.get(f"{SU}/projects/{project}/services?filter=state:ENABLED&pageSize=200" + (f"&pageToken={token}" if token else ""), timeout=60)
        if r.status_code != 200:
            return names
        body = r.json()
        names |= {s["config"]["name"] for s in body.get("services", [])}
        token = body.get("nextPageToken", "")
        if not token:
            return names


def enable_apis(session, project: str, services: list[str], c: Checklist, dry_run: bool, sleep=time.sleep) -> None:
    have = enabled_services(session, project)
    missing = [s for s in services if s not in have]
    if not missing:
        c.add("ok", f"all {len(services)} required APIs are enabled")
        return
    if dry_run:
        c.add("warn", f"would enable {len(missing)} APIs: {', '.join(missing)}")
        return
    r = session.post(f"{SU}/projects/{project}/services:batchEnable", json={"serviceIds": missing}, timeout=120)
    if r.status_code != 200:
        c.add("stop", f"enabling APIs failed: HTTP {r.status_code} {r.text[:160]}. Fallback in Cloud Shell: "
                      f"gcloud services enable {' '.join(missing)} --project {project}")
        return
    delay = 5
    for _ in range(30):   # new projects can take minutes before the APIs answer
        if set(missing) <= enabled_services(session, project):
            c.add("ok", f"enabled {len(missing)} APIs: {', '.join(missing)}")
            return
        sleep(delay)
        delay = min(delay * 2, 30)
    c.add("stop", f"APIs still not enabled after waiting: {', '.join(missing)}. Re-run bootstrap in a few minutes, or: "
                  f"gcloud services enable {' '.join(missing)} --project {project}")


def check_model(project: str, c: Checklist) -> None:
    """One tiny Gemini call on Vertex AI with ADC (retries while a just-enabled API warms up)."""
    from google import genai
    from google.genai import types
    client = genai.Client(vertexai=True, project=project, location="global")
    for attempt in range(4):
        try:
            client.models.generate_content(model="gemini-3.8-flash", contents="Answer with the word: ready",
                                           config=types.GenerateContentConfig(max_output_tokens=32))
            c.add("ok", "Gemini on Vertex AI answered with your login (ADC)")
            return
        except Exception as error:  # noqa: BLE001 - report it in plain words
            message = f"{type(error).__name__}: {str(error)[:160]}"
            if attempt < 3 and ("SERVICE_DISABLED" in message or "has not been used" in message):
                time.sleep(20)
                continue
            c.add("stop", f"the Gemini call failed: {message}")
            return


def run(project: str, session, dry_run: bool = False, model_check: bool = True, schedule: bool = False,
        budget: bool = False, out=print, sleep=time.sleep) -> int:
    """All checks against one project. Returns 0 when nothing is red."""
    c = Checklist(out)
    out(f"=== bootstrap: project {project}" + (" (dry run: changes nothing)" if dry_run else ""))
    r = session.get(f"{CRM}/projects/{project}", timeout=30)
    if r.status_code != 200:
        c.add("stop", f"project {project} not found or not visible to you (HTTP {r.status_code})")
        return 1
    c.add("ok", f"project {project} ({r.json().get('projectNumber', '?')})")
    check_permissions(session, project, c)
    check_org_policies(session, project, c)
    enable_apis(session, project, required_services(schedule, budget), c, dry_run, sleep)
    check_billing(session, project, c)   # after the APIs: reading billing needs the Cloud Billing API
    if model_check and not dry_run and not c.stopped:
        check_model(project, c)
    out("=== " + ("READY" if not c.stopped else "NOT READY: fix the STOP lines above, then run bootstrap again"))
    return 1 if c.stopped else 0


def main(argv=None) -> int:
    """Command line: find the project and the login, then run the checks."""
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--project", default="")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--no-model-check", action="store_true")
    ap.add_argument("--schedule", action="store_true", help="also the API for a scheduled simulation")
    ap.add_argument("--budget", action="store_true", help="also the API for the optional budget alert")
    args = ap.parse_args(argv)
    project = args.project or gcloud_value("config", "get-value", "project")
    account = gcloud_value("config", "get-value", "account")
    if not project:
        print("  STOP no project: run  gcloud config set project YOUR_PROJECT_ID  (Cloud Shell: pick the project in the console)")
        return 1
    print(f"  ok   gcloud account {account or '(none)'}")
    try:
        import google.auth
        from google.auth.transport.requests import AuthorizedSession
        credentials, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
        session = AuthorizedSession(credentials.with_quota_project(project) if hasattr(credentials, 'with_quota_project') else credentials)
    except Exception as error:  # noqa: BLE001
        print(f"  STOP Application Default Credentials not usable ({type(error).__name__}). "
              "Cloud Shell has them built in; elsewhere run: gcloud auth application-default login")
        return 1
    return run(project, session, args.dry_run, not args.no_model_check, args.schedule, args.budget)


if __name__ == "__main__":
    sys.exit(main())
