"""List the lab's effective IAM and check it against the least-privilege design (infra/iam.tf).

  python scripts/check_iam.py --project my-lab-project [--region us-central1]
  python scripts/check_iam.py --offline      # no cloud: checks the grants written in infra/*.tf

Read-only. Needs a login that can read IAM policies (the project owner, or roles/iam.securityReviewer).
Prints every grant on the project, the repository, the build bucket, the service
accounts, the agent service and the simulation job, then the identity each workload runs as.
Exits 1 when it finds a violation:
  * a lab service account holding a project role it should not have
  * allUsers / allAuthenticatedUsers anywhere on the lab's resources
  * a workload running as the Compute default service account (or with no explicit account)
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

EXPECTED_PROJECT_ROLES = {
    "era-lab-agent-sa": {"roles/datastore.user", "roles/aiplatform.user"},   # Vertex AI with its own identity
    "era-lab-sim-sa": {"roles/datastore.user", "roles/aiplatform.user"},     # aiplatform only when the simulation runs live
    "era-lab-build-sa": {"roles/logging.logWriter"},
    "era-lab-operator-sa": {"roles/datastore.user"},
    "era-lab-mock-sa": set(),                                                   # the mock lab needs nothing
}
PUBLIC = {"allUsers", "allAuthenticatedUsers"}
# Every role the Terraform may grant anywhere (project or single resource). Anything else is a finding.
ALLOWED_TF_ROLES = {
    "roles/datastore.user", "roles/datastore.viewer", "roles/logging.logWriter", "roles/logging.viewer",
    "roles/run.viewer", "roles/run.invoker", "roles/aiplatform.user",
    "roles/artifactregistry.writer", "roles/storage.objectViewer", "roles/iam.serviceAccountTokenCreator",
    "roles/iam.serviceAccountUser",
}
BROAD = {"roles/owner", "roles/editor", "roles/viewer"}


def check_terraform(infra: Path) -> list[str]:
    """Offline: every role and member written in infra/*.tf against the design (no cloud calls)."""
    import re
    problems: list[str] = []
    roles = set()
    for tf in sorted(infra.glob("*.tf")):
        text = tf.read_text(encoding="utf-8")
        for role in re.findall(r'"(roles/[A-Za-z.]+)"', text):
            roles.add(role)
            if role in BROAD:
                problems.append(f"{tf.name}: basic role {role}")
            elif role not in ALLOWED_TF_ROLES:
                problems.append(f"{tf.name}: role {role} is not in the design")
        for public in PUBLIC:
            if re.search(rf'member\s*=\s*"{public}"', text):
                problems.append(f"{tf.name}: grants to {public}")
        if re.search(r"google_[a-z_]+_iam_(binding|policy)\b", text):
            problems.append(f"{tf.name}: uses an authoritative IAM binding/policy (only _iam_member is allowed)")
    print(f"offline: {len(roles)} distinct roles in {infra}: " + ", ".join(sorted(roles)))
    return problems


def _session():
    import google.auth
    from google.auth.transport.requests import AuthorizedSession

    creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
    return AuthorizedSession(creds)


MISSING = (403, 404)   # some APIs answer 403 instead of 404 for a resource that doesn't exist


def _bindings(resp) -> list[tuple[str, str]]:
    """(role, member) pairs of an IAM policy response; empty if the resource doesn't exist."""
    if resp.status_code in MISSING:
        return []
    resp.raise_for_status()
    return [(b["role"], m) for b in resp.json().get("bindings", []) for m in b.get("members", [])]


def check_project(s, P: str, sa: dict, lab_members: dict) -> list[str]:
    """Project-level roles of the lab's service accounts (must match EXPECTED_PROJECT_ROLES)."""
    problems: list[str] = []
    print(f"== project {P}: roles held by the lab's service accounts")
    project = _bindings(s.post(f"https://cloudresourcemanager.googleapis.com/v1/projects/{P}:getIamPolicy", json={}, timeout=30))
    for name in sa:
        roles = sorted(r for r, m in project if lab_members.get(m) == name)
        print(f"  {name:16} {', '.join(roles) or '(none)'}")
        extra = set(roles) - EXPECTED_PROJECT_ROLES[name]
        if extra:
            problems.append(f"{name} has unexpected project roles: {sorted(extra)}")
    people = sorted({(r, m) for r, m in project if m.startswith("user:") and r in
                     ("roles/datastore.viewer", "roles/logging.viewer", "roles/run.viewer")})
    if people:
        print("  student viewers: " + "; ".join(f"{m} {r}" for r, m in people))
    for r, m in project:
        if m in PUBLIC:
            problems.append(f"project grants {r} to {m}")
    return problems


def check_resources(s, P: str, R: str, sa: dict, lab_members: dict) -> list[str]:
    """Grants on each lab resource (repo, bucket, service accounts, Cloud Run); nothing public."""
    problems: list[str] = []
    resources = {
        "repository era-lab": ("GET", f"https://artifactregistry.googleapis.com/v1/projects/{P}/locations/{R}/repositories/era-lab:getIamPolicy"),
        f"bucket {P}-era-lab-build": ("GET", f"https://storage.googleapis.com/storage/v1/b/{P}-era-lab-build/iam"),
        "service account era-lab-operator-sa": ("POST", f"https://iam.googleapis.com/v1/projects/{P}/serviceAccounts/{sa['era-lab-operator-sa']}:getIamPolicy"),
        "service account era-lab-build-sa": ("POST", f"https://iam.googleapis.com/v1/projects/{P}/serviceAccounts/{sa['era-lab-build-sa']}:getIamPolicy"),
        "Cloud Run service era-lab-agent": ("GET", f"https://run.googleapis.com/v2/projects/{P}/locations/{R}/services/era-lab-agent:getIamPolicy"),
        "Cloud Run job era-lab-sim": ("GET", f"https://run.googleapis.com/v2/projects/{P}/locations/{R}/jobs/era-lab-sim:getIamPolicy"),
        "Cloud Run service era-lab-mock": ("GET", f"https://run.googleapis.com/v2/projects/{P}/locations/{R}/services/era-lab-mock:getIamPolicy"),
    }
    for label, (method, url) in resources.items():
        resp = s.post(url, json={}, timeout=30) if method == "POST" else s.get(url, timeout=30)
        grants = _bindings(resp)
        exists = resp.status_code not in MISSING
        print(f"== {label}" + ("" if exists else "  (not deployed)"))
        for role, member in sorted(grants):
            print(f"  {role:42} {lab_members.get(member, member)}")
            if member in PUBLIC:
                problems.append(f"{label} grants {role} to {member}")
        if exists and not grants:
            print("  (no grants: owners only)")
    return problems


def check_workloads(s, P: str, R: str, sa: dict) -> list[str]:
    """Each Cloud Run workload must run as its own service account, never the Compute default."""
    problems: list[str] = []
    print("== workload identities")
    checks = {
        "era-lab-agent (service)": (f"https://run.googleapis.com/v2/projects/{P}/locations/{R}/services/era-lab-agent",
                                lambda j: j["template"].get("serviceAccount"), sa["era-lab-agent-sa"]),
        "era-lab-sim (job)": (f"https://run.googleapis.com/v2/projects/{P}/locations/{R}/jobs/era-lab-sim",
                                 lambda j: j["template"]["template"].get("serviceAccount"), sa["era-lab-sim-sa"]),
        "era-lab-mock (service)": (f"https://run.googleapis.com/v2/projects/{P}/locations/{R}/services/era-lab-mock",
                                   lambda j: j["template"].get("serviceAccount"), sa["era-lab-mock-sa"]),
    }
    for label, (url, pick, want) in checks.items():
        resp = s.get(url, timeout=30)
        if resp.status_code in MISSING:
            print(f"  {label:22} (not deployed)")
            continue
        got = pick(resp.json()) or "(default)"
        ok = got == want
        print(f"  {label:22} runs as {got}  {'OK' if ok else 'VIOLATION'}")
        if not ok:
            problems.append(f"{label} runs as {got}, expected {want}")
        if got.endswith("-compute@developer.gserviceaccount.com") or got == "(default)":
            problems.append(f"{label} uses the Compute default service account")
    return problems


def main(argv=None) -> int:
    """Check the live IAM (or, with --offline, the Terraform) against the design."""
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--project")
    p.add_argument("--region", default="us-central1")
    p.add_argument("--offline", action="store_true", help="check infra/*.tf only, no cloud calls")
    args = p.parse_args(argv)
    if args.offline:
        problems = check_terraform(Path(__file__).resolve().parents[1] / "infra")
        print("PASS: Terraform grants match the least-privilege design" if not problems else "FAIL")
        for problem in problems:
            print(f"  ! {problem}")
        return 0 if not problems else 1
    if not args.project:
        p.error("--project is required (or use --offline)")
    P, R = args.project, args.region
    s = _session()
    sa = {name: f"{name}@{P}.iam.gserviceaccount.com" for name in EXPECTED_PROJECT_ROLES}
    lab_members = {f"serviceAccount:{email}": name for name, email in sa.items()}
    problems = check_project(s, P, sa, lab_members) + check_resources(s, P, R, sa, lab_members) + check_workloads(s, P, R, sa)
    print("\n" + ("PASS: IAM matches the least-privilege design" if not problems else "FAIL"))
    for problem in problems:
        print(f"  ! {problem}")
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main())
