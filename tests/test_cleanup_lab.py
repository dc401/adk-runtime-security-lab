"""scripts/cleanup_lab.py with a fake gcloud: finds the lab by label or era- name, skips everything else,
retries transient errors, and a dry run changes nothing."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import cleanup_lab  # noqa: E402
import tempfile  # noqa: E402

# Never touch the real ~/.era-lab or infra/ state from tests.
cleanup_lab.STATE_HOME = Path(tempfile.mkdtemp())
cleanup_lab.LAB = Path(tempfile.mkdtemp())

P = "my-lab-project"
LAB_LABELS = {"lab": "exposure-response-lab", "managed-by": "terraform"}


class FakeCloud:
    """Answers gcloud list calls from a dict of resources; records deletes; can fail transiently first."""

    def __init__(self, services=(), buckets=(), databases=(), sas=(), bindings=(), flaky: int = 0, logs=None):
        self.logs = logs or {}   # log id -> list of resource service names that wrote to it
        self.services = {n: labels for n, labels in services}
        self.buckets = {n: labels for n, labels in buckets}
        self.databases = list(databases)
        self.sas = list(sas)
        self.bindings = list(bindings)
        self.flaky = flaky
        self.deleted: list[str] = []
        self.calls = 0

    def __call__(self, *args):
        a = list(args)
        if a[:2] == ["config", "get-value"]:
            return 0, P
        if a[:3] == ["logging", "logs", "delete"]:
            self.deleted.append(" ".join(a))
            self.logs.pop(a[3], None)
            return 0, ""
        if "delete" in a or a[:2] == ["storage", "rm"] or "remove-iam-policy-binding" in a:
            self.calls += 1
            if self.flaky:
                self.flaky -= 1
                return 1, "ERROR: (gcloud) 503 Service Unavailable: connection refused"
            self.deleted.append(" ".join(a))
            self._remove(a)
            return 0, ""
        if a[:2] == ["logging", "read"]:
            query = a[2]
            if query.startswith("logName="):
                log_id = query.split("/logs/")[1].split('"')[0]
                return 0, json.dumps([{"logName": f"projects/{P}/logs/{log_id}", "resource": {"labels": {"service_name": s}}}
                                      for s in self.logs.get(log_id, [])])
            return 0, json.dumps([{"logName": f"projects/{P}/logs/{i}", "resource": {"labels": {"service_name": s}}}
                                  for i, writers in self.logs.items() for s in writers if s.startswith("era-")])
        if a[:3] == ["run", "services", "list"]:
            return 0, json.dumps([{"metadata": {"name": n, "labels": l}} for n, l in self.services.items()])
        if a[:3] == ["storage", "buckets", "list"]:
            return 0, json.dumps([{"name": n, "labels": l} for n, l in self.buckets.items()])
        if a[:3] == ["firestore", "databases", "list"]:
            return 0, json.dumps([{"name": f"projects/{P}/databases/{d}"} for d in self.databases])
        if a[:3] == ["iam", "service-accounts", "list"]:
            return 0, json.dumps([{"email": f"{s}@{P}.iam.gserviceaccount.com"} for s in self.sas])
        if a[:2] == ["projects", "get-iam-policy"]:
            return 0, json.dumps({"bindings": [{"role": r, "members": [f"serviceAccount:{s}@{P}.iam.gserviceaccount.com"]}
                                               for r, s in self.bindings]})
        return 0, "[]"

    def _remove(self, a):
        if a[:3] == ["run", "services", "delete"]:
            self.services.pop(a[3], None)
        elif a[:2] == ["storage", "rm"]:
            self.buckets.pop(a[3].removeprefix("gs://"), None)
        elif a[:3] == ["firestore", "databases", "delete"]:
            self.databases.remove(a[3].split("=", 1)[1])
        elif a[:3] == ["iam", "service-accounts", "delete"]:
            self.sas.remove(a[3].split("@")[0])
        elif "remove-iam-policy-binding" in a:
            role = next(x for x in a if x.startswith("--role=")).split("=", 1)[1]
            member = next(x for x in a if x.startswith("--member=")).split("@")[0].split(":")[-1]
            self.bindings.remove((role, member))


def _quiet(*_):
    pass


def full_lab():
    return FakeCloud(services=[("era-agent", LAB_LABELS), ("era-lab-mock", {}), ("billing-api", {"team": "x"})],
                     buckets=[(f"{P}-era-build-src", {}), ("someone-elses-bucket", {})],
                     databases=["era-lab-db", "(default)", "c2db"],
                     sas=["era-agent-sa", "other-sa"],
                     bindings=[("roles/datastore.user", "era-agent-sa"), ("roles/owner", "other-sa")])


def test_dry_run_changes_nothing():
    cloud = full_lab()
    assert cleanup_lab.main(["--project", P], run=cloud, out=_quiet) == 0
    assert cloud.deleted == []


def test_fail_if_found_reports_leftovers_in_the_exit_code():
    assert cleanup_lab.main(["--project", P, "--fail-if-found"], run=full_lab(), out=_quiet) == 1
    assert cleanup_lab.main(["--project", P, "--fail-if-found"], run=FakeCloud(services=[("billing-api", {})]), out=_quiet) == 0


def test_execute_deletes_only_lab_resources_and_reports_nothing_left():
    cloud = full_lab()
    lines = []
    code = cleanup_lab.main(["--project", P, "--execute", "--yes", P], run=cloud, sleep=_quiet, out=lines.append)
    assert code == 0, lines
    assert set(cloud.services) == {"billing-api"}                      # label match and name match deleted
    assert set(cloud.buckets) == {"someone-elses-bucket"}
    assert cloud.databases == ["(default)", "c2db"]                     # no label and no era- prefix: skipped
    assert cloud.sas == ["other-sa"] and cloud.bindings == [("roles/owner", "other-sa")]
    assert any("lab resources: none" in line for line in lines) and any("30 days" in line for line in lines)


def test_partial_and_missing_state_is_fine():
    cloud = FakeCloud(services=[("era-agent", {})])                     # most of the lab is already gone
    assert cleanup_lab.main(["--project", P, "--execute", "--yes", P], run=cloud, sleep=_quiet, out=_quiet) == 0
    empty = FakeCloud()
    assert cleanup_lab.main(["--project", P, "--execute", "--yes", P], run=empty, sleep=_quiet, out=_quiet) == 0
    assert empty.deleted == []


def test_wrong_confirmation_deletes_nothing():
    cloud = full_lab()
    assert cleanup_lab.main(["--project", P, "--execute"], run=cloud, ask=lambda _: "other-project", out=_quiet) == 2
    assert cloud.deleted == []


def test_transient_errors_are_retried():
    cloud = FakeCloud(services=[("era-agent", {})], flaky=2)
    assert cleanup_lab.main(["--project", P, "--execute", "--yes", P], run=cloud, sleep=_quiet, out=_quiet) == 0
    assert cloud.calls == 3 and cloud.services == {}


def test_label_or_prefix_is_required():
    assert cleanup_lab.is_lab("era-agent", {}, P)
    assert cleanup_lab.is_lab("anything", LAB_LABELS, P)
    assert cleanup_lab.is_lab(f"{P}-era-build-src", {}, P)
    assert not cleanup_lab.is_lab("(default)", {}, P)
    assert not cleanup_lab.is_lab("billing-api", {"lab": "other"}, P)


def test_log_purge_dry_run_changes_nothing_and_keeps_shared_log_names():
    logs = {"run.googleapis.com%2Fstdout": ["era-lab-agent", "billing-api"], "run.googleapis.com%2Frequests": ["era-lab-agent"],
            "cloudaudit.googleapis.com%2Factivity": ["era-lab-agent"]}
    dry = FakeCloud(logs=dict(logs))
    assert cleanup_lab.purge_logs(dry, P, execute=False, out=_quiet) == [] and dry.deleted == []
    cloud = FakeCloud(logs=dict(logs))
    assert cleanup_lab.purge_logs(cloud, P, execute=True, out=_quiet) == ["run.googleapis.com%2Frequests"]   # shared + audit kept


def test_leftovers_are_only_unmanaged_resources_with_the_exact_prefix():
    cloud = FakeCloud(services=[("era-lab-agent", LAB_LABELS), ("era-lab-mock", {}), ("era-other-agent", LAB_LABELS),
                                ("adk-rem-app", {})],
                      buckets=[(f"{P}-era-lab-build", {})], databases=["era-lab-db", "(default)"],
                      sas=["era-lab-agent-sa", "era-lab-sim-sa"])
    state = json.dumps({"version": 4, "resources": [
        {"type": "google_cloud_run_v2_service", "instances": [{"attributes": {"name": "era-lab-mock"}}]},
        {"type": "google_service_account", "instances": [{"attributes": {
            "account_id": "era-lab-agent-sa", "email": f"era-lab-agent-sa@{P}.iam.gserviceaccount.com"}}]}]})
    managed = cleanup_lab.state_names(state)
    names = sorted(r["name"] for r in cleanup_lab.leftovers(cloud, P, "era-lab", managed))
    assert names == sorted(["era-lab-agent", f"{P}-era-lab-build", "era-lab-db", "era-lab-sim-sa"])


def test_no_state_means_every_lab_named_resource_is_a_leftover():
    cloud = FakeCloud(services=[("era-lab-agent", {})], databases=["era-lab-db"])
    assert cleanup_lab.state_names("") == set()
    assert len(cleanup_lab.leftovers(cloud, P, "era-lab", set())) == 2


def test_unreadable_state_means_nothing_is_a_leftover():
    assert cleanup_lab.state_names("{not json") is None
    assert cleanup_lab.state_names('{"version": 4}') is None


def test_full_cleanup_resets_state_and_path1_progress_so_both_paths_redeploy():
    (cleanup_lab.STATE_HOME / "state").mkdir(parents=True, exist_ok=True)
    (cleanup_lab.STATE_HOME / "state" / "terraform.tfstate").write_text("{}")
    (cleanup_lab.STATE_HOME / "auto_run.state.json").write_text('{"done": ["bootstrap", "deploy"]}')
    cloud = FakeCloud(services=[("era-lab-agent", LAB_LABELS)], databases=["era-lab-db"])
    assert cleanup_lab.main(["--project", P, "--execute", "--yes", P], run=cloud, sleep=_quiet, out=_quiet) == 0
    assert not (cleanup_lab.STATE_HOME / "state" / "terraform.tfstate").exists()
    assert not (cleanup_lab.STATE_HOME / "auto_run.state.json").exists()
    assert list((cleanup_lab.STATE_HOME / "backup").glob("*/terraform.tfstate"))


def test_stale_state_is_detected_only_on_a_clear_not_found_or_403():
    state = json.dumps({"resources": [
        {"mode": "managed", "type": "google_service_account", "name": "build",
         "instances": [{"attributes": {"email": f"era-lab-build-sa@{P}.iam.gserviceaccount.com"}}]},
        {"mode": "managed", "type": "google_artifact_registry_repository", "name": "lab",
         "instances": [{"attributes": {"repository_id": "era-lab", "location": "us-central1"}}]},
        {"mode": "managed", "type": "google_storage_bucket", "name": "build_source",
         "instances": [{"attributes": {"name": f"{P}-era-lab-build"}}]}]})
    answers = {"service-accounts": (1, "ERROR: NOT_FOUND: Unknown service account"),
               "repositories": (1, "ERROR: (gcloud.artifacts.repositories.describe) PERMISSION_DENIED: 403"),
               "buckets": (1, "ERROR: connection reset by peer")}

    def run(*a):
        return next(v for k, v in answers.items() if k in a)
    assert cleanup_lab.stale(run, P, state) == ["google_service_account.build", "google_artifact_registry_repository.lab"]
    assert cleanup_lab.stale(lambda *a: (0, "x"), P, state) == []
    assert cleanup_lab.stale(run, P, "") == []
