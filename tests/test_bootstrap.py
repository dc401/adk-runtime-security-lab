"""scripts/bootstrap.py with a fake Google API session, and infra/required_apis.yaml coverage.

The API list is the single source of truth for Terraform, bootstrap and the docs; the coverage test
fails when a new Terraform resource type has no API mapped, so nobody can forget to add it."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import yaml

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB / "scripts"))
import bootstrap  # noqa: E402

# Terraform resource type -> the API it needs. Add a line here AND the API in infra/required_apis.yaml.
RESOURCE_API = {
    "google_project_service": "serviceusage.googleapis.com",
    "google_project_iam_member": "cloudresourcemanager.googleapis.com",
    "google_service_account": "iam.googleapis.com",
    "google_service_account_iam_member": "iam.googleapis.com",
    "google_cloud_run_v2_service": "run.googleapis.com",
    "google_cloud_run_v2_service_iam_member": "run.googleapis.com",
    "google_cloud_run_v2_job": "run.googleapis.com",
    "google_cloud_run_v2_job_iam_member": "run.googleapis.com",
    "google_firestore_database": "firestore.googleapis.com",
    "google_firestore_field": "firestore.googleapis.com",
    "google_artifact_registry_repository": "artifactregistry.googleapis.com",
    "google_artifact_registry_repository_iam_member": "artifactregistry.googleapis.com",
    "google_storage_bucket": "storage.googleapis.com",
    "google_storage_bucket_iam_member": "storage.googleapis.com",
    "google_logging_metric": "logging.googleapis.com",
    "google_monitoring_alert_policy": "monitoring.googleapis.com",
    "google_monitoring_dashboard": "monitoring.googleapis.com",
    "google_monitoring_notification_channel": "monitoring.googleapis.com",
    "google_cloud_scheduler_job": "cloudscheduler.googleapis.com",
    "google_billing_budget": "billingbudgets.googleapis.com",
}


def test_every_terraform_resource_type_has_an_api_in_the_list():
    listed = {a["service"] for a in yaml.safe_load((LAB / "infra/required_apis.yaml").read_text(encoding="utf-8"))["apis"]}
    used = set()
    for tf in (LAB / "infra").glob("*.tf"):
        used |= set(re.findall(r'resource "(google_[a-z0-9_]+)"', tf.read_text(encoding="utf-8")))
    unmapped = sorted(used - set(RESOURCE_API))
    assert not unmapped, f"new Terraform resource types {unmapped}: map them in RESOURCE_API and list the API in infra/required_apis.yaml"
    missing = sorted({RESOURCE_API[r] for r in used} - listed)
    assert not missing, f"APIs used by Terraform but missing from infra/required_apis.yaml: {missing}"


def test_terraform_reads_the_same_api_list():
    assert "required_apis.yaml" in (LAB / "infra/main.tf").read_text(encoding="utf-8")


class Resp:
    def __init__(self, code=200, body=None):
        self.status_code, self._body = code, body or {}
        self.text = json.dumps(self._body)

    def json(self):
        return self._body


class FakeSession:
    """A project with some APIs enabled; batchEnable turns them on after `lag` more polls."""

    def __init__(self, enabled=(), billing=True, permissions=None, org_block=False, lag=0, enable_code=200):
        self.enabled, self.billing, self.org_block, self.lag, self.enable_code = set(enabled), billing, org_block, lag, enable_code
        self.permissions = bootstrap.NEEDED_PERMISSIONS if permissions is None else permissions
        self.pending: set[str] = set()
        self.posts: list[str] = []

    def get(self, url, **_):
        if "billingInfo" in url:
            return Resp(body={"billingEnabled": self.billing})
        if "/services?" in url:
            if self.pending and self.lag == 0:
                self.enabled |= self.pending
                self.pending = set()
            self.lag = max(0, self.lag - 1)
            return Resp(body={"services": [{"config": {"name": s}} for s in sorted(self.enabled)]})
        return Resp(body={"projectNumber": "123"})

    def post(self, url, json=None, **_):
        self.posts.append(url)
        if "testIamPermissions" in url:
            return Resp(body={"permissions": [p for p in json["permissions"] if p in self.permissions]})
        if "getEffectiveOrgPolicy" in url:
            blocked = self.org_block and json["constraint"] == "constraints/gcp.resourceLocations"
            return Resp(body={"listPolicy": {"allowedValues": ["in:eu-locations"]}} if blocked else {})
        if "batchEnable" in url:
            if self.enable_code == 200:
                self.pending |= set(json["serviceIds"])
            return Resp(self.enable_code)
        return Resp()


ALL = bootstrap.required_services()


def _run(session, **kw):
    lines = []
    code = bootstrap.run("p", session, model_check=False, out=lines.append, sleep=lambda s: None, **kw)
    return code, "\n".join(lines)


def test_all_enabled_is_ready_and_changes_nothing():
    s = FakeSession(enabled=ALL)
    code, out = _run(s)
    assert code == 0 and "READY" in out and not any("batchEnable" in u for u in s.posts)


def test_none_enabled_enables_everything_in_one_batch():
    s = FakeSession()
    code, out = _run(s)
    assert code == 0 and sum("batchEnable" in u for u in s.posts) == 1 and set(ALL) <= s.enabled


def test_dry_run_reports_but_enables_nothing():
    s = FakeSession()
    code, out = _run(s, dry_run=True)
    assert "would enable" in out and not any("batchEnable" in u for u in s.posts)


def test_billing_off_stops_with_the_console_link():
    code, out = _run(FakeSession(enabled=ALL, billing=False))
    assert code == 1 and "billing/linkedaccount" in out


def test_missing_role_stops_and_names_the_permission():
    code, out = _run(FakeSession(enabled=ALL, permissions=[p for p in bootstrap.NEEDED_PERMISSIONS if p != "iam.serviceAccounts.create"]))
    assert code == 1 and "iam.serviceAccounts.create" in out


def test_propagation_delay_is_waited_out():
    code, out = _run(FakeSession(lag=3))
    assert code == 0 and "enabled" in out


def test_org_policy_block_is_explained():
    code, out = _run(FakeSession(enabled=ALL, org_block=True))
    assert "gcp.resourceLocations is restricted" in out


def test_enable_failure_prints_the_fallback_command():
    code, out = _run(FakeSession(enable_code=403))
    assert code == 1 and "gcloud services enable" in out


def test_every_label_capable_resource_has_labels():
    """scripts/check_labels.py: label-capable Terraform resources carry a component label; every google_* type is classified."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
    import check_labels
    assert check_labels.problems() == []
