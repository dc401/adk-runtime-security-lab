"""Fail if a Terraform resource that can carry labels has none, or an unclassified google_* type appears.

  python scripts/check_labels.py

Every google_* resource type used in infra/*.tf must be in exactly one of the two tables below. Label-capable types
must set a `component` label (in `labels`, or `user_labels` for Monitoring); the shared labels (lab, managed-by, env,
created-by, owner) come from the provider's default_labels (infra/versions.tf + infra/naming.tf). Types without
labels are found by their era- name (scripts/cleanup_lab.py). Adding a new resource type? Put it in a table.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

INFRA = Path(__file__).resolve().parents[1] / "infra"

LABEL_CAPABLE = {                       # type -> the argument that holds labels
    "google_cloud_run_v2_service": "labels",
    "google_cloud_run_v2_job": "labels",
    "google_artifact_registry_repository": "labels",
    "google_storage_bucket": "labels",
    "google_monitoring_alert_policy": "user_labels",
    "google_monitoring_notification_channel": "user_labels",
}
NO_LABELS = {                           # found by name (era-...) instead
    "google_project_service", "google_firestore_database", "google_firestore_field", "google_service_account",
    "google_project_iam_member", "google_service_account_iam_member", "google_cloud_run_v2_service_iam_member",
    "google_cloud_run_v2_job_iam_member", "google_artifact_registry_repository_iam_member",
    "google_storage_bucket_iam_member", "google_logging_metric", "google_cloud_scheduler_job", "google_billing_budget",
    "google_monitoring_dashboard",   # its labels live in the dashboard JSON; found by its era- display name
}


def resources() -> list[tuple[str, str, str]]:
    """(type, name, body) for every resource block in infra/*.tf."""
    out = []
    for tf in sorted(INFRA.glob("*.tf")):
        text = tf.read_text(encoding="utf-8")
        for m in re.finditer(r'^resource "(\w+)" "(\w+)" \{', text, re.M):
            depth, i = 0, m.end() - 1
            for j in range(i, len(text)):
                depth += {"{": 1, "}": -1}.get(text[j], 0)
                if depth == 0:
                    out.append((m.group(1), m.group(2), text[i:j]))
                    break
    return out


def problems() -> list[str]:
    found = []
    for rtype, name, body in resources():
        if not rtype.startswith("google_"):
            continue
        if rtype in LABEL_CAPABLE:
            arg = LABEL_CAPABLE[rtype]
            if not re.search(rf"^\s*{arg}\s*=.*component", body, re.M):
                found.append(f"{rtype}.{name}: no `{arg}` with a component label")
        elif rtype not in NO_LABELS:
            found.append(f"{rtype}.{name}: unclassified type: add it to LABEL_CAPABLE or NO_LABELS in scripts/check_labels.py")
    return found


def main() -> int:
    found = problems()
    for p in found:
        print("  !", p)
    print(f"checked {len(resources())} resources: " + ("labels OK" if not found else f"{len(found)} problem(s)"))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
