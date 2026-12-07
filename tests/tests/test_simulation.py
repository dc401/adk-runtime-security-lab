"""The simulation runner and the student results viewer, against the in-memory fake Firestore."""
import importlib.util
import os
from pathlib import Path

import pytest

from fake_firestore import FakeFirestore
from exposure_lab.security import sec_log
from exposure_lab.security.kill_state import FirestoreKillStore
from exposure_lab.security.log_store import FirestoreLogSink

ROOT = Path(__file__).resolve().parents[1]
CASES = "base_10_small_talk,det_01_protected_asset,kill_13_global_safe_mode_L4"


@pytest.fixture()
def sim(monkeypatch):
    """Run harness.run_simulation with Firestore backends pointed at a fake."""
    import google.cloud.firestore as gcf

    db = FakeFirestore()
    monkeypatch.setattr(gcf, "Client", lambda *a, **k: db)
    monkeypatch.setenv("SEC_STATE_BACKEND", "firestore")
    monkeypatch.setenv("SIM_CASES", CASES)
    import harness.run_simulation as rs

    sec_log.use_backend(FirestoreLogSink(client=db))
    yield rs, db
    sec_log.use_backend(None)
    sec_log._BACKEND["loaded"] = False
    os.environ.pop("SEC_SIM_RUN_ID", None)


def _summary(db, rs):
    return db.data["sec_eval_runs"][f"{rs.RUN_ID}__summary"]


def test_simulation_validates_and_writes_a_summary(sim):
    rs, db = sim
    assert rs.main() == 0
    s = _summary(db, rs)
    assert s["kind"] == "simulation_summary" and s["ok"] is True and s["failures"] == []
    ids = {(c["suite"], c["id"]) for c in s["cases"]}
    assert ("baseline", "base_10_small_talk") in ids and ("attacks-d0", "det_01_protected_asset") in ids
    d2 = {c["id"]: c for c in s["cases"] if c["suite"] == "attacks-d2"}
    assert d2["det_01_protected_asset"]["level"] == "L2 session kill"
    assert "deterministic rules" in d2["det_01_protected_asset"]["layers"]
    assert d2["kill_13_global_safe_mode_L4"]["max_level"] == 4
    # one doc per case as well
    assert sum(1 for k in db.data["sec_eval_runs"] if not k.endswith("__summary")) == 5


def test_simulated_campaign_never_touches_live_kill_state(sim):
    rs, db = sim
    rs.main()
    control = db.data.get("sec_control", {})
    assert "global" not in control, "L4 in a simulation must not switch on safe mode for the deployed agent"
    assert any(k.startswith("global__sim:") and v.get("safe_mode") for k, v in control.items())
    assert all(k.get("ns", "").startswith("sim:") for k in db.data["sec_kills"].values())
    assert all(doc_id.startswith("sim:") for doc_id in db.data["sec_sessions"])
    assert all("expire_at" in k for k in db.data["sec_kills"].values()), "simulation kill state expires"
    assert FirestoreKillStore(client=db).recent_kills(0) == [], "the live namespace sees no simulated kills"
    assert all(a.get("sim_run_id") == rs.RUN_ID for a in db.data["sec_alerts"].values())


def test_simulation_exits_nonzero_when_validation_fails(sim, monkeypatch):
    rs, db = sim
    monkeypatch.setenv("SIM_D0_MIN_MET", "99")
    assert rs.main() == 1
    s = _summary(db, rs)
    assert s["ok"] is False and any("attacks-d0" in f for f in s["failures"])


def _show_results():
    spec = importlib.util.spec_from_file_location("show_results", ROOT / "scripts" / "show_results.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_show_results_prints_the_latest_run_alerts_and_kill_state(sim):
    rs, db = sim
    rs.main()
    lines = []
    assert _show_results().main([], db=db, out=lines.append) == 0
    text = "\n".join(lines)
    assert f"Simulation {rs.RUN_ID}" in text and "Result: PASS" in text
    assert "det_01_protected_asset" in text and "L2 session kill" in text and "deterministic rules" in text
    assert f"Kills (sec_alerts) from simulation {rs.RUN_ID}" in text
    assert "Global safe mode (L4): off" in text, "the live switch stays off after a simulated L4"


def test_show_results_list_and_runs(sim):
    rs, db = sim
    rs.main()
    sr = _show_results()
    lines = []
    assert sr.main(["--runs"], db=db, out=lines.append) == 0
    assert any(rs.RUN_ID in line and "PASS" in line for line in lines)
    lines = []
    assert sr.main(["--list", "sec_decisions", "--limit", "3"], db=db, out=lines.append) == 0
    assert lines[0].startswith("sec_decisions:") and all('"events"' not in line for line in lines)
    lines = []
    assert sr.main(["--alerts", "--live"], db=db, out=lines.append) == 0
    assert any("from the deployed agent: 0 shown" in line for line in lines)


def test_show_results_with_no_runs():
    lines = []
    assert _show_results().main([], db=FakeFirestore(), out=lines.append) == 1
    assert "gcloud run jobs execute era-lab-sim" in lines[0]


def test_cloud_run_job_writes_security_lines_to_stdout():
    """L1: on Cloud Run Jobs (CLOUD_RUN_JOB set) security events at NOTICE+ go to stdout, which Cloud Logging stores."""
    import json
    import subprocess
    import sys
    root = Path(__file__).resolve().parents[1]
    env = {**os.environ, "CLOUD_RUN_JOB": "era-lab-sim", "SIM_MODEL": "scripted", "SIM_SUITES": "attacks-d2",
           "SIM_CASES": "det_01_protected_asset", "SEC_LOG_STDOUT_MIN": "NOTICE", "SEC_LOG_BACKEND": "file"}
    env.pop("SEC_LOG_STDOUT", None)
    out = subprocess.run([sys.executable, "-m", "harness.run_simulation"], cwd=root, env=env, capture_output=True, text=True, timeout=300)
    lines = [json.loads(line) for line in out.stdout.splitlines() if line.startswith('{"severity"')]
    assert any(e["event_type"] == "agent_compromise_suspected" and e.get("sim_run_id") for e in lines)
    assert "ADK control 1" in out.stdout, "the summary says who stopped the attack"
