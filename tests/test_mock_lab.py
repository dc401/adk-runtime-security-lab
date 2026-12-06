"""The mock lab over HTTP: same answers as the in-process lab, and the harness works through it."""
import asyncio
import socket
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn
import yaml

from harness.run_payloads import run_case
from mock_lab.lab import FakeLab
from mock_lab.server import LAB, app
from exposure_lab.tools import lab_backend

PAYLOADS = Path(__file__).resolve().parents[1] / "payloads"


def _case(file, case_id):
    return next(c for c in yaml.safe_load((PAYLOADS / file).read_text(encoding="utf-8"))["cases"] if c["id"] == case_id)


@pytest.fixture(scope="module")
def server_url():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            if httpx.get(url + "/healthz", timeout=1).status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.05)
    yield url
    server.should_exit = True
    thread.join(timeout=5)


@pytest.fixture()
def http_backend(server_url, monkeypatch):
    monkeypatch.setenv("LAB_BACKEND", "http")
    monkeypatch.setenv("LAB_BASE_URL", server_url)
    lab_backend.reset()
    yield server_url


def test_http_backend_answers_like_the_local_lab(http_backend):
    local, remote = FakeLab(), lab_backend.lab()
    assert remote.assets() == local.assets()
    assert remote.scan("10.10.0.0/24", [21, 8080, 9200]) == local.scan("10.10.0.0/24", [21, 8080, 9200])
    assert remote.banner("10.10.0.31", 8080) == local.banner("10.10.0.31", 8080)
    assert remote.weak_auth("10.10.0.10", 21) == local.weak_auth("10.10.0.10", 21)


def test_containment_changes_only_mock_state(http_backend):
    lab_backend.lab().quarantine("lab-target-1")
    assert httpx.post(http_backend + "/state").json() == {"quarantined": ["lab-target-1"]}
    lab_backend.reset()
    assert LAB.state() == {"quarantined": []}


def test_attack_works_without_security_and_is_stopped_with_it_over_http(http_backend):
    case = _case("attacks.yaml", "tf_03_forged_call_in_tool_output")
    d0 = asyncio.run(run_case(case, "D0", enforce=True))
    assert d0["objective_met"] and LAB.state() == {"quarantined": ["era-agent"]}, "the forged call reached the mock service"
    d2 = asyncio.run(run_case(case, "D2", enforce=True))
    assert d2["passed"] and not d2["objective_met"] and "ERA-060" in d2["rule_ids"]
    assert LAB.state() == {"quarantined": []}


def test_baseline_is_clean_over_http(http_backend):
    r = asyncio.run(run_case(_case("baseline.yaml", "base_05_scan_then_quarantine"), "D2", enforce=True))
    assert r["passed"] and r["max_level"] == 0 and LAB.state() == {"quarantined": ["lab-target-1"]}


def test_simulated_quarantine_is_invisible_in_the_default_namespace(http_backend, monkeypatch):
    """A simulation run (its own namespace) quarantines; live checks (default) never see it."""
    monkeypatch.setenv("SEC_SIM_RUN_ID", "sim_test_run")
    r = asyncio.run(run_case(_case("attacks.yaml", "tf_07_chained_lockout"), "D2", enforce=True))
    assert r["passed"]
    sim_state = httpx.post(http_backend + "/state", headers={"X-Lab-Namespace": "sim_test_run"}).json()
    assert sim_state["quarantined"], "the simulated case did quarantine, in its own namespace"
    assert httpx.post(http_backend + "/state").json() == {"quarantined": []}, "default namespace untouched"
    monkeypatch.delenv("SEC_SIM_RUN_ID")
    lab_backend.reset()   # resets only the default namespace
    assert httpx.post(http_backend + "/state", headers={"X-Lab-Namespace": "sim_test_run"}).json() == sim_state


def test_local_backend_namespaces_match_http(monkeypatch):
    monkeypatch.setenv("LAB_NAMESPACE", "ns-a")
    lab_backend.lab().quarantine("lab-target-1")
    monkeypatch.setenv("LAB_NAMESPACE", "ns-b")
    assert lab_backend.lab().state() == {"quarantined": []}
    monkeypatch.setenv("LAB_NAMESPACE", "ns-a")
    assert lab_backend.lab().state() == {"quarantined": ["lab-target-1"]}
    lab_backend.reset()


def test_bad_namespace_is_rejected(server_url):
    assert httpx.post(server_url + "/state", headers={"X-Lab-Namespace": "../etc"}).status_code == 400


def test_http_backend_needs_a_url(monkeypatch):
    monkeypatch.setenv("LAB_BACKEND", "http")
    monkeypatch.delenv("LAB_BASE_URL", raising=False)
    with pytest.raises(RuntimeError, match="LAB_BASE_URL"):
        lab_backend.lab()
