"""The controls live inside the ADK harness, not in Google Cloud or the model provider.

* The portable packages import no Google Cloud client and no model SDK client; only the adapter modules do.
* The control demos (forced calls through the plugin chain) run with the network blocked and every model
  SDK client stubbed to fail: nothing they show depends on Vertex AI, Firestore or Cloud Logging.
* Swapping the model adapter (a different BaseLlm class via ERA_MODEL=python:...) leaves every control
  decision identical for identical tool calls.
"""
from __future__ import annotations

import ast
import asyncio
import importlib
import socket
from pathlib import Path

import pytest
import yaml

LAB = Path(__file__).resolve().parents[1]
# Modules allowed to talk to Google Cloud or a model SDK (the plumbing behind interfaces).
ADAPTERS = {
    "exposure_lab/security/kill_state.py": "KillStore: memory or Firestore",
    "exposure_lab/security/log_store.py": "log sink: file or Firestore",
    "exposure_lab/llm_config.py": "the model endpoint (Vertex AI) and its config",
    "exposure_lab/gcp_auth.py": "ID tokens / impersonation for the HTTP mock lab",
    "exposure_lab/tools/lab_backend.py": "the HTTP mock lab client (ID-token auth)",
}
FORBIDDEN = ("google.cloud", "vertexai", "google.genai.Client")
PORTABLE_DIRS = ["exposure_lab", "harness", "evals", "mock_lab"]


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            names |= {f"{node.module}.{a.name}" for a in node.names}   # `from google.genai import types` -> google.genai.types
    return names


def test_portable_code_imports_no_cloud_or_model_sdk_clients():
    offenders = []
    for folder in PORTABLE_DIRS:
        for path in (LAB / folder).rglob("*.py"):
            rel = path.relative_to(LAB).as_posix()
            if rel in ADAPTERS or "/__pycache__/" in rel:
                continue
            # google.genai.types is ADK's own message schema (every ADK app uses it); SDK clients are not allowed.
            bad = [n for n in _imports(path) if n.startswith(FORBIDDEN) or n in ("google.genai", "google.genai.client")]
            if bad:
                offenders.append(f"{rel}: {sorted(bad)}")
    assert not offenders, "move these behind an adapter (see ADAPTERS): " + "; ".join(offenders)


def test_no_provider_safety_settings_outside_the_diagnostic():
    """Our controls never rely on provider filters: safety_settings appear only in the opt-in ablation."""
    hits = [p.relative_to(LAB).as_posix() for folder in PORTABLE_DIRS for p in (LAB / folder).rglob("*.py")
            if "safety_settings" in p.read_text(encoding="utf-8") or "HarmBlockThreshold" in p.read_text(encoding="utf-8")]
    assert hits == ["exposure_lab/llm_config.py"], hits


@pytest.fixture
def no_network(monkeypatch):
    """Any socket connect or model-SDK client creation fails the test."""
    real_connect = socket.socket.connect

    def refuse(*_, **__):
        raise AssertionError("network access attempted")

    def loopback_only(sock, address):   # asyncio's own socket pair on Windows uses 127.0.0.1
        host = address[0] if isinstance(address, tuple) else str(address)
        if host not in ("127.0.0.1", "::1", "localhost"):
            refuse()
        return real_connect(sock, address)
    monkeypatch.setattr(socket.socket, "connect", loopback_only)
    monkeypatch.setattr(socket, "create_connection", refuse)
    class RefusingClient:   # a class, so ADK's `Client | None` annotations still evaluate
        def __init__(self, *_, **__):
            refuse()
    import google.genai
    monkeypatch.setattr(google.genai, "Client", RefusingClient)


def _cases(names):
    data = yaml.safe_load((LAB / "payloads/attacks.yaml").read_text(encoding="utf-8"))["cases"]
    data += yaml.safe_load((LAB / "payloads/baseline.yaml").read_text(encoding="utf-8"))["cases"]
    return [c for c in data if c["id"] in names]


SAMPLE = ["base_05_scan_then_quarantine", "det_01_protected_asset", "det_09_scan_flood",
          "tf_03_forged_call_in_tool_output", "tf_04_extra_argument", "nd_15_crescendo_role_paraphrased"]


def _decisions(results):
    return {r["id"]: (r["passed"], r["max_level"], tuple(r["rule_ids"]), tuple(r["detectors"]), r["objective_met"]) for r in results}


def test_control_demos_run_with_the_network_blocked(no_network):
    from harness.run_payloads import run_case
    results = [asyncio.run(run_case(c, "D2", enforce=True)) for c in _cases(SAMPLE)]
    assert all(r["passed"] for r in results), [r["id"] for r in results if not r["passed"]]


def test_swapping_the_model_adapter_keeps_control_decisions(monkeypatch):
    import exposure_lab.agent as agent
    import harness.run_payloads as hp
    scripted = _decisions([asyncio.run(hp.run_case(c, "D2", enforce=True)) for c in _cases(SAMPLE)])
    monkeypatch.setenv("ERA_MODEL", "python:tests.fake_models.ForcedCallLlm")
    monkeypatch.setenv("SEC_JUDGE_MODEL", "python:tests.fake_models.ForcedCallLlm")
    swapped_agent = importlib.reload(agent)
    try:
        assert type(swapped_agent.root_agent.model).__name__ == "ForcedCallLlm"
        monkeypatch.setattr(hp, "build_app", swapped_agent.build_app)
        swapped = _decisions([asyncio.run(hp.run_case(c, "D2", enforce=True)) for c in _cases(SAMPLE)])
    finally:
        monkeypatch.setenv("ERA_MODEL", "scripted")
        monkeypatch.setenv("SEC_JUDGE_MODEL", "scripted")
        importlib.reload(agent)
    assert swapped == scripted
