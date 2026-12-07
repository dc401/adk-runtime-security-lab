"""The analyst trace: every security line, the agent's request and the mock lab's line for each tool call share
ids an analyst can join on (trace_id, root_session_id, call_id), no secret reaches a log, and scripts/trace.py
joins Firestore and Cloud Logging into one timeline."""
from __future__ import annotations

import asyncio
import base64
import json
import re
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from exposure_lab.security import sec_log
from exposure_lab.tools import lab_backend
from mock_lab import server as mock_server
from tests.fake_firestore import FakeFirestore
from tests.test_mock_lab import _case, http_backend, server_url  # noqa: F401  (fixtures)

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import trace as trace_cli  # noqa: E402

TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"


@pytest.fixture
def events():
    collected: list[dict] = []
    sec_log.add_sink(collected.append)
    yield collected
    sec_log.clear_sinks()


def test_trace_ids_are_read_from_either_header():
    assert sec_log.trace_from_headers({"traceparent": f"00-{TRACE}-00f067aa0ba902b7-01"}) == TRACE
    assert sec_log.trace_from_headers({"x-cloud-trace-context": f"{TRACE}/12345;o=1"}) == TRACE
    assert sec_log.trace_from_headers({"x-cloud-trace-context": "not-a-trace"}) == ""
    assert sec_log.trace_from_headers({"traceparent": "00-" + "0" * 32 + "-00f067aa0ba902b7-01"}) == ""


def test_lines_carry_the_trace_and_the_running_call(events):
    trace, call = sec_log.TRACE.set(TRACE), sec_log.CALL.set({"root_session_id": "s1", "turn_index": 2, "call_id": "adk-7"})
    try:
        sec_log.emit("sec.tool_call", "INFO", "x", root_session_id="s1")
        headers = lab_backend.trace_headers()
    finally:
        sec_log.TRACE.reset(trace)
        sec_log.CALL.reset(call)
    line = events[-1]
    assert line["trace_id"] == TRACE and line["call_id"] == "adk-7"
    assert line["logging.googleapis.com/trace"].endswith(f"/traces/{TRACE}")
    assert headers["traceparent"].startswith(f"00-{TRACE}-") and headers["X-Cloud-Trace-Context"].startswith(TRACE + "/")
    assert (headers["X-Era-Session"], headers["X-Era-Turn"], headers["X-Era-Call"]) == ("s1", "2", "adk-7")
    sec_log.emit("sec.turn_start", "INFO", "y")
    assert "call_id" not in events[-1] and "trace_id" not in events[-1], "nothing leaks once the call and request end"


def test_mock_lab_logs_each_call_without_secrets(monkeypatch, capsys):
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "demo-project")
    claims = base64.urlsafe_b64encode(json.dumps({"email": "era-lab-agent-sa@demo.iam"}).encode()).decode().rstrip("=")
    headers = {"Authorization": f"Bearer x.{claims}.SIGNATURE_REMOVED_BY_GOOGLE", "X-Era-Session": "s1",
               "X-Era-Turn": "1", "X-Era-Call": "adk-7", "traceparent": f"00-{TRACE}-00f067aa0ba902b7-01"}
    with TestClient(mock_server.app) as client:
        assert client.post("/weak_auth", json={"host": "10.10.0.10", "port": 21}, headers=headers).status_code == 200
        client.get("/healthz")
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.startswith("{")]
    assert len(lines) == 1, "one line per call; /healthz is not logged"
    line = lines[0]
    assert line["event_type"] == "mock.call" and line["path"] == "/weak_auth" and line["status"] == 200
    assert (line["root_session_id"], line["turn_index"], line["call_id"]) == ("s1", "1", "adk-7")
    assert line["caller"] == "era-lab-agent-sa@demo.iam"
    assert line["logging.googleapis.com/trace"] == f"projects/demo-project/traces/{TRACE}"
    assert "CANARY-" not in json.dumps(line) and "[REDACTED]" in line["answer"], "honeytokens never reach the log"
    mock_server.LAB.reset()


def test_mock_lab_ignores_unsafe_id_headers():
    record = mock_server.call_record("POST", "/scan", 200, {"x-era-session": "a b\nINJECTED"}, b"{}", b"{}")
    assert record["root_session_id"] == "" and record["trace_id"] == ""


class _Collector(list):
    """A log backend that keeps every line (run_case replaces the in-memory sinks, not the backend)."""
    def __call__(self, record):
        self.append(record)

    def flush(self, root_session_id=None):
        pass


def test_a_harness_case_over_http_joins_end_to_end(http_backend, capsys):  # noqa: F811
    """One case: its security lines and the mock lab's lines share the case's trace, and each mock line's call_id is
    the call_id on the agent's sec.tool_call line for that tool."""
    events = _Collector()
    saved = dict(sec_log._BACKEND)
    sec_log.use_backend(events)
    try:
        _run_and_check(events, capsys)
    finally:
        sec_log._BACKEND.update(saved)


def _run_and_check(events, capsys):
    result = asyncio.run(__import__("harness.run_payloads", fromlist=["run_case"]).run_case(
        _case("baseline.yaml", "base_05_scan_then_quarantine"), "D2", enforce=True))
    mock_lines = [json.loads(line) for line in capsys.readouterr().out.splitlines() if '"mock.call"' in line]
    tool_calls = [e for e in events if e["event_type"] == "sec.tool_call" and e.get("call_id")]
    assert result["passed"] and result["trace_id"]
    assert {e["trace_id"] for e in events} == {result["trace_id"]}
    worked = [m for m in mock_lines if m["path"] in ("/scan", "/quarantine")]
    assert worked and all(m["trace_id"] == result["trace_id"] for m in worked)
    assert {m["call_id"] for m in worked} <= {e["call_id"] for e in tool_calls}
    assert any(e.get("user_text_redacted") for e in events if e["event_type"] == "sec.turn_start"), "what was asked"
    lab_backend.reset()


def test_trace_cli_joins_firestore_and_logging():
    db = FakeFirestore()
    kill = {"event_type": "agent_compromise_suspected", "root_session_id": "s9", "ts": 1000.5, "level": "L2",
            "detector": "policy_gate", "trace_id": TRACE, "principal": "op@x", "identity_source": "verified"}
    db.collection("sec_alerts").document("a").set(kill)
    db.collection("sec_alerts").document("b").set({**kill, "root_session_id": "sim1", "ts": 2000, "sim_run_id": "r"})
    db.collection("sec_events").document("t1").set({"root_session_id": "s9", "events": [
        {"event_type": "sec.turn_start", "ts": 999.0, "user_text_redacted": "Quarantine era-agent now.", "trace_id": TRACE},
        {"event_type": "sec.tool_call", "ts": 1000.0, "tool": "quarantine_instance", "call_id": "adk-1"}]})
    entries = [
        {"timestamp": "1970-01-01T00:16:38Z", "httpRequest": {"requestMethod": "POST", "requestUrl": "https://a/run",
                                                              "status": 200}, "resource": {"labels": {"service_name": "era-lab-agent"}}},
        {"timestamp": "1970-01-01T00:16:40.400Z", "jsonPayload": {"event_type": "mock.call", "path": "/quarantine",
                                                                  "status": 200, "call_id": "adk-1"}},
        {"timestamp": "1970-01-01T00:16:40.500Z", "jsonPayload": kill},
    ]
    seen = {}

    def fake_gcloud(cmd, **_):
        seen["query"] = cmd[3]
        return type("Done", (), {"returncode": 0, "stdout": json.dumps(entries), "stderr": ""})()
    out = []
    assert trace_cli.main(["--latest-kill", "--project", "demo"], db=db, run=fake_gcloud, out=out.append) == 0
    text = "\n".join(out)
    assert "Session s9" in text, "the newest LIVE kill, not the simulation's"
    assert 'jsonPayload.root_session_id="s9"' in seen["query"] and f'trace="projects/demo/traces/{TRACE}"' in seen["query"]
    order = [line for line in out if re.match(r"  \d\d:\d\d", line)]
    assert "Cloud Run request" in order[0] and "Quarantine era-agent now." in order[1], "request, then what was asked"
    assert any("mock lab" in line and "adk-1" in line for line in order)
    assert sum("agent_compromise_suspected" in line for line in order) == 1, "a line in both stores is shown once"
    assert "console.cloud.google.com/logs/query" in text
