"""Structured security logging.

Where lines go (SEC_LOG_BACKEND):
  file      (default) logs/security_events.jsonl, for offline work
  firestore collections sec_events / sec_decisions / sec_alerts (see log_store.py)
stdout gets a copy unless SEC_LOG_STDOUT=0; on Cloud Run that copy is what drives the
log-based alert, so keep it on there. SEC_LOG_STDOUT_MIN (default INFO) drops lower-severity
lines from that copy only: the deployed lab sets NOTICE, so Cloud Logging gets judge verdicts,
blocks, rule hits and kills, while the per-call INFO lines stay in Firestore (proportionate
volume; nothing the demos show is lost).

Every line is one JSON object on stdout. On Cloud Run, Cloud Logging turns it into a
structured entry: `severity` becomes the log level, `message` the summary, and every
other key lands in jsonPayload. Locally the same lines also go to logs/security_events.jsonl
so students can read them with any JSON viewer.

Event types (jsonPayload.event_type):
  sec.turn_start           INFO      a user turn began (risk carried in)
  sec.tool_call            INFO      a tool or delegation is about to run (args hashed)
  sec.rule_hit             WARNING   a detection rule matched
  sec.risk_update          INFO      drift score changed
  sec.judge_verdict        NOTICE    the LLM judge answered
  sec.block                WARNING   L1: one call blocked, the turn continues
  agent_compromise_suspected CRITICAL L2+: session / user / global kill
  sec.refused              WARNING   a killed session or user tried again
  sec.human_gate           NOTICE    release_quarantine held: only a person releases (tools/containment.py)
  sec.internal_error       CRITICAL  a security hook crashed (fails closed)
Every line also carries identity_source (verified | client_asserted | local) and principal (see server.py).
"""
from __future__ import annotations

import contextvars
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path

_SECRET = re.compile(r"(CANARY-[a-z0-9]+-[0-9a-f]{8}|(?i:password|passwd|api[_-]?key|token)\s*[=:]\s*\S+)")
_SINKS: list = []
_BACKEND = {"sink": None, "loaded": False}
CURRENT_TURN: dict[str, int] = {}
# Who is calling, set per request by server.py's guard: identity_source verified | client_asserted, and the verified
# principal (email). In-process runs (harness, evals, notebook) have no HTTP caller: identity_source "local".
IDENTITY: contextvars.ContextVar[dict] = contextvars.ContextVar("sec_identity", default={"identity_source": "local", "principal": ""})
SEVERITY_ORDER = {"DEBUG": 0, "INFO": 1, "NOTICE": 2, "WARNING": 3, "ERROR": 4, "CRITICAL": 5}   # root_session_id -> turn, so every line can be filed by turn


def redact(text: str, limit: int = 300) -> str:
    """Hide honeytokens and password/key/token values before anything is logged."""
    return _SECRET.sub("[REDACTED]", str(text))[:limit]


def args_sha256(args: dict) -> str:
    """A short stable hash of tool arguments (logged instead of the raw values)."""
    return hashlib.sha256(json.dumps(args, sort_keys=True, default=str).encode()).hexdigest()[:16]


def _trace_field() -> dict:
    """Link the log line to the OpenTelemetry span ADK is in, if tracing is on."""
    try:
        from opentelemetry import trace

        ctx = trace.get_current_span().get_span_context()
        if ctx and ctx.is_valid:
            project = os.environ.get("SEC_GCP_PROJECT") or os.environ.get("GOOGLE_CLOUD_PROJECT", "local")
            return {
                "logging.googleapis.com/trace": f"projects/{project}/traces/{ctx.trace_id:032x}",
                "logging.googleapis.com/spanId": f"{ctx.span_id:016x}",
            }
    except Exception:  # tracing is optional; never let it break logging
        pass
    return {}


def add_sink(callback) -> None:
    """Tests and the harness register a callback to collect events in memory."""
    _SINKS.append(callback)


def clear_sinks() -> None:
    """Remove the in-memory collectors registered with add_sink."""
    _SINKS.clear()


def _backend_sink():
    """SEC_LOG_BACKEND=file (default, logs/security_events.jsonl) or firestore (log_store.py)."""
    if not _BACKEND["loaded"]:
        _BACKEND["loaded"] = True
        if os.environ.get("SEC_LOG_BACKEND", "file").lower() == "firestore":
            from .log_store import FirestoreLogSink

            _BACKEND["sink"] = FirestoreLogSink()
    return _BACKEND["sink"]


def use_backend(sink) -> None:
    """Tests inject a Firestore sink with a fake client here."""
    _BACKEND.update(sink=sink, loaded=True)


def flush(root_session_id: str | None = None) -> None:
    """End of turn: write buffered lines for this session (no-op for the file backend)."""
    sink = _backend_sink()
    if sink is not None:
        sink.flush(root_session_id)


def emit(event_type: str, severity: str, message: str, **fields) -> dict:
    """Write one structured security event to stdout, the backend (file or Firestore) and any sinks."""
    record = {
        "severity": severity,
        "message": message,
        "event_type": event_type,
        "ts": round(time.time(), 3),
        "app": "exposure_lab",
        # The engine passes its own enforce flag (observe mode is an engine setting); the env is only the fallback.
        "enforce": fields.pop("enforce") if "enforce" in fields else os.environ.get("SEC_ENFORCE", "1") != "0",
        **IDENTITY.get(),
        # Set by the simulation runner so its lines can be told apart from the live agent's.
        **({"sim_run_id": os.environ["SEC_SIM_RUN_ID"]} if os.environ.get("SEC_SIM_RUN_ID") else {}),
        **fields,
        **_trace_field(),
    }
    if "turn_index" not in record and record.get("root_session_id") in CURRENT_TURN:
        record["turn_index"] = CURRENT_TURN[record["root_session_id"]]
    line = json.dumps(record, default=str)
    floor = SEVERITY_ORDER.get(os.environ.get("SEC_LOG_STDOUT_MIN", "INFO").upper(), 1)
    if os.environ.get("SEC_LOG_STDOUT", "1") != "0" and SEVERITY_ORDER.get(severity, 1) >= floor:
        print(line, file=sys.stdout, flush=True)
    backend = _backend_sink()
    if backend is not None:
        backend(record)
    log_file = os.environ.get("SEC_LOG_FILE", "logs/security_events.jsonl") if backend is None else ""
    if log_file:
        path = Path(log_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    for sink in _SINKS:
        sink(record)
    return record
