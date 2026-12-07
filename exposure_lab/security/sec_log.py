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
  sec.request              NOTICE    the deployed agent accepted a request (server.py: path, session, caller)
  sec.request_refused      WARNING   server.py refused a request before ADK saw it (401/403/400, with the reason)
Every line also carries identity_source (verified | client_asserted | local) and principal (see server.py).

Following one request end to end (docs/LOGGING_AND_STATE.md, scripts/trace.py): every line carries the
request's trace (`trace_id`, and `logging.googleapis.com/trace`, which Cloud Logging turns into the entry's
trace, so Logs Explorer groups it with the Cloud Run request); lines written while a tool runs also carry
`call_id`, the ADK function-call id. lab_backend.py sends the same trace, session, turn and call id to the mock
lab, which logs one line per call with them (mock_lab/server.py).
"""
from __future__ import annotations

import contextvars
import hashlib
import json
import os
import re
import secrets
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
# The trace this work belongs to (32 hex digits): server.py sets it from Cloud Run's trace header, the harness and
# the simulation set a fresh one per case. Used when ADK's OpenTelemetry span has none.
TRACE: contextvars.ContextVar[str] = contextvars.ContextVar("sec_trace", default="")
# The tool call in progress, set by SecurityLedgerPlugin.before_tool: root_session_id, turn_index, call_id, tool.
CALL: contextvars.ContextVar[dict] = contextvars.ContextVar("sec_call", default={})
_TRACE_ID = re.compile(r"[0-9a-f]{32}")
SEVERITY_ORDER = {"DEBUG": 0, "INFO": 1, "NOTICE": 2, "WARNING": 3, "ERROR": 4, "CRITICAL": 5}   # root_session_id -> turn, so every line can be filed by turn


def redact(text: str, limit: int = 300) -> str:
    """Hide honeytokens and password/key/token values before anything is logged."""
    return _SECRET.sub("[REDACTED]", str(text))[:limit]


def args_sha256(args: dict) -> str:
    """A short stable hash of tool arguments (logged instead of the raw values)."""
    return hashlib.sha256(json.dumps(args, sort_keys=True, default=str).encode()).hexdigest()[:16]


def new_trace_id() -> str:
    """A fresh trace id (32 hex digits), for work that has no HTTP request: a harness or simulation case."""
    return secrets.token_hex(16)


def trace_from_headers(headers: dict) -> str:
    """The trace id in a request's headers: traceparent (W3C) or X-Cloud-Trace-Context (TRACE/SPAN;o=1); else ""."""
    parent = headers.get("traceparent", "").strip().lower().split("-")
    if len(parent) == 4 and _TRACE_ID.fullmatch(parent[1]) and parent[1] != "0" * 32:
        return parent[1]
    cloud = headers.get("x-cloud-trace-context", "").strip().lower().split("/")[0]
    return cloud if _TRACE_ID.fullmatch(cloud) and cloud != "0" * 32 else ""


def current_trace() -> tuple[str, str]:
    """(trace id, span id) of the work in progress. TRACE wins when set (server.py takes it from Cloud Run's header, the
    harness sets one per case), so all lines of one request or case share it; else ADK's OpenTelemetry span; else
    ("", "")."""
    otel = ("", "")
    try:
        from opentelemetry import trace

        ctx = trace.get_current_span().get_span_context()
        if ctx and ctx.is_valid:
            otel = (f"{ctx.trace_id:032x}", f"{ctx.span_id:016x}")
    except Exception:  # tracing is optional; never let it break logging
        pass
    trace_id = TRACE.get()
    if trace_id:
        return trace_id, otel[1] if otel[0] == trace_id else secrets.token_hex(8)
    return otel


def _project() -> str:
    return os.environ.get("SEC_GCP_PROJECT") or os.environ.get("GOOGLE_CLOUD_PROJECT", "local")


def _trace_field() -> dict:
    """Link the log line to its trace: `trace_id` for queries and Firestore, `logging.googleapis.com/trace` for Cloud
    Logging (it becomes the entry's trace, which groups it with the Cloud Run request log)."""
    trace_id, span_id = current_trace()
    if not trace_id:
        return {}
    return {"trace_id": trace_id, "logging.googleapis.com/trace": f"projects/{_project()}/traces/{trace_id}",
            "logging.googleapis.com/spanId": span_id}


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
        **({"call_id": CALL.get()["call_id"]} if CALL.get().get("call_id") else {}),   # the ADK function call running now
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
