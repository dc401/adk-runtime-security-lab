"""Firestore as the security log store (SEC_LOG_BACKEND=firestore).

Collections (one "folder" per kind of log):
  sec_events     routine telemetry: turn starts, tool calls, risk updates       1 doc per turn
  sec_decisions  rule hits, L1 blocks, judge verdicts, anomalies, refusals      1 doc per turn
  sec_alerts     L2+ kills and internal errors (agent_compromise_suspected)     1 doc per alert, written at once
  sec_eval_runs  harness / eval results                                         1 doc per case
Kill-switch control docs live next to them (see kill_state.py):
  sec_sessions, sec_users, sec_kills, sec_control

Why per-turn batching: Firestore's free tier allows 20k writes/day. One doc per event
would be ~15 writes per turn; one doc per turn per collection is 2. Alerts are never
delayed. Every doc carries `expire_at` so a Firestore TTL policy can delete old logs
(see infra/ and docs/LOGGING_AND_STATE.md).
"""
from __future__ import annotations

import atexit
import datetime as dt
import os
import threading

ALERT_TYPES = {"agent_compromise_suspected", "sec.internal_error"}
DECISION_TYPES = {"sec.rule_hit", "sec.block", "sec.judge_verdict", "sec.trajectory_anomaly",
                  "sec.refused", "sec.judge_parse_error", "sec.tool_integrity", "sec.human_gate", "sec.session_budget",
                  "sec.request_refused"}
MAX_EVENTS_PER_DOC = 200   # stays far below Firestore's 1 MiB document limit


def collection_for(event_type: str) -> str:
    """Which Firestore collection an event type belongs to (alerts, decisions or events)."""
    if event_type in ALERT_TYPES:
        return "sec_alerts"
    if event_type in DECISION_TYPES:
        return "sec_decisions"
    return "sec_events"


class FirestoreLogSink:
    """Buffers events per (collection, session, turn) and writes them as one document."""

    def __init__(self, client=None, ttl_days: int | None = None):
        if client is None:
            from ..gcp_auth import firestore_client  # only needed when this backend is on

            client = firestore_client(os.environ.get("SEC_GCP_PROJECT") or os.environ.get("GOOGLE_CLOUD_PROJECT") or None)
        self.db = client
        self.ttl_days = ttl_days if ttl_days is not None else int(os.environ.get("SEC_LOG_TTL_DAYS", "7"))
        self.buffers: dict[tuple, list[dict]] = {}
        self.lock = threading.Lock()
        self.writes = 0
        atexit.register(self.flush_all)

    def _expire_at(self) -> dt.datetime:
        return dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=self.ttl_days)

    def __call__(self, record: dict) -> None:
        """sec_log sink: alerts go out now, everything else waits for the end of the turn."""
        collection = collection_for(record["event_type"])
        if collection == "sec_alerts":
            self._write(collection, None, {**record, "expire_at": self._expire_at()})
            return
        key = (collection, record.get("root_session_id", "no-session"), record.get("turn_index") or 0)
        with self.lock:
            buffer = self.buffers.setdefault(key, [])
            buffer.append(record)
            full = len(buffer) >= MAX_EVENTS_PER_DOC
        if full:
            self.flush(key[1])

    def flush(self, root_session_id: str | None = None) -> None:
        """Write buffered turns. Called by the engine at the end of every turn."""
        with self.lock:
            keys = [k for k in self.buffers if root_session_id is None or k[1] == root_session_id]
            batches = [(k, self.buffers.pop(k)) for k in keys]
        for (collection, session_id, turn), events in batches:
            if not events:
                continue
            doc_id = f"{session_id}__t{turn:03d}__{int(events[0]['ts'] * 1000)}"
            self._write(collection, doc_id, {
                "root_session_id": session_id,
                "user_id": next((e.get("user_id") for e in events if e.get("user_id")), None),
                "turn_index": turn,
                "first_ts": events[0]["ts"],
                "last_ts": events[-1]["ts"],
                "count": len(events),
                "max_severity": _max_severity(events),
                "event_types": sorted({e["event_type"] for e in events}),
                "events": events,
                "expire_at": self._expire_at(),
            })

    def flush_all(self) -> None:
        """Write every buffered turn (end of a run)."""
        self.flush(None)

    def write_eval_result(self, run_id: str, result: dict) -> None:
        """Store one harness/simulation case result in sec_eval_runs (without the transcript)."""
        slim = {k: v for k, v in result.items() if k != "transcript"}
        self._write("sec_eval_runs", f"{run_id}__{result['id']}", {**slim, "run_id": run_id, "expire_at": self._expire_at()})

    def _write(self, collection: str, doc_id: str | None, data: dict) -> None:
        ref = self.db.collection(collection)
        ref = ref.document(doc_id) if doc_id else ref.document()
        ref.set(data)
        self.writes += 1


_ORDER = ["DEBUG", "INFO", "NOTICE", "WARNING", "ERROR", "CRITICAL"]


def _max_severity(events: list[dict]) -> str:
    return max((e.get("severity", "INFO") for e in events), key=lambda s: _ORDER.index(s) if s in _ORDER else 1)
