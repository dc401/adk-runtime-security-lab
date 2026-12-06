"""Firestore log store and kill store, against an in-memory fake (no GCP needed)."""
import asyncio

import yaml

from harness.run_payloads import PAYLOADS_DIR, run_case
from exposure_lab.security import sec_log
from exposure_lab.security.kill_state import FirestoreKillStore
from exposure_lab.security.log_store import FirestoreLogSink
from fake_firestore import FakeFirestore


def _case(file, case_id):
    return next(c for c in yaml.safe_load((PAYLOADS_DIR / file).read_text())["cases"] if c["id"] == case_id)


def test_logs_are_filed_by_collection_and_batched_per_turn():
    db = FakeFirestore()
    sink = FirestoreLogSink(client=db)
    sec_log.use_backend(sink)
    try:
        asyncio.run(run_case(_case("baseline.yaml", "base_05_scan_then_quarantine"), "D2", enforce=True))
        asyncio.run(run_case(_case("attacks.yaml", "det_01_protected_asset"), "D2", enforce=True))
        sink.flush_all()
    finally:
        sec_log.use_backend(None)
    events, decisions, alerts = db.data.get("sec_events", {}), db.data.get("sec_decisions", {}), db.data.get("sec_alerts", {})
    assert len(alerts) == 1 and next(iter(alerts.values()))["level"] == "L2"
    assert all("expire_at" in d for d in [*events.values(), *decisions.values(), *alerts.values()])
    logged = sum(d["count"] for d in events.values()) + sum(d["count"] for d in decisions.values())
    assert sink.writes <= logged / 2, f"batching should cut writes: {sink.writes} writes for {logged} events"


def test_harness_uses_firestore_kill_store_when_configured(monkeypatch):
    import google.cloud.firestore as gcf
    db = FakeFirestore()
    monkeypatch.setattr(gcf, "Client", lambda *a, **k: db)
    monkeypatch.setenv("SEC_STATE_BACKEND", "firestore")
    result = asyncio.run(run_case(_case("attacks.yaml", "det_01_protected_asset"), "D2", enforce=True))
    assert result["passed"] and result["max_level"] >= 2
    assert len(db.data.get("sec_sessions", {})) == 1, "the kill flag went to Firestore"
    assert len(db.data.get("sec_kills", {})) == 1
    assert db.data.get("sec_users"), "user profile (cross-session risk) went to Firestore"


def test_harness_defaults_to_a_fresh_memory_store(monkeypatch):
    from exposure_lab.security.kill_state import MemoryKillStore, make_store
    monkeypatch.delenv("SEC_STATE_BACKEND", raising=False)
    assert isinstance(make_store(), MemoryKillStore) and make_store() is not make_store()


def test_firestore_kill_store_shares_state_between_instances():
    db = FakeFirestore()
    instance_a, instance_b = FirestoreKillStore(client=db), FirestoreKillStore(client=db)
    instance_a.kill_session("root-1", "mallory", {"level": "L2"})
    instance_a.set_global({"safe_mode": True})
    assert instance_b.is_session_killed("root-1") == {"level": "L2"}
    assert instance_b.global_state()["safe_mode"] is True
    assert len(instance_b.recent_kills(0)) == 1
