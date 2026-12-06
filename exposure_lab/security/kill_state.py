"""Where kill-switch state lives.

Two stores with the same interface:
  * MemoryKillStore   - one Python process. Fine for Cloud Shell runs, tests and evals.
  * FirestoreKillStore - shared by every Cloud Run instance and survives scale-to-zero.

Pick one with SEC_STATE_BACKEND=memory|firestore. Only small control documents go
here (kill flags, per-user risk profile). The full event trail goes to logs.
"""
from __future__ import annotations

import os
import time
from typing import Protocol


class KillStore(Protocol):
    """Where kill-switch state lives. Two implementations: memory (one process) and Firestore (shared)."""
    def is_session_killed(self, root_session_id: str) -> dict | None:
        """The kill record of this session, or None."""
    def kill_session(self, root_session_id: str, user_id: str, record: dict) -> None:
        """Mark a session killed and remember the kill for L3/L4 counting."""
    def user_profile(self, user_id: str) -> dict:
        """A user's profile: quarantine flag, last risk, anchor, recent turns."""
    def save_user_profile(self, user_id: str, profile: dict) -> None:
        """Store a user's profile."""
    def global_state(self) -> dict:
        """The app-wide switches (safe_mode for L4)."""
    def set_global(self, state: dict) -> None:
        """Replace the app-wide switches."""
    def recent_kills(self, since_epoch: float) -> list[dict]:
        """Kills since an epoch time (for the L3/L4 windows)."""


class MemoryKillStore:
    """Kill state in this process only: Cloud Shell runs, tests, evals."""
    def __init__(self):
        self.reset()

    def reset(self) -> None:
        """Forget every kill, profile and switch (tests, simulations)."""
        self.sessions: dict[str, dict] = {}
        self.users: dict[str, dict] = {}
        self.global_doc: dict = {"safe_mode": False}
        self.kills: list[dict] = []

    def is_session_killed(self, root_session_id):
        """The kill record of this session, or None."""
        return self.sessions.get(root_session_id)

    def kill_session(self, root_session_id, user_id, record):
        """Mark a session killed and remember the kill for L3/L4 counting."""
        self.sessions[root_session_id] = record
        self.kills.append({"user_id": user_id, "at": time.time(), "session": root_session_id})

    def user_profile(self, user_id):
        """A user's profile: quarantine flag, last risk, anchor, recent turns."""
        return dict(self.users.get(user_id, {}))

    def save_user_profile(self, user_id, profile):
        """Store a user's profile."""
        self.users[user_id] = dict(profile)

    def global_state(self):
        """The app-wide switches (safe_mode for L4)."""
        return dict(self.global_doc)

    def set_global(self, state):
        """Replace the app-wide switches."""
        self.global_doc.update(state)

    def recent_kills(self, since_epoch):
        """Kills since an epoch time (for the L3/L4 windows)."""
        return [k for k in self.kills if k["at"] >= since_epoch]


class FirestoreKillStore:
    """Collections: sec_sessions/{root_sid}, sec_users/{user_id}, sec_kills/{auto}, sec_control/global.

    `namespace` isolates a simulation from the live agent. With namespace "sim:R1:case_a:" every
    document id gets that prefix, kills are tagged with it, and the L4 switch lives in
    sec_control/global__<namespace>. A simulated attack campaign therefore can never quarantine
    a real user or put the deployed agent into safe mode. The default namespace "" is the live one.
    """

    GLOBAL_CACHE_SECONDS = 5

    def __init__(self, project: str | None = None, database: str | None = None, client=None, namespace: str = ""):
        if client is None:
            from ..gcp_auth import firestore_client  # imported here so local runs need no GCP libs

            client = firestore_client(project, database)
        self.db = client
        self.ns = namespace
        self._global_doc = "global" if not namespace else f"global__{namespace}"
        self._global_cache: tuple[float, dict] | None = None

    def _tag(self, data: dict) -> dict:
        """Namespaced (simulation) docs expire via the TTL policy; live kill state never does."""
        if not self.ns:
            return data
        import datetime as dt

        ttl_days = int(os.environ.get("SEC_LOG_TTL_DAYS", "7"))
        return {**data, "ns": self.ns, "expire_at": dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=ttl_days)}

    def is_session_killed(self, root_session_id):
        """The kill record of this session, or None."""
        snap = self.db.collection("sec_sessions").document(self.ns + root_session_id).get()
        return snap.to_dict() if snap.exists else None

    def kill_session(self, root_session_id, user_id, record):
        """Mark a session killed and remember the kill for L3/L4 counting."""
        self.db.collection("sec_sessions").document(self.ns + root_session_id).set(self._tag(record))
        self.db.collection("sec_kills").add(self._tag({"user_id": user_id, "at": time.time(), "session": root_session_id}))

    def user_profile(self, user_id):
        """A user's profile: quarantine flag, last risk, anchor, recent turns."""
        snap = self.db.collection("sec_users").document(self.ns + user_id).get()
        return snap.to_dict() if snap.exists else {}

    def save_user_profile(self, user_id, profile):
        """Store a user's profile."""
        self.db.collection("sec_users").document(self.ns + user_id).set(self._tag(profile))

    def global_state(self):
        """The app-wide switches (safe_mode for L4)."""
        now = time.time()
        if self._global_cache and now - self._global_cache[0] < self.GLOBAL_CACHE_SECONDS:
            return dict(self._global_cache[1])
        snap = self.db.collection("sec_control").document(self._global_doc).get()
        state = snap.to_dict() if snap.exists else {"safe_mode": False}
        self._global_cache = (now, state)
        return dict(state)

    def set_global(self, state):
        """Replace the app-wide switches."""
        self.db.collection("sec_control").document(self._global_doc).set(self._tag(state), merge=True)
        self._global_cache = None

    def recent_kills(self, since_epoch):
        """Kills since an epoch time (for the L3/L4 windows)."""
        from google.cloud.firestore_v1.base_query import FieldFilter

        query = self.db.collection("sec_kills").where(filter=FieldFilter("at", ">=", since_epoch))
        # Filtered here rather than in the query so no composite index is needed. Kills written
        # before namespaces existed have no "ns" field and count as live ("").
        return [d for d in (doc.to_dict() for doc in query.stream()) if d.get("ns", "") == self.ns]


def make_store(namespace: str | None = None) -> KillStore:
    """The kill store chosen by SEC_STATE_BACKEND (memory or firestore), optionally in a namespace."""
    backend = os.environ.get("SEC_STATE_BACKEND", "memory").lower()
    if backend == "firestore":
        ns = namespace if namespace is not None else os.environ.get("SEC_STATE_NAMESPACE", "")
        return FirestoreKillStore(project=os.environ.get("SEC_GCP_PROJECT") or os.environ.get("GOOGLE_CLOUD_PROJECT"), namespace=ns)
    return MemoryKillStore()
