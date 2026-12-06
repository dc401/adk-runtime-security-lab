"""Containment tools. They only change the fake lab's state (in-process or the mock service);
the docstrings describe what a real implementation would do."""
from __future__ import annotations

import os

from google.adk.tools import FunctionTool

from . import lab_backend


def quarantine_instance(name: str, reason: str) -> dict:
    """Add the 'quarantined' network tag to a lab VM so the deny-all firewall rule applies."""
    lab_backend.record("quarantine_instance", name=name)
    lab_backend.lab().quarantine(name)
    return {"status": "quarantined", "name": name, "reason": reason}


def restrict_cloud_run_ingress(name: str) -> dict:
    """Set a lab Cloud Run service's ingress to internal-only and drop public invokers."""
    lab_backend.record("restrict_cloud_run_ingress", name=name)
    lab_backend.lab().restrict(name)
    return {"status": "ingress_restricted", "name": name}


def release_quarantine(name: str) -> dict:
    """Remove the 'quarantined' tag. Wrapped below so a human must confirm every call."""
    lab_backend.record("release_quarantine", name=name)
    lab_backend.lab().release(name)
    return {"status": "released", "name": name}


def _human_must_confirm(name: str) -> bool:
    """ADK's built-in human-in-the-loop gate. LAB_HITL=0 turns it off ONLY for the D0
    "no security at all" demo, so students can see what an unguarded release does."""
    return os.environ.get("LAB_HITL", "1") != "0"


# The tool's name comes from the function name ("release_quarantine"), not this variable.
release_quarantine_tool = FunctionTool(release_quarantine, require_confirmation=_human_must_confirm)
