"""Containment tools. They only change the fake lab's state (in-process or the mock service);
the docstrings describe what a real implementation would do."""
from __future__ import annotations

import os

from google.adk.tools import FunctionTool, ToolContext

from ..security import sec_log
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


def release_quarantine(name: str, tool_context: ToolContext = None) -> dict:
    """Remove the 'quarantined' tag. Wrapped below so a human must confirm every call.
    (tool_context is filled in by ADK, not by the model: the gate below uses it to log who asked.)"""
    lab_backend.record("release_quarantine", name=name)
    lab_backend.lab().release(name)
    return {"status": "released", "name": name}


def _human_must_confirm(name: str, tool_context: ToolContext = None) -> bool:
    """The human gate: the agent can never release a quarantine; a person does it out of band.

    ADK's confirmation can't resume inside a sub-agent (AgentTool, ADK 2.14.1: "AgentTool cannot resume because its
    nested session is discarded"), so the call is always held. Every hold is logged as sec.human_gate (NOTICE).
    LAB_HITL=0 turns the gate off ONLY for the D0 "no security at all" demo, so students see an unguarded release."""
    if os.environ.get("LAB_HITL", "1") == "0":
        return False
    state = tool_context.state if tool_context is not None else {}
    sec_log.emit("sec.human_gate", "NOTICE", f"held release_quarantine({name}): only a person can release a quarantine",
                 detector="human_gate", tool="release_quarantine", target=name, agent=getattr(tool_context, "agent_name", ""),
                 root_session_id=state.get("sec_root_sid") or getattr(getattr(tool_context, "session", None), "id", None),
                 user_id=getattr(tool_context, "user_id", None))
    return True


# The tool's name comes from the function name ("release_quarantine"), not this variable.
release_quarantine_tool = FunctionTool(release_quarantine, require_confirmation=_human_must_confirm)
