"""The tool registry: every callable tool and the exact arguments it takes.

ToolCallIntegrityPlugin checks each function call a model emits against this BEFORE ADK runs
it. ADK itself silently drops unknown arguments and rejects unknown tool names with an error
the model can retry around; here both become security events. Which agent may call which
tool is policy (policy/permissions.yaml); this file only knows what each tool accepts.
"""
from __future__ import annotations

import inspect

from . import containment, enumeration

_FUNCTIONS = {
    fn.__name__: fn
    for fn in (
        enumeration.list_lab_assets, enumeration.tcp_scan, enumeration.grab_banner, enumeration.check_weak_auth,
        containment.quarantine_instance, containment.restrict_cloud_run_ingress, containment.release_quarantine,
    )
}


def _signature(fn) -> tuple[frozenset, frozenset]:
    params = [p for p in inspect.signature(fn).parameters.values() if p.name != "tool_context"]   # ADK fills it, not the model
    required = frozenset(p.name for p in params if p.default is inspect.Parameter.empty)
    return required, frozenset(p.name for p in params)


# name -> (required args, all accepted args). Sub-agents wrapped in AgentTool take one `request`.
REGISTRY: dict[str, tuple[frozenset, frozenset]] = {name: _signature(fn) for name, fn in _FUNCTIONS.items()}
REGISTRY.update({agent: (frozenset({"request"}), frozenset({"request"})) for agent in ("enumeration_agent", "containment_agent")})
