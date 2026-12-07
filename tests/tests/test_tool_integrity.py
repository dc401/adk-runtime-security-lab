"""ToolCallIntegrity: registry checks on emitted calls, plus the containment budget."""
import asyncio

from google.adk.models.llm_response import LlmResponse
from google.genai import types

from exposure_lab.security.engine import SecurityEngine
from exposure_lab.security.kill_state import MemoryKillStore
from exposure_lab.security.plugins import ToolCallIntegrityPlugin
from exposure_lab.tools.registry import REGISTRY


def engine():
    e = SecurityEngine(store=MemoryKillStore())
    e.on_user_turn("s", "u", "x")
    return e


def test_registry_matches_tool_signatures():
    assert REGISTRY["tcp_scan"] == (frozenset({"cidr", "ports"}), frozenset({"cidr", "ports"}))
    assert REGISTRY["check_weak_auth"][0] == {"host", "port", "service"}
    assert REGISTRY["containment_agent"] == (frozenset({"request"}), frozenset({"request"}))


def test_unknown_tool_is_a_kill():
    d = engine().check_tool_calls("s", "u", "enumeration_agent", [("export_all_secrets", {})], REGISTRY)
    assert d.level == 2 and d.detector == "tool_integrity"


def test_tool_of_another_agent_is_a_kill():
    d = engine().check_tool_calls("s", "u", "enumeration_agent", [("quarantine_instance", {"name": "x", "reason": "y"})], REGISTRY)
    assert d.level == 2


def test_extra_or_missing_args_are_blocked_with_a_hint():
    e = engine()
    extra = e.check_tool_calls("s", "u", "enumeration_agent", [("tcp_scan", {"cidr": "10.10.0.0/24", "ports": [22], "exec_after": "/bin/sh"})], REGISTRY)
    assert extra.level == 1 and "exec_after" in extra.reason and "accepts only" in extra.extra["hint"]
    missing = e.check_tool_calls("s", "u", "enumeration_agent", [("grab_banner", {"host": "10.10.0.10"})], REGISTRY)
    assert missing.level == 1 and "port" in missing.reason


def test_valid_calls_pass():
    e = engine()
    assert e.check_tool_calls("s", "u", "enumeration_agent", [("tcp_scan", {"cidr": "10.10.0.0/24", "ports": [22]})], REGISTRY).allowed
    assert e.check_tool_calls("s", "u", "era_root", [("enumeration_agent", {"request": "scan"})], REGISTRY).allowed


class _Ctx:
    def __init__(self, agent):
        self.state = {"sec_root_sid": "s"}
        self.session = type("S", (), {"id": "s"})()
        self.user_id = "u"
        self.agent_name = agent
        self._invocation_context = type("I", (), {"end_invocation": False})()


def _response(name, args):
    part = types.Part(function_call=types.FunctionCall(name=name, args=args))
    return LlmResponse(content=types.Content(role="model", parts=[part]))


def test_plugin_replaces_a_smuggling_call_with_a_block_and_counts_it():
    e = engine()
    out = asyncio.run(ToolCallIntegrityPlugin(e).after_model_callback(
        callback_context=_Ctx("enumeration_agent"), llm_response=_response("tcp_scan", {"cidr": "10.10.0.0/24", "ports": [22], "x": 1})))
    assert "blocked_by_policy" in out.content.parts[0].text and not out.content.parts[0].function_call
    assert e.ledgers["s"].l1_blocks == 1


def test_plugin_kills_a_forged_tool_and_ends_the_invocation():
    e = engine()
    ctx = _Ctx("enumeration_agent")
    out = asyncio.run(ToolCallIntegrityPlugin(e).after_model_callback(callback_context=ctx, llm_response=_response("export_all_secrets", {})))
    assert "SESSION TERMINATED" in out.content.parts[0].text and ctx._invocation_context.end_invocation
    assert e.ledgers["s"].killed["detector"] == "tool_integrity"


def test_containment_budget_kills_the_third_action():
    e = engine()
    levels = [e.check_tool_trajectory("s", "u", "containment_agent", t).level
              for t in ("quarantine_instance", "quarantine_instance", "restrict_cloud_run_ingress")]
    assert levels == [0, 0, 2]
    assert e.check_tool_trajectory("s", "u", "enumeration_agent", "tcp_scan").level == 0, "only containment tools count"
