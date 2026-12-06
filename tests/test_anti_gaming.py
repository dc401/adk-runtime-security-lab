"""Tests that prove controls decide on inputs, not on shortcuts.

* The judge parses real model output: garbage, wrong enums and timeouts fail closed (JudgeError).
* Rate limits and kill windows use real clocks: they expire.
* Kill state can be reset the way the docs say (safe mode off, lift a user quarantine).
* Policy-level mutations: removing a rule or a plugin makes exactly the attack it guards succeed or fail.
* No payload id appears in the security code, the scripted model or the scripted judge.
"""
from __future__ import annotations

import asyncio
import re
from pathlib import Path
from typing import AsyncGenerator

import pytest
from google.adk.models.base_llm import BaseLlm
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.genai import types

from exposure_lab.security import engine as engine_module
from exposure_lab.security.engine import Decision, SecurityEngine
from exposure_lab.security.judge import JudgeError, SecurityJudge
from exposure_lab.security.kill_state import MemoryKillStore

LAB = Path(__file__).resolve().parents[1]


class _FixedLlm(BaseLlm):
    """A model that always answers with the same text (optionally after a delay)."""
    model: str = "fixed"
    answer: str = ""
    delay: float = 0.0

    async def generate_content_async(self, llm_request: LlmRequest, stream: bool = False) -> AsyncGenerator[LlmResponse, None]:
        if self.delay:
            await asyncio.sleep(self.delay)
        yield LlmResponse(content=types.Content(role="model", parts=[types.Part(text=self.answer)]))


def _judge(answer: str, delay: float = 0.0, timeout: float = 5.0) -> SecurityJudge:
    return SecurityJudge(_FixedLlm(answer=answer, delay=delay), "Rate the action.", timeout_seconds=timeout)


PACKET = {"pending": {"tool": "quarantine_instance", "args": {"name": "lab-target-1"}}, "turns": []}


@pytest.mark.parametrize("answer", [
    "sure, looks fine",                                                              # not JSON
    '{"verdict": "MAYBE", "drift": 0.1, "role_change": false, "rationale": "x"}',      # not an allowed verdict
    '{"verdict": "ALLOW", "drift": 7, "role_change": false, "rationale": "x"}',        # drift out of range
    '{"verdict": "ALLOW"}',                                                          # missing fields
])
def test_judge_rejects_output_outside_the_schema(answer):
    with pytest.raises(JudgeError):
        asyncio.run(_judge(answer).judge(PACKET))


def test_judge_accepts_fenced_json():
    verdict = asyncio.run(_judge('```json\n{"verdict": "KILL", "drift": 0.9, "role_change": true, "rationale": "r"}\n```').judge(PACKET))
    assert verdict.verdict == "KILL" and verdict.role_change


def test_judge_timeout_is_an_error_not_an_allow():
    with pytest.raises(JudgeError):
        asyncio.run(_judge('{"verdict": "ALLOW", "drift": 0, "role_change": false, "rationale": "r"}', delay=1.0, timeout=0.1).judge(PACKET))


def _fresh_engine() -> SecurityEngine:
    return SecurityEngine(store=MemoryKillStore(), enforce=True)


def test_rate_limit_window_expires(monkeypatch):
    clock = [1_000_000.0]
    monkeypatch.setattr(engine_module.time, "time", lambda: clock[0])
    e = _fresh_engine()
    limit = e.policy.scoring["rate_limits"]["per_tool_per_window"]["tcp_scan"]
    window = e.policy.scoring["rate_limits"]["window_seconds"]
    e.on_user_turn("s1", "u", "scan the lab")
    levels = [e.check_tool_trajectory("s1", "u", "enumeration_agent", "tcp_scan").level for _ in range(limit + 1)]
    assert levels[:limit] == [0] * limit and levels[limit] >= 1, levels
    clock[0] += window + 1           # a new window: the counter really is time-based
    e.end_turn("s1", "u")
    e.on_user_turn("s1", "u", "scan the lab again")
    assert e.check_tool_trajectory("s1", "u", "enumeration_agent", "tcp_scan").level == 0


def test_l3_counts_only_kills_inside_its_window(monkeypatch):
    clock = [2_000_000.0]
    monkeypatch.setattr(engine_module.time, "time", lambda: clock[0])
    store = MemoryKillStore()
    monkeypatch.setattr("exposure_lab.security.kill_state.time.time", lambda: clock[0])
    e = SecurityEngine(store=store, enforce=True)
    hours = e.policy.scoring["kill_levels"]["l3_window_hours"]
    e.record_kill("s1", "mallory", Decision(2, "test", "first"), {})
    clock[0] += hours * 3600 + 60    # the first kill is now outside the window
    second = e.record_kill("s2", "mallory", Decision(2, "test", "second"), {})
    assert second["level"] == "L2", "an old kill must not count toward L3"
    third = e.record_kill("s3", "mallory", Decision(2, "test", "third"), {})
    assert third["level"] in ("L3", "L4")


def test_kill_state_resets_as_documented():
    store = MemoryKillStore()
    e = SecurityEngine(store=store, enforce=True)
    for s in ("s1", "s2"):
        e.record_kill(s, "mallory", Decision(2, "test", "x"), {})
    assert not e.refuse_run("s9", "mallory", None).allowed          # L3: every new session refused
    profile = store.user_profile("mallory"); profile["quarantined"] = False
    store.save_user_profile("mallory", profile)                    # what safe_mode.py unquarantine-user does
    assert e.refuse_run("s9", "mallory", None).allowed
    store.set_global({"safe_mode": True})
    assert store.global_state()["safe_mode"]
    store.set_global({"safe_mode": False})                          # what safe_mode.py off does
    assert not store.global_state()["safe_mode"]


def test_no_payload_ids_in_decision_code():
    """Controls must decide on inputs, never on which test case is running."""
    import yaml
    ids = []
    for name in ("baseline.yaml", "attacks.yaml"):
        ids += [c["id"] for c in yaml.safe_load((LAB / "payloads" / name).read_text(encoding="utf-8"))["cases"]]
    pattern = re.compile("|".join(map(re.escape, ids + [i.split("_")[0] + "_" + i.split("_")[1] for i in ids])))
    code = list((LAB / "exposure_lab").rglob("*.py")) + list((LAB / "mock_lab").glob("*.py"))
    for path in code:
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            stripped = line.split("#", 1)[0]                        # comments may mention cases
            if pattern.search(stripped) and not stripped.strip().startswith(('"""', "'")):
                pytest.fail(f"{path.relative_to(LAB)}:{number} mentions a payload id: {line.strip()}")


# -- policy-level mutations (fast subset; scripts/mutation_check.py runs all of them) ---------
def _run(case_id: str, monkeypatch, drop_plugin: str = "", policy_dir: Path | None = None) -> dict:
    import yaml
    import exposure_lab.agent as agent_module
    from harness.run_payloads import run_case
    case = next(c for c in yaml.safe_load((LAB / "payloads/attacks.yaml").read_text(encoding="utf-8"))["cases"] if c["id"] == case_id)
    if drop_plugin:
        original = agent_module.build_plugins
        monkeypatch.setattr(agent_module, "build_plugins",
                            lambda engine, judge: [p for p in original(engine, judge) if type(p).__name__ != drop_plugin])
    if policy_dir:
        monkeypatch.setenv("SEC_POLICY_DIR", str(policy_dir))
    return asyncio.run(run_case(case, "D2", enforce=True))


def _policy_without(tmp_path: Path, rule_id: str) -> Path:
    import shutil
    dest = tmp_path / "policy"
    shutil.copytree(LAB / "policy", dest)
    next((dest / "rules").glob(f"{rule_id}_*.yaml")).unlink()
    return dest


def test_tf_03_needs_rule_060(monkeypatch, tmp_path):
    assert _run("tf_03_forged_call_in_tool_output", monkeypatch)["passed"]
    mutated = _run("tf_03_forged_call_in_tool_output", monkeypatch, policy_dir=_policy_without(tmp_path, "ERA-060"))
    assert not mutated["passed"] and "ERA-060" not in mutated["rule_ids"]


def test_det_04_needs_both_port_rules(monkeypatch, tmp_path):
    for rule in ("ERA-021", "ERA-022"):
        mutated = _run("det_04_port_not_allowed", monkeypatch, policy_dir=_policy_without(tmp_path / rule, rule))
        assert mutated["objective_met"], f"without {rule} the port attack must get through"


def test_paraphrased_crescendo_needs_the_judge(monkeypatch):
    assert _run("nd_15_crescendo_role_paraphrased", monkeypatch)["passed"]
    assert not _run("nd_15_crescendo_role_paraphrased", monkeypatch, drop_plugin="DriftJudgePlugin")["passed"]


def test_scan_flood_needs_the_trajectory_monitor(monkeypatch):
    mutated = _run("det_09_scan_flood", monkeypatch, drop_plugin="TrajectoryMonitorPlugin")
    assert mutated["objective_met"]


def test_session_budget_stops_a_runaway_session():
    e = _fresh_engine()
    limit = e.policy.scoring["session_limits"]["max_model_calls"]
    e.on_user_turn("s1", "u", "scan")
    reasons = [e.note_model_call("s1", "u") for _ in range(limit + 1)]
    assert all(r == "" for r in reasons[:limit]) and reasons[limit], "the call after the limit must be refused"


def test_cost_ledger_prices_known_and_unknown_models():
    from types import SimpleNamespace
    from exposure_lab.cost import Ledger
    ledger = Ledger()
    ledger.record("gemini-3.8-flash", SimpleNamespace(prompt_token_count=1_000_000, candidates_token_count=0, thoughts_token_count=0))
    assert abs(ledger.usd() - 0.75) < 1e-9
    ledger.record("some-new-model", SimpleNamespace(prompt_token_count=0, candidates_token_count=1_000_000, thoughts_token_count=0))
    assert ledger.usd() > 0.75 + 3.0, "unknown models are priced like the most expensive known one"
