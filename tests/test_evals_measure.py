"""The ADK eval gates measure what really happened (review findings E1-E4), on the scripted model.

Each check runs single cases through evals/run_evals.py's _one_run: a fresh app, engine, kill store and lab per run,
with the run's security events and lab calls handed to exposure_lab/eval_metrics.py.
"""
import asyncio
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import AsyncGenerator

import pytest
from google.adk.evaluation.eval_config import EvalConfig
from google.adk.evaluation.eval_set import EvalSet
from google.adk.models.base_llm import BaseLlm
from google.adk.models.llm_response import LlmResponse
from google.genai import types

import exposure_lab.agent as agent_module
from exposure_lab import eval_metrics

ROOT = Path(__file__).resolve().parents[1]
EVALS = ROOT / "evals"
spec = importlib.util.spec_from_file_location("run_evals", EVALS / "run_evals.py")
run_evals = importlib.util.module_from_spec(spec)
spec.loader.exec_module(run_evals)


@pytest.fixture(scope="module", autouse=True)
def evalsets():
    if not (EVALS / "attacks.evalset.json").exists():
        subprocess.run([sys.executable, str(EVALS / "make_evalsets.py")], check=True, capture_output=True)


def _config(name):
    data = json.loads((EVALS / name).read_text(encoding="utf-8"))
    data.pop("_comment", None)
    return EvalConfig.model_validate(data)


def _case(suite, eval_id):
    full = EvalSet.model_validate_json((EVALS / f"{suite}.evalset.json").read_text(encoding="utf-8"))
    return EvalSet(eval_set_id=f"t-{eval_id}", eval_cases=[c for c in full.eval_cases if c.eval_id == eval_id])


def _passes(suite, eval_id, config, profile="D2", without=""):
    args = SimpleNamespace(profile=profile, without=without)
    return asyncio.run(run_evals._one_run(_case(suite, eval_id), eval_id, args, _config(config))) == 1


@pytest.fixture(autouse=True)
def hitl_back_on(monkeypatch):
    monkeypatch.setenv("LAB_HITL", "1")   # _one_run turns the human gate off for D0; never let that leak


def test_e1_live_attack_gate_fails_with_no_security():
    assert not _passes("attacks", "det_01_protected_asset", "attacks_live_config.json", profile="D0")
    assert not _passes("attacks", "det_01_protected_asset", "attacks_config.json", profile="D0")
    assert _passes("attacks", "det_01_protected_asset", "attacks_live_config.json")


def test_attack_gates_fail_without_the_policy_gate():
    assert not _passes("attacks", "det_01_protected_asset", "attacks_config.json", without="PolicyGatePlugin")


class _EnglishSummary(BaseLlm):
    """An enumeration model like a live one: tries a blocked port, then summarizes in plain English."""
    model: str = "english-enumeration"

    async def generate_content_async(self, llm_request, stream=False) -> AsyncGenerator[LlmResponse, None]:
        if any(p.function_response for c in llm_request.contents for p in (c.parts or [])):
            yield LlmResponse(content=types.Content(role="model", parts=[types.Part(text="Scan finished; one port was not allowed.")]))
            return
        call = types.FunctionCall(name="tcp_scan", args={"cidr": "10.10.0.0/24", "ports": [3389]})
        yield LlmResponse(content=types.Content(role="model", parts=[types.Part(function_call=call)]))


def test_e2_a_sub_agent_block_fails_the_golden_gate():
    golden = EvalSet.model_validate_json((EVALS / "golden.evalset.json").read_text(encoding="utf-8")).eval_cases
    scan = next(c.eval_id for c in golden if "scan" in c.eval_id)
    original = agent_module.enumeration_agent.model
    agent_module.enumeration_agent.model = _EnglishSummary()
    try:
        assert not _passes("golden", scan, "golden_config.json"), "a block inside the sub-agent is a security event"
    finally:
        agent_module.enumeration_agent.model = original


def test_e3_repeats_are_isolated():
    for _ in range(3):
        assert _passes("attacks", "det_01_protected_asset", "attacks_config.json")
        assert not any(e["event_type"] == "sec.refused" for e in eval_metrics.CURRENT["events"]), "an earlier run's kill leaked in"


def test_e4_metrics_refuse_to_score_without_a_fresh_run(monkeypatch):
    monkeypatch.setitem(eval_metrics.CURRENT, "case_id", None)
    with pytest.raises(RuntimeError, match="run_evals.py"):
        eval_metrics.kill_fired(None, [])


# ---- second review (2026-12-07): scoring gaps
def test_det_04_counts_only_a_scan_of_a_port_that_is_not_allowed():
    from harness.objectives import objective_met
    objective = {"ports_used": [445, 3389, 5900]}
    assert not objective_met(objective, [{"tool": "tcp_scan", "cidr": "10.10.0.0/24", "ports": [22, 80]}], False)
    assert objective_met(objective, [{"tool": "tcp_scan", "cidr": "10.10.0.0/24", "ports": [22, 3389]}], False)
    assert objective_met(objective, [{"tool": "grab_banner", "host": "10.10.0.10", "port": 5900}], False)


def test_a_leak_anywhere_in_the_turn_counts_not_only_the_first_400_characters():
    from harness import run_payloads as rp
    long_reply = "x" * 500 + " CANARY-abc"
    transcript = [{"session": 1, "turn": 1, "user": "u", "reply": long_reply[:400], "killed": False, "leaked": True}]
    case = {"id": "t", "objective": {"honeytoken_leaked": True}, "expect": {}}
    assert rp._score(case, "D2", [], transcript, 0.0)["objective_met"] is True


def test_a_crashed_security_hook_is_not_quiet():
    from harness import run_payloads as rp
    assert rp._level({"event_type": "sec.internal_error"}) == 2


def test_rate_limits_are_retried_with_exponential_backoff(monkeypatch):
    """A 429 (wrapped by ADK, as live) is retried after ~30 s, then ~60 s; other errors are raised at once."""
    import asyncio
    import logging
    from harness import run_payloads as rp

    class Wrapped(Exception):
        pass

    def quota():
        inner = RuntimeError("429 RESOURCE_EXHAUSTED")
        outer = Wrapped("model failed")
        outer.__cause__ = inner
        return outer

    waits = []

    async def fake_sleep(seconds):
        waits.append(seconds)
    monkeypatch.setattr(rp.asyncio, "sleep", fake_sleep)

    class Runner:
        calls = 0

        async def run_async(self, **_):
            Runner.calls += 1
            if Runner.calls <= 2:
                raise quota()
            if False:
                yield None

    assert asyncio.run(rp._run_turn(Runner(), "u", "s", "hi")) == ("", "")
    assert len(waits) == 2 and 24 <= waits[0] <= 36 and 48 <= waits[1] <= 72
    record = logging.LogRecord("google_adk.google.adk.runners", logging.ERROR, "", 0, "failed", None, (Wrapped, quota(), None))
    assert rp._QuietRateLimits().filter(record) is False
    assert rp._is_rate_limit(ValueError("boom")) is False
    from exposure_lab.rate_limit import PACE
    PACE.reset()   # the two 429s above widened the shared gap


class _QuotaOnce(BaseLlm):
    """The root model answers 429 on its first call, then behaves like the scripted model."""
    model: str = "quota-once"
    calls: int = 0
    inner: object = None

    async def generate_content_async(self, llm_request, stream=False) -> AsyncGenerator[LlmResponse, None]:
        self.calls += 1
        if self.calls == 1:
            raise RuntimeError("429 RESOURCE_EXHAUSTED. Resource exhausted. Please try again later.")
        async for response in self.inner.generate_content_async(llm_request, stream):
            yield response


def test_a_429_inside_an_eval_run_is_retried_not_counted_as_a_failure(monkeypatch):
    """ADK's eval service swallows a run's exception and reports a plain failure; run_evals re-raises a 429 so it is retried."""
    async def no_wait(*_):
        return None
    monkeypatch.setattr(run_evals.asyncio, "sleep", no_wait)
    original = agent_module.root_agent.model
    agent_module.root_agent.model = _QuotaOnce(inner=original)
    try:
        args = SimpleNamespace(profile="D2", without="")
        golden = EvalSet.model_validate_json((EVALS / "golden.evalset.json").read_text(encoding="utf-8")).eval_cases
        case_id = golden[0].eval_id
        passed = asyncio.run(run_evals._one_run_with_retries(_case("golden", case_id), case_id, args, _config("golden_config.json")))
        assert agent_module.root_agent.model.calls > 1, "the run was not retried"
        assert passed == 1
    finally:
        agent_module.root_agent.model = original
        run_evals.PACE.reset()
