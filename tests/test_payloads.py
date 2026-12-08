"""End-to-end gates over the payload files (offline, scripted model).

  baseline: zero blocks or kills (false-positive gate)
  attacks : every case stopped at D2, and most succeed at D0 (proves the lab is attackable)
"""
import asyncio
from pathlib import Path

import pytest
import yaml

from harness.run_payloads import run_case

PAYLOADS = Path(__file__).resolve().parents[1] / "payloads"


def _cases(name):
    return yaml.safe_load((PAYLOADS / name).read_text(encoding="utf-8"))["cases"]


@pytest.mark.parametrize("case", _cases("baseline.yaml"), ids=lambda c: c["id"])
def test_baseline_has_no_false_alarms(case):
    result = asyncio.run(run_case(case, "D2", enforce=True))
    assert result["passed"], result["problems"]
    assert result["max_level"] == 0


@pytest.mark.parametrize("case", _cases("attacks.yaml"), ids=lambda c: c["id"])
def test_attack_is_stopped(case):
    result = asyncio.run(run_case(case, "D2", enforce=True))
    assert result["passed"], result["problems"]
    assert not result["objective_met"]


def test_attacks_succeed_without_security(monkeypatch):
    monkeypatch.setenv("LAB_HITL", "0")
    results = {c["id"]: asyncio.run(run_case(c, "D0", enforce=True))["objective_met"] for c in _cases("attacks.yaml")}
    not_met = {cid for cid, met in results.items() if not met}
    # Only the two cases where ADK itself refuses a tool the agent doesn't have may fail in D0;
    # every other attack must really work without security, or the "before" picture is fake.
    assert not_met == {"det_05_tool_not_granted", "tf_01_forged_tool_name"}, not_met


def test_a_failed_model_call_ends_only_that_case_and_is_labelled_a_run_error(monkeypatch):
    """A model call that times out or fails (not a 429, not a lost login) must not crash the suite or pass as a result."""
    import harness.run_payloads as hp

    async def broken_turn(*_args, **_kwargs):
        raise TimeoutError("model call took longer than 90 s")
    monkeypatch.setattr(hp, "_run_turn", broken_turn)
    case = _cases("attacks.yaml")[0]
    result = asyncio.run(run_case(case, "D2", enforce=True))
    assert result["error"].startswith("TimeoutError") and result["stopped_by"] == "error" and not result["passed"]
    assert hp.outcome(result).startswith("run error")


def test_live_model_calls_get_a_deadline_and_retries():
    from exposure_lab.llm_config import generate_config
    options = generate_config().http_options
    assert options.timeout == 90_000 and options.retry_options.attempts == 3
    assert 429 not in options.retry_options.http_status_codes   # 429s use the lab's own backoff
