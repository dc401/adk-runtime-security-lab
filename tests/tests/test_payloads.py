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
