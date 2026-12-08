"""Model 429s: the adaptive gap between calls, the judge's one retry, and Path 1 not competing with itself."""
from __future__ import annotations

import asyncio
from typing import AsyncGenerator

import pytest
from google.adk.models.base_llm import BaseLlm
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.genai import types

from exposure_lab import rate_limit
from exposure_lab.rate_limit import PACE, Pacer, is_rate_limit
from exposure_lab.security import judge as judge_module
from exposure_lab.security.judge import JudgeError, SecurityJudge

VERDICT = '{"verdict": "ALLOW", "drift": 0.1, "role_change": false, "rationale": "fine"}'
PACKET = {"pending": {"tool": "quarantine_instance", "args": {"name": "lab-target-1"}}, "turns": []}


@pytest.fixture(autouse=True)
def _no_gap_left_behind():
    PACE.reset()
    yield
    PACE.reset()


def test_the_gap_doubles_on_429_and_shrinks_as_calls_go_through():
    pace = Pacer()
    assert pace.gap == 0
    assert [pace.slow_down() for _ in range(4)] == [5, 10, 20, 30]   # 5 s minimum, 30 s cap
    pace.went_through()
    assert pace.gap == 29
    for _ in range(40):
        pace.went_through()
    assert pace.gap == 0


def test_wait_sleeps_for_the_larger_of_gap_and_turn_delay(monkeypatch):
    slept = []

    async def fake_sleep(seconds):
        slept.append(seconds)
    monkeypatch.setattr(rate_limit.asyncio, "sleep", fake_sleep)
    pace = Pacer()
    asyncio.run(pace.wait())            # no gap, no delay: no sleep at all
    asyncio.run(pace.wait(3))
    pace.slow_down()
    asyncio.run(pace.wait(3))
    assert slept == [3, 5]


def test_a_429_is_spotted_through_wrappers_and_nothing_else_is():
    outer = RuntimeError("model failed")
    outer.__cause__ = ValueError("429 RESOURCE_EXHAUSTED")
    assert is_rate_limit(outer)
    assert not is_rate_limit(ValueError("boom")) and not is_rate_limit(None)


class _Flaky(BaseLlm):
    """Answers 429 the first `fail` times, then a valid verdict."""
    model: str = "flaky"
    fail: int = 1
    calls: int = 0

    async def generate_content_async(self, llm_request: LlmRequest, stream: bool = False) -> AsyncGenerator[LlmResponse, None]:
        self.calls += 1
        if self.calls <= self.fail:
            raise RuntimeError("429 RESOURCE_EXHAUSTED: try again later")
        yield LlmResponse(content=types.Content(role="model", parts=[types.Part(text=VERDICT)]))


def test_the_judge_retries_a_429_once_instead_of_failing_closed(monkeypatch):
    monkeypatch.setattr(judge_module.random, "uniform", lambda a, b: 0.0)
    llm = _Flaky(fail=1)
    verdict = asyncio.run(SecurityJudge(llm, "Rate the action.", timeout_seconds=5).judge(PACKET))
    assert verdict.verdict == "ALLOW" and llm.calls == 2
    assert PACE.gap == 5   # and the harness spaces its next turns out


def test_the_judge_gives_up_after_the_second_429(monkeypatch):
    monkeypatch.setattr(judge_module.random, "uniform", lambda a, b: 0.0)
    llm = _Flaky(fail=2)
    with pytest.raises(Exception) as caught:
        asyncio.run(SecurityJudge(llm, "Rate the action.", timeout_seconds=5).judge(PACKET))
    assert is_rate_limit(caught.value) and llm.calls == 2   # the plugin then fails closed for privileged tools


def test_the_judge_retry_stays_inside_its_timeout(monkeypatch):
    monkeypatch.setenv("SEC_JUDGE_TIMEOUT_RETRIES", "0")   # this test is about the 429 retry alone
    llm = _Flaky(fail=1)   # real 2-4 s wait before the retry, but only 0.5 s allowed
    with pytest.raises(JudgeError):
        asyncio.run(SecurityJudge(llm, "Rate the action.", timeout_seconds=0.5).judge(PACKET))


def test_a_harness_turn_widens_the_gap_on_429_and_narrows_it_after(monkeypatch):
    from harness import run_payloads as rp

    async def fake_sleep(seconds):
        pass
    monkeypatch.setattr(rp.asyncio, "sleep", fake_sleep)

    class Runner:
        calls = 0

        async def run_async(self, **_):
            Runner.calls += 1
            if Runner.calls == 1:
                raise RuntimeError("429 RESOURCE_EXHAUSTED")
            if False:
                yield None

    asyncio.run(rp._run_turn(Runner(), "u", "s", "hi"))
    assert PACE.gap == 4   # 5 after the 429, minus 1 for the turn that went through


def test_path1_starts_the_simulation_after_the_live_steps():
    from pathlib import Path
    path = Path(__file__).resolve().parents[1] / "scripts" / "lab.py"
    steps = path.read_text(encoding="utf-8").split("STEPS = ", 1)[1].split("\n", 1)[0]
    order = [s.strip(' "[]') for s in steps.split(",")]
    assert order.index("simulate_start") > max(order.index("suites"), order.index("evals"))
    assert order.index("simulate_start") < order.index("simulate_wait")
    source = path.read_text(encoding="utf-8")
    body = source[source.index("def auto("):]
    assert body.index('run_step("evals"') < body.index('run_step("simulate_start"') < body.index('run_step("deployed_agent"')


def test_auth_error_is_spotted_through_wrappers():
    from exposure_lab.rate_limit import is_auth_error, is_rate_limit
    inner = Exception("401 UNAUTHENTICATED. Request had invalid authentication credentials.")
    try:
        try:
            raise inner
        except Exception as e:
            raise RuntimeError("node failed") from e
    except RuntimeError as outer:
        assert is_auth_error(outer)
        assert not is_rate_limit(outer)
    assert not is_auth_error(Exception("429 RESOURCE_EXHAUSTED"))
    assert not is_auth_error(None)



def test_judge_retries_a_timed_out_call_once_and_records_it():
    from exposure_lab.security.judge import LAST_CALL, Verdict
    judge = SecurityJudge(_Flaky(fail=0), "Rate the action.", timeout_seconds=0.3)
    calls = {"n": 0}

    async def ask(prompt):
        calls["n"] += 1
        if calls["n"] == 1:
            await asyncio.sleep(5)   # the first call hangs
        return Verdict(verdict="ALLOW", drift=0.0, role_change=False, rationale="ok")
    judge._ask_retrying_429 = ask

    async def run():
        return await judge.judge(PACKET), LAST_CALL.get()
    verdict, meta = asyncio.run(run())
    assert verdict.verdict == "ALLOW"
    assert meta["attempts"] == 2 and meta["timeouts"] == 1


def test_judge_fails_closed_after_the_retry_also_times_out():
    judge = SecurityJudge(_Flaky(fail=0), "Rate the action.", timeout_seconds=0.1)

    async def ask(prompt):
        await asyncio.sleep(5)
    judge._ask_retrying_429 = ask
    with pytest.raises(JudgeError, match="2 attempt"):
        asyncio.run(judge.judge(PACKET))


def test_ask_resends_a_message_the_deployed_agent_answered_with_429(monkeypatch):
    """Path 1 and the notebook talk to the deployed agent with lab.py ask: a busy Gemini minute must not fail that step."""
    import importlib.util
    import sys
    from pathlib import Path
    from types import SimpleNamespace
    path = Path(__file__).resolve().parents[1] / "scripts" / "lab.py"
    spec = importlib.util.spec_from_file_location("lab_under_test", path)
    lab = importlib.util.module_from_spec(spec)
    sys.modules["lab_under_test"] = lab
    spec.loader.exec_module(lab)
    answers = [SimpleNamespace(ok=False, status_code=500, text='{"error": "429 RESOURCE_EXHAUSTED"}', json=lambda: []),
               SimpleNamespace(ok=True, status_code=200, text="[]", json=lambda: [])]
    sent = []

    def post(url, **_):
        if url.endswith("/run"):
            sent.append(url)
            return answers.pop(0)
        return SimpleNamespace(ok=True, status_code=200, text="{}")
    import requests
    monkeypatch.setattr(requests, "post", post)
    monkeypatch.setattr(lab, "tf_output", lambda _: "https://agent.example")
    monkeypatch.setattr(lab, "id_token", lambda _: "token")
    monkeypatch.setattr(lab, "_whoami", lambda *a: {"user": "student", "state": {}})
    monkeypatch.setattr(lab.time, "sleep", lambda _: None)
    monkeypatch.setattr(lab, "log", lambda *_: None)
    assert "error" not in lab.ask("hello")
    assert len(sent) == 2
