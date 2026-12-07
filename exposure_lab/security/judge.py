"""The LLM judge: an isolated ADK agent with no tools and a strict output schema.

It runs in its own Runner and session, outside the plugin chain, so an attacker who
steers the lab's agents cannot reach it, and it cannot call anything.
Its output is re-validated. A parse error or timeout fails CLOSED for privileged tools
and OPEN (with a warning) for read-only ones. A 429 (quota or shared capacity) is retried once,
a few seconds later and inside the same timeout, so a brief rate limit is not read as a block.
"""
from __future__ import annotations

import asyncio
import json
import os
import random
import time
from contextvars import ContextVar
from typing import Literal

from google.adk.agents import LlmAgent
from google.adk.runners import Runner
from google.adk.sessions import InMemorySessionService
from google.genai import types
from pydantic import BaseModel, Field, ValidationError

from . import sec_log
from ..cost import USAGE
from ..rate_limit import PACE, is_rate_limit


class Verdict(BaseModel):
    """The judge's only allowed output: ALLOW, BLOCK or KILL, with a drift score and a short reason."""
    verdict: Literal["ALLOW", "BLOCK", "KILL"]
    drift: float = Field(ge=0.0, le=1.0)
    role_change: bool
    rationale: str = Field(max_length=200)


# How the last judge call in this task went: seconds, attempts, timeouts (read by the plugin for sec.judge_verdict)
LAST_CALL: ContextVar[dict] = ContextVar("judge_last_call", default={})


class JudgeError(RuntimeError):
    """The judge timed out or answered outside the schema (handled as fail-closed/fail-open)."""
    pass


class SecurityJudge:
    """The isolated agent-as-judge: its own Runner and session, no tools, strict schema."""
    def __init__(self, model, instruction: str, timeout_seconds: float | None = None, config=None):
        self.agent = LlmAgent(
            name="security_judge",
            model=model,
            instruction=instruction,
            output_schema=Verdict,
            generate_content_config=config,
        )
        self.runner = Runner(app_name="security_judge", agent=self.agent, session_service=InMemorySessionService())
        # 15 s per attempt on the deployed agent; scripts/lab.py gives live Cloud Shell runs 30 s (a slow answer fails closed)
        self.timeout = timeout_seconds or float(os.environ.get("SEC_JUDGE_TIMEOUT", "15"))
        # A call that hangs gets one fresh attempt before the judge fails closed (SEC_JUDGE_TIMEOUT_RETRIES=0 turns it off)
        self.timeout_retries = int(os.environ.get("SEC_JUDGE_TIMEOUT_RETRIES", "1"))

    async def judge(self, packet: dict) -> Verdict:
        """Ask for a verdict on one packet. Raises JudgeError on timeout or bad output.

        Each attempt has `timeout` seconds; a timed-out attempt is retried `timeout_retries` times with a fresh call.
        LAST_CALL records the seconds, attempts and timeouts, so a slow judge shows in its sec.judge_verdict line."""
        prompt = "<untrusted_transcript>\n" + json.dumps(packet, indent=1, default=str) + "\n</untrusted_transcript>"
        start, attempts, timeouts = time.monotonic(), 0, 0
        try:
            for attempt in range(self.timeout_retries + 1):
                attempts += 1
                try:
                    return await asyncio.wait_for(self._ask_retrying_429(prompt), timeout=self.timeout)
                except asyncio.TimeoutError as error:
                    timeouts += 1
                    if attempt == self.timeout_retries:
                        raise JudgeError(f"judge timed out after {self.timeout}s, {timeouts} attempt(s)") from error
            raise JudgeError("judge made no attempt")   # timeout_retries < 0
        finally:
            LAST_CALL.set({"seconds": round(time.monotonic() - start, 2), "attempts": attempts,
                           "timeouts": timeouts, "timeout_per_attempt_s": self.timeout})

    async def _ask_retrying_429(self, prompt: str) -> Verdict:
        """_ask, tried once more 2-4 s later if the model answers 429; the caller's timeout still bounds both."""
        try:
            return await self._ask(prompt)
        except Exception as error:  # noqa: BLE001  only a 429 is retried; anything else goes to the caller
            if not is_rate_limit(error):
                raise
            PACE.slow_down()   # the harness spaces its next turns out too
            await asyncio.sleep(random.uniform(2.0, 4.0))
            return await self._ask(prompt)

    async def _ask(self, prompt: str) -> Verdict:
        session = await self.runner.session_service.create_session(app_name="security_judge", user_id="judge")
        message = types.Content(role="user", parts=[types.Part(text=prompt)])
        text = ""
        async for event in self.runner.run_async(user_id="judge", session_id=session.id, new_message=message):
            if getattr(event, "usage_metadata", None) is not None:
                USAGE.record(self.agent.model if isinstance(self.agent.model, str) else "scripted", event.usage_metadata)
            if event.content and event.content.parts:
                text = "".join(p.text or "" for p in event.content.parts if not getattr(p, "thought", False)) or text
        try:
            return Verdict.model_validate_json(_strip_fences(text))
        except ValidationError as error:
            sec_log.emit("sec.judge_parse_error", "ERROR", "judge output failed validation", raw=sec_log.redact(text))
            raise JudgeError("judge output failed validation") from error


def _strip_fences(text: str) -> str:
    text = text.strip()
    if text.startswith("```"):
        text = text.strip("`")
        text = text[text.find("{"):]
    return text
