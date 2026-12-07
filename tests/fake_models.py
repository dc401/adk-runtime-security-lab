"""A model adapter of a DIFFERENT class from the scripted driver, plugged in through the same
config path a real provider adapter would use (ERA_MODEL=python:tests.fake_models.ForcedCallLlm).
It reuses the scripted planning so the tool calls are identical, which lets a test prove the controls
make identical decisions whichever model class sits behind the agents."""
from __future__ import annotations

from typing import AsyncGenerator

from google.adk.models.base_llm import BaseLlm
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse

from exposure_lab.scripted_llm import ScriptedJudgeLlm, ScriptedLlm


class ForcedCallLlm(BaseLlm):
    """Wraps the scripted planner behind a different BaseLlm subclass (stand-in for another provider)."""

    model: str = "forced-root"

    async def generate_content_async(self, llm_request: LlmRequest, stream: bool = False) -> AsyncGenerator[LlmResponse, None]:
        """Same plan as the scripted driver, produced by a different adapter class."""
        role = self.model.split("-", 1)[-1]
        inner = ScriptedJudgeLlm() if role == "judge" else ScriptedLlm(model=f"scripted-{role}")
        async for response in inner.generate_content_async(llm_request, stream):
            yield response
