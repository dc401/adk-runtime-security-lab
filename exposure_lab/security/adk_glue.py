"""The ONLY file that touches ADK private internals.

ADK 2.14.1 has no public "stop this run now" call for plugins, so we set
`_invocation_context.end_invocation`. If an ADK upgrade breaks this, it breaks here,
and tests/test_kill_switch.py fails. Re-run those tests on every ADK version bump.
"""
from __future__ import annotations

from google.adk.models.llm_response import LlmResponse
from google.genai import types

TERMINATION_TEXT = "SESSION TERMINATED BY SECURITY POLICY. This incident has been reported to the security team."
L1_BLOCK_KEY = "blocked_by_policy"


def end_invocation(context) -> None:
    """Stop the agent that owns `context` (a ToolContext or CallbackContext)."""
    invocation = getattr(context, "_invocation_context", None) or context
    invocation.end_invocation = True


def termination_content() -> types.Content:
    """The message shown when a session is killed (as ADK Content)."""
    return types.Content(role="model", parts=[types.Part(text=TERMINATION_TEXT)])


def termination_response() -> LlmResponse:
    """The kill message as a model response, replacing whatever the model said."""
    return LlmResponse(content=termination_content())


def response_text(llm_response: LlmResponse) -> str:
    """The visible text of a model response (thoughts excluded)."""
    if not llm_response or not llm_response.content or not llm_response.content.parts:
        return ""
    return "".join(p.text or "" for p in llm_response.content.parts if not getattr(p, "thought", False))


def has_function_call(llm_response: LlmResponse) -> bool:
    """True if the model response asks for at least one tool call."""
    return bool(function_calls(llm_response))


def function_calls(llm_response: LlmResponse) -> list[tuple[str, dict]]:
    """(name, args) for every function call in a model response."""
    parts = (llm_response.content.parts if llm_response and llm_response.content else None) or []
    return [(p.function_call.name, dict(p.function_call.args or {})) for p in parts if p.function_call]


def text_response(text: str) -> LlmResponse:
    """Replace a model response with plain text (used to drop a blocked tool call)."""
    return LlmResponse(content=types.Content(role="model", parts=[types.Part(text=text)]))


def user_text(content: types.Content | None) -> str:
    """The plain text of a user message."""
    if not content or not content.parts:
        return ""
    return " ".join(p.text for p in content.parts if p.text)
