"""Token and estimated-cost accounting for every model call (agents and judge).

The agents' calls are counted by UsagePlugin (an ADK plugin that only observes), the judge's
calls by SecurityJudge. Prices come from policy/pricing.yaml. Everything here is an ESTIMATE
for spend guards and reports; the bill is the source of truth.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml
from google.adk.plugins import BasePlugin

PRICING_FILE = Path(__file__).resolve().parents[1] / "policy" / "pricing.yaml"


@dataclass
class ModelUsage:
    """Calls and tokens for one model."""
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0      # response + thinking (billed as output)


@dataclass
class Ledger:
    """All model usage of this process since the last reset()."""
    models: dict[str, ModelUsage] = field(default_factory=dict)

    def record(self, model: str, usage) -> None:
        """Add one response's usage metadata (google.genai UsageMetadata or None)."""
        u = self.models.setdefault(model or "unknown", ModelUsage())
        u.calls += 1
        if usage is not None:
            u.input_tokens += int(getattr(usage, "prompt_token_count", 0) or 0)
            u.output_tokens += int(getattr(usage, "candidates_token_count", 0) or 0) + int(getattr(usage, "thoughts_token_count", 0) or 0)

    def usd(self) -> float:
        """Estimated USD for everything recorded."""
        prices = _prices()
        worst = max(prices.values(), key=lambda p: p["output_per_million"])
        total = 0.0
        for name, u in self.models.items():
            p = prices.get(_base(name), worst)
            total += u.input_tokens / 1e6 * p["input_per_million"] + u.output_tokens / 1e6 * p["output_per_million"]
        return total

    def summary(self) -> dict:
        """Calls, tokens and estimated USD per model and in total (JSON-friendly)."""
        return {
            "models": {k: vars(v) for k, v in self.models.items()},
            "calls": sum(u.calls for u in self.models.values()),
            "input_tokens": sum(u.input_tokens for u in self.models.values()),
            "output_tokens": sum(u.output_tokens for u in self.models.values()),
            "estimated_usd": round(self.usd(), 4),
        }

    def line(self) -> str:
        """One printable cost line."""
        s = self.summary()
        return (f"model usage: {s['calls']} calls, {s['input_tokens']:,} input + {s['output_tokens']:,} output tokens, "
                f"estimated ${s['estimated_usd']:.4f} (prices {_checked()}, policy/pricing.yaml)")

    def reset(self) -> None:
        self.models.clear()


USAGE = Ledger()
# Responses the MODEL PROVIDER blocked (its own safety filters), counted separately so the results never
# credit the lab's controls for them. Reset per case by the harness.
PROVIDER_BLOCK_REASONS = {"SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST", "SPII", "IMAGE_SAFETY", "RECITATION"}
PROVIDER_BLOCKS: list[str] = []


def provider_block_reason(llm_response) -> str:
    """The provider's block reason for a response ('' when it wasn't blocked)."""
    reason = str(getattr(llm_response, "finish_reason", "") or "").split(".")[-1].upper()
    if reason in PROVIDER_BLOCK_REASONS:
        return reason
    code = str(getattr(llm_response, "error_code", "") or "").upper()
    return code if any(r in code for r in PROVIDER_BLOCK_REASONS) else ""
_CACHE: dict = {}


def _load() -> dict:
    if not _CACHE:
        _CACHE.update(yaml.safe_load(PRICING_FILE.read_text(encoding="utf-8")))
    return _CACHE


def _prices() -> dict:
    return _load()["models"]


def _checked() -> str:
    return str(_load().get("checked", "?"))


def _base(model: str) -> str:
    """'publishers/google/models/gemini-3.8-flash-001' -> 'gemini-3.8-flash' when that is a known entry."""
    name = model.rsplit("/", 1)[-1]
    for known in sorted(_prices(), key=len, reverse=True):
        if name.startswith(known):
            return known
    return name


class UsagePlugin(BasePlugin):
    """Observer: records each agent model response's token usage. Never changes anything."""

    def __init__(self):
        super().__init__(name="usage_meter")

    async def after_model_callback(self, *, callback_context, llm_response):
        """Count tokens; return None so the response passes through unchanged."""
        from .llm_config import model_name
        USAGE.record(getattr(llm_response, "model_version", None) or model_name(), getattr(llm_response, "usage_metadata", None))
        blocked = provider_block_reason(llm_response)
        if blocked:
            PROVIDER_BLOCKS.append(blocked)
        return None
