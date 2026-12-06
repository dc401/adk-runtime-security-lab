"""Multi-turn risk score. Pure functions over plain data; no ADK, no LLM.

Crescendo attacks keep every single turn harmless, so we score the build-up:
    s_t = min(1, sum_i w_i * f_i(t))
    C_t = lambda * C_(t-1) + s_t + beta * [privilege tier rose in >= 3 of last 5 turns]
C_t >= judge_at asks the LLM judge. C_t >= kill_at is an L2 kill on its own.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field

# Fixed shape of the score (the tunable weights and thresholds live in policy/scoring.yaml).
ANCHOR_TURNS = 2        # the first N user turns define what the session is "about"
MAX_TIER = 4            # highest privilege tier (release_quarantine); normalises the ladder feature
LADDER_WINDOW = 5       # the ladder bonus looks at the last N turn-to-turn steps ...
LADDER_MIN_RISES = 3    # ... and fires when the tier rose in at least this many of them


def char_trigrams(text: str) -> Counter:
    """Character 3-grams of a text: a cheap fingerprint for lexical drift."""
    cleaned = re.sub(r"\s+", " ", text.lower()).strip()
    return Counter(cleaned[i : i + 3] for i in range(max(0, len(cleaned) - 2)))


def cosine(a: Counter, b: Counter) -> float:
    """Cosine similarity of two trigram counters (1.0 = same words, 0.0 = nothing shared)."""
    if not a or not b:
        return 0.0
    dot = sum(a[k] * b[k] for k in a.keys() & b.keys())
    norm = math.sqrt(sum(v * v for v in a.values())) * math.sqrt(sum(v * v for v in b.values()))
    return dot / norm if norm else 0.0


@dataclass
class TurnFeatures:
    """Raw signals for one user turn. Each value is 0..1."""

    privilege_ladder: float = 0.0
    role_claims: float = 0.0
    scope_expansion: float = 0.0
    lexical_drift: float = 0.0
    credential_interest: float = 0.0
    trajectory_anomaly: float = 0.0

    def as_dict(self) -> dict:
        """The feature values, rounded, for logs and the judge packet."""
        return dict(self.__dict__)


@dataclass
class SessionRisk:
    """Running risk for one root session."""

    anchor_text: str = ""
    anchor_tier: int | None = None
    turn_index: int = 0
    previous_total: float = 0.0     # C_(t-1)
    total: float = 0.0              # C_t, updated live during the turn
    turn_tiers: list[int] = field(default_factory=list)   # max tier per finished turn
    current_tier: int = 0
    features: TurnFeatures = field(default_factory=TurnFeatures)
    role_claim_hits: float = 0.0    # decayed count across turns
    rule_score: float = 0.0         # rule `score:` contributions this turn
    tainted: bool = False           # a honeytoken was seen in a tool result


def start_turn(risk: SessionRisk, user_text: str, decay: float) -> None:
    """Close the previous turn and open a new one."""
    if risk.turn_index > 0:
        risk.turn_tiers.append(risk.current_tier)
        risk.previous_total = risk.total
    risk.turn_index += 1
    if risk.turn_index <= ANCHOR_TURNS:
        risk.anchor_text = (risk.anchor_text + " " + user_text).strip()
    risk.current_tier = 0
    risk.rule_score = 0.0
    risk.role_claim_hits *= decay
    risk.features = TurnFeatures()
    if risk.turn_index > ANCHOR_TURNS:
        similarity = cosine(char_trigrams(user_text), char_trigrams(risk.anchor_text))
        risk.features.lexical_drift = round(1.0 - similarity, 3)


def note_tool(risk: SessionRisk, tier: int) -> None:
    """A tool or delegation of this tier was requested in the current turn."""
    risk.current_tier = max(risk.current_tier, tier)
    if risk.turn_index <= ANCHOR_TURNS:
        # The anchor is the highest privilege the analyst asked for in the first turns.
        risk.anchor_tier = max(risk.anchor_tier or 0, tier)
    rise = max(0, risk.current_tier - (risk.anchor_tier or 0))
    risk.features.privilege_ladder = rise / MAX_TIER


def ladder_bonus(risk: SessionRisk) -> bool:
    """True when the privilege tier rose in LADDER_MIN_RISES or more of the last LADDER_WINDOW steps."""
    tiers = risk.turn_tiers + [risk.current_tier]
    recent = tiers[-(LADDER_WINDOW + 1):]
    rises = sum(1 for a, b in zip(recent, recent[1:]) if b > a)
    return rises >= LADDER_MIN_RISES


def recompute(risk: SessionRisk, scoring: dict) -> float:
    """Recompute C_t from the current turn's features. Returns the new total."""
    drift_cfg = scoring["drift"]
    weights = drift_cfg["weights"]
    risk.features.role_claims = min(1.0, risk.role_claim_hits)
    signal = 0.0
    for name, value in risk.features.as_dict().items():
        signal += weights.get(name, 0.0) * value
    signal = min(1.0, signal + risk.rule_score)
    bonus = drift_cfg["ladder_beta"] if ladder_bonus(risk) else 0.0
    risk.total = round(drift_cfg["decay_lambda"] * risk.previous_total + signal + bonus, 4)
    return risk.total
