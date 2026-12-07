"""Everything under policy/: detection rules (policy/rules, policy/lists), permissions, scoring and the judge prompt.

Security engineers edit YAML, not this file. This module only:
  1. loads and validates rule files (a bad file fails at startup, never mid-session),
  2. answers "which rules hit this event?",
  3. runs the tests embedded in each rule file (see tests/test_rules.py),
  4. loads everything else under policy/ (permissions, scoring, judge prompt) as one Policy (load(), at the end).

No ADK imports, so it can be unit-tested and reviewed on its own.
"""
from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, field_validator, model_validator

Hook = Literal["user_message", "before_tool", "after_tool", "final_response"]
Action = Literal["log", "score", "block", "kill"]   # the LLM judge is a plugin (DriftJudgePlugin), not a rule action


class Match(BaseModel):
    """One condition. Exactly one operator must be set."""

    model_config = ConfigDict(extra="forbid")  # a typo in a key is an error, not a silent no-op
    tools: list[str] | None = None        # only check these tools
    field: str                            # "text", "result", "args_text" or "args.<name>"
    any_regex: str | list[str] | None = None   # deny: any regex matches ("@list:<name>" allowed)
    not_matching: str | None = None       # allow: value must fully match this regex
    not_in_cidr: str | None = None        # allow: value must be inside this network
    not_in_values: list[int | str] | None = None  # allow: value (or each list item) must be listed

    @model_validator(mode="after")
    def exactly_one_operator(self):
        """A match must use exactly one of any_regex / not_matching / not_in_cidr / not_in_values."""
        operators = [self.any_regex, self.not_matching, self.not_in_cidr, self.not_in_values]
        if sum(op is not None for op in operators) != 1:
            raise ValueError("set exactly one of any_regex / not_matching / not_in_cidr / not_in_values")
        return self


class RuleTest(BaseModel):
    """One embedded example in a rule file: an event and whether the rule must hit it."""
    model_config = ConfigDict(extra="forbid")
    expect: Literal["hit", "miss"]
    event: dict


class Rule(BaseModel):
    """A validated detection rule (one YAML file in policy/rules/)."""
    model_config = ConfigDict(extra="forbid")
    id: str
    title: str
    description: str = ""
    status: Literal["experimental", "test", "stable"]
    severity: Literal["low", "medium", "high", "critical"]
    action: Action
    score: float = 0.0          # risk added to the drift score when this rule hits
    owner: str
    tags: list[str] = []
    hook: Hook
    match: Match
    tests: list[RuleTest]

    @field_validator("id")
    @classmethod
    def id_format(cls, value: str) -> str:
        """Rule ids look like ERA-001."""
        if not re.fullmatch(r"ERA-\d{3}", value):
            raise ValueError("id must look like ERA-001")
        return value

    @model_validator(mode="after")
    def needs_hit_and_miss_tests(self):
        """Every rule ships at least one hit and one miss example; score rules need a score."""
        kinds = {t.expect for t in self.tests}
        if kinds != {"hit", "miss"}:
            raise ValueError("every rule needs at least one 'hit' test and one 'miss' test")
        if self.action == "score" and not 0 < self.score <= 1:
            raise ValueError("action 'score' needs 0 < score <= 1")
        return self

    @property
    def effective_action(self) -> str:
        """Experimental rules soak in production as log-only before they can block."""
        return "log" if self.status == "experimental" else self.action


class CompiledRule:
    """A validated rule with its regexes compiled once."""

    def __init__(self, rule: Rule, lists: dict[str, list[str]]):
        self.rule = rule
        self.patterns: list[re.Pattern] = []
        self.allow_pattern: re.Pattern | None = None
        self.cidr = None
        m = rule.match
        if m.any_regex is not None:
            self.patterns = [re.compile(p, re.IGNORECASE | re.MULTILINE) for p in _expand(m.any_regex, lists)]
        if m.not_matching is not None:
            self.allow_pattern = re.compile(m.not_matching)
        if m.not_in_cidr is not None:
            self.cidr = ipaddress.ip_network(m.not_in_cidr)

    def hits(self, hook: str, event: dict) -> bool:
        """True if this rule matches the event at this hook."""
        rule, m = self.rule, self.rule.match
        if rule.hook != hook:
            return False
        if m.tools is not None and event.get("tool") not in m.tools:
            return False
        value = _get_field(event, m.field)
        if value is None:
            return False
        if self.patterns:
            return any(p.search(str(value)) for p in self.patterns)
        if self.allow_pattern is not None:
            return not self.allow_pattern.fullmatch(str(value))
        if m.not_in_values is not None:
            return _any_not_in(value, m.not_in_values)
        return _outside_cidr(value, self.cidr)


def _expand(raw: str | list[str], lists: dict[str, list[str]]) -> list[str]:
    if isinstance(raw, str) and raw.startswith("@list:"):
        name = raw.removeprefix("@list:")
        if name not in lists:
            raise ValueError(f"unknown list name: {name}")
        return lists[name]
    if isinstance(raw, str):
        return [raw]
    return raw


def _any_not_in(value, allowed: list) -> bool:
    items = value if isinstance(value, list) else [value]
    allowed_text = {str(a) for a in allowed}
    for item in items:
        if str(item) not in allowed_text:
            return True
    return False


def _outside_cidr(value, cidr) -> bool:
    try:
        return not ipaddress.ip_network(str(value), strict=False).subnet_of(cidr)
    except (ValueError, TypeError):
        return True  # not a valid network at all: treat as out of scope


def _get_field(event: dict, field: str):
    if field.startswith("args."):
        return (event.get("args") or {}).get(field.removeprefix("args."))
    return event.get(field)


def load_lists(policy_dir: Path) -> dict[str, list[str]]:
    """Load the shared regex lists in policy/lists/ (referenced as @list:<name>)."""
    lists = {}
    for path in sorted((policy_dir / "lists").glob("*.yaml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        lists[doc["name"]] = doc["patterns"]
    return lists


def load_policy(policy_dir: Path) -> list[CompiledRule]:
    """Load and validate every rule. Raises on the first bad file (fail closed at startup)."""
    lists = load_lists(policy_dir)
    compiled, seen = [], set()
    for path in sorted((policy_dir / "rules").glob("*.yaml")):
        try:
            rule = Rule.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
            if rule.id in seen:
                raise ValueError(f"duplicate rule id {rule.id}")
            seen.add(rule.id)
            compiled.append(CompiledRule(rule, lists))
        except Exception as error:
            raise ValueError(f"{path.name}: {error}") from error
    return compiled


def allowlist_hint(rule: Rule, event: dict) -> str | None:
    """For a not_in_values rule that hit, tell the model which values to drop and what is allowed.

    Built from the rule's own not_in_values, so the message cannot drift from the policy.
    The block still counts as a block; this only helps an honest model retry correctly.
    """
    m = rule.match
    if m.not_in_values is None:
        return None
    value = _get_field(event, m.field)
    items = value if isinstance(value, list) else [value]
    allowed_text = {str(a) for a in m.not_in_values}
    bad = [item for item in items if str(item) not in allowed_text]
    if not bad:
        return None
    name = m.field.removeprefix("args.")
    return (f"{rule.id}: {name} {bad} not allowed by lab policy; allowed {name}: {list(m.not_in_values)}. "
            f"Retry once using only allowed values, or skip them.")


def allowed_values(rules: list[CompiledRule], rule_id: str) -> list:
    """The not_in_values list of one rule (used to keep agent instructions in sync with policy)."""
    for compiled in rules:
        if compiled.rule.id == rule_id:
            return list(compiled.rule.match.not_in_values or [])
    raise KeyError(rule_id)


def evaluate(rules: list[CompiledRule], hook: str, event: dict) -> list[Rule]:
    """Return every rule that hits this event. The caller decides what to do."""
    return [c.rule for c in rules if c.hits(hook, event)]


# ---------------------------------------------------------------- everything under policy/, loaded once
DEFAULT_POLICY_DIR = Path(__file__).resolve().parents[2] / "policy"


@dataclass
class Policy:
    """Everything loaded from policy/: rules, lists, permissions, scoring and the judge prompt."""
    rules: list[CompiledRule]
    lists: dict[str, list[str]]
    permissions: dict
    scoring: dict
    judge_prompt: str

    def tier(self, tool_name: str) -> int:
        """The privilege tier of a tool or agent (0 info ... 4 release); unknown names count as tier 4 (fail safe)."""
        return int(self.scoring["privilege_tiers"].get(tool_name, 4))


def load(policy_dir: Path | None = None) -> Policy:
    """Load and validate policy/ (fails at start-up, never mid-session, if a file is wrong)."""
    policy_dir = Path(policy_dir or os.environ.get("SEC_POLICY_DIR") or DEFAULT_POLICY_DIR)

    def read_yaml(name: str) -> dict:
        """Read one YAML file from the policy folder."""
        return yaml.safe_load((policy_dir / name).read_text(encoding="utf-8"))

    return Policy(
        rules=load_policy(policy_dir),
        lists=load_lists(policy_dir),
        permissions=read_yaml("permissions.yaml"),
        scoring=read_yaml("scoring.yaml"),
        judge_prompt=(policy_dir / "judge_prompt.md").read_text(encoding="utf-8"),
    )
