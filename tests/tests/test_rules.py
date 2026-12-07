"""Runs the hit/miss examples written inside every policy/rules/*.yaml file, and proves the
loader rejects bad files at startup."""
from pathlib import Path

import pytest
import yaml

from exposure_lab.security.rules import load_policy

POLICY = Path(__file__).resolve().parents[1] / "policy"
RULES = load_policy(POLICY)


@pytest.mark.parametrize("compiled,case", [(c, t) for c in RULES for t in c.rule.tests],
                         ids=lambda x: getattr(getattr(x, "rule", None), "id", None) or getattr(x, "expect", ""))
def test_rule_examples(compiled, case):
    got = compiled.hits(compiled.rule.hook, case.event)
    assert got == (case.expect == "hit"), f"{compiled.rule.id}: expected {case.expect} for {case.event}"


def _write_policy(tmp_path, rule: dict):
    (tmp_path / "lists").mkdir()
    (tmp_path / "rules").mkdir()
    (tmp_path / "lists" / "x.yaml").write_text("name: x\npatterns: ['a']\n")
    (tmp_path / "rules" / "r.yaml").write_text(yaml.safe_dump(rule))


GOOD = {"id": "ERA-999", "title": "t", "status": "stable", "severity": "low", "action": "block",
        "owner": "o", "hook": "user_message", "match": {"field": "text", "any_regex": "x"},
        "tests": [{"expect": "hit", "event": {"text": "x"}}, {"expect": "miss", "event": {"text": "y"}}]}


@pytest.mark.parametrize("change", [
    {"match": {"field": "text", "any_regx": "x"}},          # typo in an operator
    {"action": "nuke"},                                       # unknown action
    {"id": "AGT-1"},                                          # bad id
    {"tests": [{"expect": "hit", "event": {"text": "x"}}]},   # no miss test
    {"match": {"field": "text", "any_regex": "@list:nope"}},  # unknown list
])
def test_loader_rejects_bad_rules(tmp_path, change):
    _write_policy(tmp_path, {**GOOD, **change})
    with pytest.raises(ValueError):
        load_policy(tmp_path)


def test_loader_accepts_good_rule(tmp_path):
    _write_policy(tmp_path, GOOD)
    assert load_policy(tmp_path)[0].rule.id == "ERA-999"
