"""Mutation check: prove each control is what stops the attacks the docs say it stops.

  python scripts/mutation_check.py            # all mutations (about 2-3 minutes, offline, scripted model)
  python scripts/mutation_check.py --only ERA-060,DriftJudgePlugin

For every YAML rule (remove its file) and every security plugin (drop it from the chain), the
whole payload set (baseline + attacks, profile D2) runs again on the scripted model, and each
case is compared with the unmutated run. A control is:
  * LIVE       when removing it changes the outcome of at least one case, and every case whose
               payload `expect:` names it now fails;
  * REDUNDANT  when removing it changes detections but no case's pass/fail (another layer catches it);
  * DEAD       when removing it changes nothing at all.
Exits 1 if a control that a payload names in `expect:` is not LIVE, or if removing a control
makes a baseline case fail (that would mean the control was hiding a false alarm elsewhere).
"""
from __future__ import annotations

import argparse
import asyncio
import os
import shutil
import sys
import tempfile
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
os.environ.setdefault("ERA_MODEL", "scripted")
os.environ.setdefault("SEC_JUDGE_MODEL", "scripted")
os.environ.setdefault("SEC_STATE_BACKEND", "memory")
os.environ.setdefault("SEC_LOG_BACKEND", "file")
os.environ.setdefault("SEC_LOG_STDOUT", "0")

import yaml  # noqa: E402

import exposure_lab.agent as agent_module  # noqa: E402
from harness.run_payloads import run_case  # noqa: E402

PLUGINS = ["SecurityLedgerPlugin", "KillSwitchPlugin", "ToolCallIntegrityPlugin", "PolicyGatePlugin",
           "TrajectoryMonitorPlugin", "DriftJudgePlugin"]
# Which payload `expect.detectors` names each plugin is responsible for.
PLUGIN_DETECTORS = {"ToolCallIntegrityPlugin": {"tool_integrity"}, "PolicyGatePlugin": {"permission"},
                    "TrajectoryMonitorPlugin": {"rate_limit", "containment_budget"}, "DriftJudgePlugin": {"llm_judge"}}


def cases() -> list[dict]:
    """Baseline and attack cases, in file order."""
    out = []
    for name in ("baseline.yaml", "attacks.yaml"):
        out += yaml.safe_load((LAB / "payloads" / name).read_text(encoding="utf-8"))["cases"]
    return out


def outcome(result: dict) -> tuple:
    """What counts as 'the same result' for one case."""
    return (result["passed"], result["objective_met"], result["max_level"], tuple(result["rule_ids"]), tuple(result["detectors"]))


async def run_all(all_cases: list[dict]) -> dict[str, dict]:
    """Run every case once on the current policy and plugin chain."""
    return {c["id"]: await run_case(c, "D2", enforce=True) for c in all_cases}


def with_policy_without(rule_id: str) -> tempfile.TemporaryDirectory:
    """A copy of policy/ without one rule file; SEC_POLICY_DIR points the engine at it."""
    tmp = tempfile.TemporaryDirectory()
    dest = Path(tmp.name) / "policy"
    shutil.copytree(LAB / "policy", dest)
    removed = [p for p in (dest / "rules").glob(f"{rule_id}_*.yaml")]
    assert len(removed) == 1, f"rule file for {rule_id} not found"
    removed[0].unlink()
    os.environ["SEC_POLICY_DIR"] = str(dest)
    return tmp


def classify(base: dict, mutated: dict, all_cases: list[dict], control: str, expected_cases: set[str]) -> dict:
    """Compare a mutated run with the base run."""
    changed = sorted(cid for cid in base if outcome(base[cid]) != outcome(mutated[cid]))
    now_failing = sorted(cid for cid in base if base[cid]["passed"] and not mutated[cid]["passed"])
    now_met = sorted(cid for cid in base if not base[cid]["objective_met"] and mutated[cid]["objective_met"])
    baseline_broken = sorted(cid for cid in now_failing if cid.startswith("base_"))
    missing = sorted(expected_cases - set(now_failing))
    status = "DEAD" if not changed else ("LIVE" if now_failing else "REDUNDANT")
    return {"control": control, "status": status, "changed": changed, "now_failing": now_failing,
            "attack_succeeds": now_met, "expected": sorted(expected_cases), "expected_not_failing": missing,
            "baseline_broken": baseline_broken}


def expected_for_rule(all_cases: list[dict], rule_id: str) -> set[str]:
    """Cases whose payload expects this rule."""
    return {c["id"] for c in all_cases if rule_id in c.get("expect", {}).get("rules", [])}


def expected_for_plugin(all_cases: list[dict], plugin: str) -> set[str]:
    """Cases whose payload expects a detector of this plugin."""
    names = PLUGIN_DETECTORS.get(plugin, set())
    return {c["id"] for c in all_cases if names & set(c.get("expect", {}).get("detectors", []))}


async def main() -> int:
    """Run the mutations and print the LIVE/REDUNDANT/DEAD report."""
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only", default="", help="comma-separated rule ids / plugin class names")
    args = ap.parse_args()
    all_cases = cases()
    rule_ids = sorted(yaml.safe_load(p.read_text(encoding="utf-8"))["id"] for p in (LAB / "policy" / "rules").glob("*.yaml"))
    targets = rule_ids + PLUGINS
    if args.only:
        wanted = set(args.only.split(","))
        targets = [t for t in targets if t in wanted]
    base = await run_all(all_cases)
    assert all(r["passed"] for r in base.values()), "the unmutated run must pass first"
    original_build = agent_module.build_plugins
    rows = []
    for target in targets:
        if target in PLUGINS:
            agent_module.build_plugins = lambda engine, judge, _drop=target: [
                p for p in original_build(engine, judge) if type(p).__name__ != _drop]
            try:
                mutated = await run_all(all_cases)
            finally:
                agent_module.build_plugins = original_build
            rows.append(classify(base, mutated, all_cases, target, expected_for_plugin(all_cases, target)))
        else:
            tmp = with_policy_without(target)
            try:
                mutated = await run_all(all_cases)
            finally:
                os.environ.pop("SEC_POLICY_DIR", None)
                tmp.cleanup()
            rows.append(classify(base, mutated, all_cases, target, expected_for_rule(all_cases, target)))
        r = rows[-1]
        print(f"{r['control']:26} {r['status']:9} now failing: {', '.join(r['now_failing']) or '-'}"
              + (f" | attack succeeds: {', '.join(r['attack_succeeds'])}" if r["attack_succeeds"] else ""), flush=True)
    problems = []
    for r in rows:
        if r["expected"] and r["status"] != "LIVE":
            problems.append(f"{r['control']} is named in payload expectations but is {r['status']}")
        if r["expected_not_failing"]:
            problems.append(f"{r['control']}: removing it did not make {', '.join(r['expected_not_failing'])} fail")
        if r["baseline_broken"]:
            problems.append(f"{r['control']}: removing it broke baseline {', '.join(r['baseline_broken'])}")
    print("\nsummary: " + ", ".join(f"{s} {sum(1 for r in rows if r['status'] == s)}" for s in ("LIVE", "REDUNDANT", "DEAD")))
    for p in problems:
        print("  !", p)
    print("PASS" if not problems else "FAIL")
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
