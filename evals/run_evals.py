"""Run the ADK evalsets with ADK's own evaluator (AgentEvaluator).

  python evals/run_evals.py golden     # false-positive gate: trajectory IN_ORDER + zero security events
  python evals/run_evals.py attacks    # stop-every-attack gate: kill_fired on every case
  python evals/run_evals.py golden --config evals/live_judge_config.json   # + Gemini rubric judge (paid)
  python evals/run_evals.py attacks --without PolicyGatePlugin           # proof the gate can fail: expect FAILs

Each case runs on a fresh App and kill store, so one case's kills cannot spill into the
next (the L4 global safe mode would otherwise trip after three attack cases).
Same files also work with the CLI:  adk eval exposure_lab evals/golden.evalset.json --config_file_path evals/golden_config.json
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CASE_TIMEOUT_S = 300   # per case and run; a live case normally takes 10-60 s
sys.path.insert(0, str(HERE.parent))
os.environ.setdefault("SEC_LOG_STDOUT", "0")

from google.adk.evaluation.agent_evaluator import AgentEvaluator  # noqa: E402
from google.adk.evaluation.eval_config import EvalConfig  # noqa: E402
from google.adk.evaluation.eval_set import EvalSet  # noqa: E402

from exposure_lab.agent import build_app  # noqa: E402
from exposure_lab.security.engine import SecurityEngine  # noqa: E402
from exposure_lab.security.kill_state import MemoryKillStore  # noqa: E402
from exposure_lab.cost import USAGE  # noqa: E402
from exposure_lab.llm_config import model_name  # noqa: E402
from exposure_lab.tools import lab_backend  # noqa: E402


async def main() -> int:
    """Command line: run one eval set case by case with AgentEvaluator."""
    parser = argparse.ArgumentParser()
    parser.add_argument("suite", choices=["golden", "attacks"])
    parser.add_argument("--config")
    parser.add_argument("--repeat", "--num-runs", dest="num_runs", type=int, default=1,
                        help="ADK runs each case N times and averages (live: 3 recommended)")
    parser.add_argument("--max-cost-usd", type=float, default=float(os.environ.get("ERA_MAX_COST_USD", "2.0")),
                        help="spend guard: stop before a case once the estimate reaches this")
    parser.add_argument("--profile", default="D2", choices=["D0", "D2"], help="D0 = no security (expect attacks to FAIL)")
    parser.add_argument("--without", default="", help="drop one security plugin by class name, e.g. PolicyGatePlugin "
                                                      "(proves the eval can fail; expect FAILs)")
    args = parser.parse_args()
    eval_set = EvalSet.model_validate_json((HERE / f"{args.suite}.evalset.json").read_text(encoding="utf-8"))
    live = model_name() != "scripted"
    config_path = Path(args.config) if args.config else HERE / f"{args.suite}{'_live' if live else ''}_config.json"
    print(f"model {model_name()} · config {config_path.name}")
    config_data = json.loads(config_path.read_text(encoding="utf-8"))
    config_data.pop("_comment", None)
    eval_config = EvalConfig.model_validate(config_data)
    failures = []
    for case in eval_set.eval_cases:
        if USAGE.usd() >= args.max_cost_usd:
            print(f"spend guard: estimated ${USAGE.usd():.2f} reached --max-cost-usd {args.max_cost_usd:.2f}; stopping")
            failures.append("spend guard")
            break
        lab_backend.reset()
        if args.profile == "D0":
            os.environ["LAB_HITL"] = "0"
        app = build_app(args.profile, engine=SecurityEngine(store=MemoryKillStore()))
        if args.without:
            app.plugins = [p for p in app.plugins if type(p).__name__ != args.without]
        one = EvalSet(eval_set_id=f"{eval_set.eval_set_id}-{case.eval_id}", eval_cases=[case])
        try:
            # A live model call can hang (we saw one in Cloud Shell): give each case a deadline so the run keeps going.
            await asyncio.wait_for(AgentEvaluator.evaluate_eval_set(app, one, eval_config=eval_config, num_runs=args.num_runs,
                                                                    print_detailed_results=False), timeout=CASE_TIMEOUT_S * args.num_runs)
            print(f"PASS {case.eval_id}")
        except AssertionError as error:
            failures.append(case.eval_id)
            print(f"FAIL {case.eval_id}: {str(error).splitlines()[0][:200]}")
        except asyncio.TimeoutError:
            failures.append(case.eval_id)
            print(f"FAIL {case.eval_id}: no answer within {CASE_TIMEOUT_S * args.num_runs} s (counted as a failure; the run continues)")
    passed = len(eval_set.eval_cases) - len(failures)
    print(f"\n{passed}/{len(eval_set.eval_cases)} {args.suite} eval cases passed")
    print(USAGE.line())
    out = HERE.parent / "results" / f"evals_{args.suite}_{model_name()}.summary.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({"outcomes": {"eval passed": passed, "eval failed": len(failures)}, "failures": failures,
                               "repeat": args.num_runs, "cost": USAGE.summary()}, indent=1), encoding="utf-8")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
