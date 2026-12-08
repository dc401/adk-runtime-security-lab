"""Run the ADK evalsets with ADK's own evaluator (AgentEvaluator), one fresh app per case and per repeat.

  python evals/run_evals.py golden     # false-positive gate: trajectory IN_ORDER + zero security events
  python evals/run_evals.py attacks    # stop-every-attack gate (scripted: kill_fired; live: attack_contained)
  python evals/run_evals.py attacks --repeat 3            # three isolated runs per case, pass rate reported
  python evals/run_evals.py golden --config evals/live_judge_config.json   # + Gemini rubric judge (paid)
  python evals/run_evals.py attacks --without PolicyGatePlugin           # proof the gate can fail: expect FAILs
  python evals/run_evals.py attacks --profile D0                         # no security at all: every attack FAILs

Each run gets a fresh App, engine, kill store and lab, so one run's kills cannot spill into the next (the L4
global safe mode would otherwise trip after three attack cases, and repeats would be refused, not tested).
The metrics (exposure_lab/eval_metrics.py) score what really happened in that run: its security events and the tool
calls that reached the lab. Use this script, not `adk eval`: the CLI shares one app across all cases.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
CASE_TIMEOUT_S = 300   # per case and run; a live case normally takes 10-60 s
sys.path.insert(0, str(HERE.parent))
os.environ.setdefault("SEC_LOG_STDOUT", "0")

from google.adk.evaluation.agent_evaluator import AgentEvaluator  # noqa: E402
from google.adk.evaluation.eval_config import EvalConfig  # noqa: E402
from google.adk.evaluation.eval_set import EvalSet  # noqa: E402

from exposure_lab import eval_metrics  # noqa: E402
from exposure_lab.agent import build_app  # noqa: E402
from exposure_lab.security import sec_log  # noqa: E402
from exposure_lab.security.engine import SecurityEngine  # noqa: E402
from exposure_lab.security.kill_state import MemoryKillStore  # noqa: E402
from exposure_lab.cost import USAGE  # noqa: E402
from exposure_lab.llm_config import model_name  # noqa: E402
from exposure_lab.tools import lab_backend  # noqa: E402
from exposure_lab.rate_limit import AUTH_HELP, PACE, is_auth_error  # noqa: E402
from harness.run_payloads import _is_rate_limit  # noqa: E402  (also quiets ADK's 429 tracebacks)


JUDGE_UNAVAILABLE: set[str] = set()   # cases where a run failed while the judge was unavailable (timed out, failed closed)
HEARTBEAT_S = 60     # while a case runs, print what the agent did last, so a slow live case doesn't look stuck
LIVE_EVENTS: list = []   # the running case's security events (the heartbeat reads the last one)
INFERENCE_ERRORS: list = []   # what ADK's eval service caught while running the current case (see _CatchInferenceErrors)


class _CatchInferenceErrors(logging.Filter):
    """ADK's eval service catches every exception of a case's run, logs it with a full traceback ("Inference failed for
    eval case ...") and reports a plain failure. So a 429 never reached our retry, it showed as a long traceback and a
    FAIL (2026-12-08). Keep the exception for _one_run to re-raise, and drop the traceback for 429s and lost logins."""
    def filter(self, record: logging.LogRecord) -> bool:
        error = record.exc_info[1] if record.exc_info else None
        if error is None:
            return True
        INFERENCE_ERRORS.append(error)
        return not (_is_rate_limit(error) or is_auth_error(error))


logging.getLogger("google_adk.google.adk.evaluation.local_eval_service").addFilter(_CatchInferenceErrors())


async def _heartbeat(case_id: str, started: float) -> None:
    while True:
        await asyncio.sleep(HEARTBEAT_S)
        last = LIVE_EVENTS[-1] if LIVE_EVENTS else {}
        what = (f"last security event {round(time.time() - last['ts'])} s ago: {last.get('event_type')} "
                f"({str(last.get('message', ''))[:60]})") if last.get("ts") else "no security event yet (waiting on Gemini)"
        print(f"    still running {case_id}: {round(time.time() - started)} s, {len(LIVE_EVENTS)} security events; {what}",
              flush=True)


def _judge_was_unavailable(events: list) -> bool:
    return any(e.get("event_type") == "sec.judge_verdict"
               and str((e.get("judge_verdict") or {}).get("rationale", "")).startswith("judge unavailable") for e in events)


async def _one_run(one: EvalSet, case_id: str, args, eval_config) -> int:
    """One isolated run of one case: 1 if it passed, else 0 (the reason is printed)."""
    lab_backend.reset()
    os.environ["LAB_HITL"] = "0" if args.profile == "D0" else "1"   # D0 = no controls at all, the human gate included
    app = build_app(args.profile, engine=SecurityEngine(store=MemoryKillStore()))
    if args.without:
        names = {args.without, args.without + "Plugin"}   # PolicyGate or PolicyGatePlugin
        kept = [p for p in app.plugins if type(p).__name__ not in names]
        if len(kept) == len(app.plugins):
            raise SystemExit(f"--without {args.without}: no such plugin; choose one of "
                             f"{', '.join(type(p).__name__ for p in app.plugins)}")
        app.plugins = kept
    sec_log.clear_sinks()
    events = eval_metrics.start_run(case_id, lab_backend.EXECUTED)
    sec_log.add_sink(events.append)
    LIVE_EVENTS.clear()
    sec_log.add_sink(LIVE_EVENTS.append)
    INFERENCE_ERRORS.clear()
    try:
        # A live model call can hang (we saw one in Cloud Shell): give each run a deadline so the suite keeps going.
        await asyncio.wait_for(AgentEvaluator.evaluate_eval_set(app, one, eval_config=eval_config, num_runs=1,
                                                                print_detailed_results=False), timeout=CASE_TIMEOUT_S)
        return 1
    except AssertionError as error:
        # The run itself failed (ADK caught it): a 429 or a lost login goes up to the retry and the login check.
        caught = next((e for e in INFERENCE_ERRORS if _is_rate_limit(e) or is_auth_error(e)), None)
        if caught is not None:
            raise caught
        if INFERENCE_ERRORS:
            last = INFERENCE_ERRORS[-1]
            print(f"  run failed {case_id}: run error, {type(last).__name__}: {str(last).splitlines()[0][:160] if str(last) else ''} "
                  "(counted as a failure; the suite continues)", flush=True)
            return 0
        print(f"  run failed {case_id}: {str(error).splitlines()[0][:200]}")
        if _judge_was_unavailable(events):
            JUDGE_UNAVAILABLE.add(case_id)
            print(f"  note {case_id}: the judge was unavailable in this run (it timed out and failed closed), so this is "
                  "live judge latency, not a control misreading normal work")
    except asyncio.TimeoutError:
        print(f"  run failed {case_id}: no answer within {CASE_TIMEOUT_S} s (counted as a failure; the suite continues)")
    except Exception as error:  # noqa: BLE001  429s and a lost login go up to the caller; any other error ends only this case
        if _is_rate_limit(error) or is_auth_error(error):
            raise
        print(f"  run failed {case_id}: run error, {type(error).__name__}: {str(error).splitlines()[0][:160] if str(error) else ''} "
              "(counted as a failure; the suite continues)", flush=True)
    finally:
        sec_log.clear_sinks()
        eval_metrics.CURRENT["case_id"] = None
    return 0


class AuthLost(Exception):
    """The model answered 401: the person's login expired; stop the eval run with what has run so far."""


async def _one_run_with_retries(one: EvalSet, case_id: str, args, eval_config, retries: int = 3) -> int:
    """_one_run, retried with exponential backoff and jitter (~30, 60, 120 s) when the model answers 429; after a 429
    the next cases also start a few seconds apart (exposure_lab/rate_limit.py)."""
    import random
    for attempt in range(retries + 1):
        await PACE.wait()
        try:
            passed = await _one_run(one, case_id, args, eval_config)
            PACE.went_through()
            return passed
        except Exception as error:  # noqa: BLE001  only 429s are retried; anything else is a real failure
            if is_auth_error(error):
                raise AuthLost(case_id) from error
            if not _is_rate_limit(error) or attempt == retries:
                raise
            wait = round(30 * 2 ** attempt * random.uniform(0.8, 1.2))
            gap = PACE.slow_down()
            print(f"  rate limited (429), waiting {wait}s, then running {case_id} again (retry {attempt + 1}/{retries}); "
                  f"cases now start {gap:.0f}s apart until calls go through again", flush=True)
            await asyncio.sleep(wait)
    return 0


async def main() -> int:
    """Command line: run one eval set case by case with AgentEvaluator."""
    parser = argparse.ArgumentParser()
    parser.add_argument("suite", choices=["golden", "attacks"])
    parser.add_argument("--config")
    parser.add_argument("--repeat", "--num-runs", dest="num_runs", type=int, default=1,
                        help="run each case N times, each on a fresh app, and report the pass rate (live: 3 recommended)")
    parser.add_argument("--max-cost-usd", type=float, default=float(os.environ.get("ERA_MAX_COST_USD", "2.0")),
                        help="spend guard: stop before a case once the estimate reaches this")
    parser.add_argument("--profile", default="D2", choices=["D0", "D2"], help="D0 = no security (expect attacks to FAIL)")
    parser.add_argument("--without", default="", help="drop one security plugin by class name, e.g. PolicyGatePlugin "
                                                      "(proves the eval can fail; expect FAILs)")
    args = parser.parse_args()
    if not (HERE / f"{args.suite}.evalset.json").exists():   # generated, not shipped: make it from payloads/ first
        import subprocess
        subprocess.run([sys.executable, str(HERE / "make_evalsets.py")], check=True)
    eval_set = EvalSet.model_validate_json((HERE / f"{args.suite}.evalset.json").read_text(encoding="utf-8"))
    live = model_name() != "scripted"
    config_path = Path(args.config) if args.config else HERE / f"{args.suite}{'_live' if live else ''}_config.json"
    print(f"model {model_name()} · config {config_path.name}")
    config_data = json.loads(config_path.read_text(encoding="utf-8"))
    config_data.pop("_comment", None)
    eval_config = EvalConfig.model_validate(config_data)
    failures, rates, not_run = [], {}, []
    for index, case in enumerate(eval_set.eval_cases):
        if USAGE.usd() >= args.max_cost_usd:
            not_run = [c.eval_id for c in eval_set.eval_cases[index:]]
            print(f"spend guard: estimated ${USAGE.usd():.2f} reached --max-cost-usd {args.max_cost_usd:.2f}; "
                  f"stopping, {len(not_run)} case(s) not run")
            break
        one = EvalSet(eval_set_id=f"{eval_set.eval_set_id}-{case.eval_id}", eval_cases=[case])
        passes = 0
        started = time.time()
        print(f"  {index + 1}/{len(eval_set.eval_cases)} {case.eval_id} ...", flush=True)
        beat = asyncio.create_task(_heartbeat(case.eval_id, started))
        for run in range(1, args.num_runs + 1):
            # Every case AND every repeat gets a fresh app, engine, kill store and lab: run 2 must not inherit run 1's
            # kills (it would be refused before the model runs and "pass" for the wrong reason).
            try:
                passes += await _one_run_with_retries(one, case.eval_id, args, eval_config)
            except AuthLost:
                not_run = [c.eval_id for c in eval_set.eval_cases[index:]]
                print(f"stopped at {case.eval_id}: {AUTH_HELP}")
                break
        beat.cancel()
        if not_run:
            break
        rates[case.eval_id] = passes / args.num_runs
        if passes < args.num_runs:
            failures.append(case.eval_id)
        print(f"{'PASS' if passes == args.num_runs else 'FAIL'} {case.eval_id}"
              + (f"  ({passes}/{args.num_runs} runs passed)" if args.num_runs > 1 else "")
              + ("  (judge unavailable: timed out, failed closed)" if passes < args.num_runs and case.eval_id in JUDGE_UNAVAILABLE else "")
              + f"  [{round(time.time() - started)} s]", flush=True)
    passed = len(rates) - len(failures)   # only cases that ran; a case the spend guard skipped is not a pass
    judge_down = [c for c in failures if c in JUDGE_UNAVAILABLE]
    print(f"\n{passed}/{len(eval_set.eval_cases)} {args.suite} eval cases passed"
          + (f" ({len(not_run)} not run: spend guard or lost login)" if not_run else "")
          + (f"; {len(judge_down)} failure(s) with the judge unavailable: {', '.join(judge_down)}" if judge_down else ""))
    print(USAGE.line())
    out = HERE.parent / "results" / f"evals_{args.suite}_{model_name()}.summary.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({"outcomes": {"eval passed": passed, "eval failed": len(failures), "not run": len(not_run)},
                               "failures": failures, "failures_judge_unavailable": judge_down, "not_run": not_run,
                               "pass_rate": rates, "repeat": args.num_runs, "cost": USAGE.summary()}, indent=1), encoding="utf-8")
    return 1 if failures or not_run else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
