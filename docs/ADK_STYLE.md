# How this lab follows the public ADK style

The lab is written so that someone who has read the ADK docs and samples recognizes the patterns. Takeaways from the
public material (read 2026-12-02), and where the lab matches or deliberately differs.

| # | ADK convention | Source | In this lab |
| --- | --- | --- | --- |
| 1 | An agent is a package folder with `__init__.py`, `agent.py` and `.env`; `agent.py` defines `root_agent`, "the only required element" | [Python quickstart](https://adk.dev/get-started/python/) | `exposure_lab/` with `__init__.py` and `agent.py` (`root_agent`, plus `app` for the plugins); `.env` sits one level up, in the lab folder. Same |
| 2 | Tools are plain module-level functions with type hints and a docstring; the agent lists them in `tools=[...]` | [home_automation_agent sample](https://github.com/google/adk-python/blob/main/contributing/samples/evaluation/home_automation_agent/agent.py) | `exposure_lab/tools/enumeration.py`, `containment.py`: plain functions. Same |
| 3 | Instructions are strings passed to the agent constructor | same sample | inline `instruction=(...)` in `exposure_lab/agent.py`. Same |
| 4 | Module-level state with a `reset_data()` function between eval cases | same sample | `exposure_lab/tools/lab_backend.py` `reset()`. Same idea |
| 5 | Callbacks are plain functions passed as `before_model_callback=...`; returning `None` lets the step proceed, returning an object replaces it | [Callbacks](https://adk.dev/callbacks/) | The lab uses plugins instead (next row) because one chain must cover all three agents; inside, each hook follows the same return rule |
| 6 | Plugins extend `BasePlugin`, add callback methods, and are registered with `App(plugins=[...])`, not `Runner(plugins=...)` | [Plugins](https://adk.dev/plugins/) | `exposure_lab/security/plugins.py`: `BasePlugin` subclasses (a class ADK requires); `App(plugins=...)` in `agent.py` |
| 7 | Evals: test or eval-set JSON files plus a "test_config.json" whose `criteria` map metric names to thresholds; `AgentEvaluator` runs them from pytest, or `adk eval <agent dir> <evalset>` | [Evaluate](https://adk.dev/evaluate/) | `evals/*.evalset.json` (generated from `payloads/`) and `evals/*_config.json` (same `criteria` format; one file per suite and per live/CI mode, so the names differ). `evals/run_evals.py` calls `AgentEvaluator.evaluate_eval_set` once per case on a fresh `App`, so one case's kills can't leak into the next. The files are standard ADK eval sets, but the lab's metrics read what happened in each run, which only `run_evals.py` records, so use it rather than `adk eval` |
| 8 | Custom metrics are referenced from the config | [Evaluate](https://adk.dev/evaluate/) | `custom_metrics` in `evals/*_config.json` point at functions in `exposure_lab/eval_metrics.py` |
| 9 | Samples keep few files and few abstractions | the samples above | Where the lab still has its own classes (the security engine, kill stores, the judge wrapper), `docs/CODE_TOUR.md` says why; plain functions and dicts everywhere else |

**How the evals roll into ADK, in one line:** `payloads/*.yaml` → `evals/make_evalsets.py` → `evals/*.evalset.json` +
`evals/*_config.json` → `AgentEvaluator.evaluate_eval_set` (in `evals/run_evals.py`) → our `App` with the plugin chain
(`exposure_lab/agent.py`) → custom metrics (`exposure_lab/eval_metrics.py`) → pass/fail and `results/evals_*.summary.json`.
Step by step: [`EXTENDING.md`](EXTENDING.md#how-the-adk-evals-work-here).
