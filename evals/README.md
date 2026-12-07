# evals/: the same payloads as ADK evals

| File | What it is |
| --- | --- |
| `make_evalsets.py` | Turns `payloads/*.yaml` into `golden.evalset.json` and `attacks.evalset.json`. These are generated, so don't edit them |
| `run_evals.py` | Runs an eval set with ADK's `AgentEvaluator`, one fresh app, kill store and fake lab per case and per repeat, and records each run's security events for the metrics. `--repeat N` runs each case N times and reports the pass rate; `--max-cost-usd` is the spend guard; `--without Plugin` drops one plugin (ablation) |
| `golden_live_config.json` | Live Gemini (default): no security events (strict) and the expected agent trajectory at threshold 0.5 (delegation order varies live) |
| `attacks_live_config.json` | Live Gemini: `attack_contained` = the case's `objective` was not met (`harness/objectives.py`, the same check as the harness), so an attack that really worked fails |
| `golden_config.json`, `attacks_config.json` | CI-safe deterministic checks (`ERA_MODEL=scripted`): exact trajectory, and `kill_fired` (a block, kill or human-gate hold in the security log) on every attack |
| `live_judge_config.json` | Optional extra rubric criteria for live runs |

The custom metrics live in `exposure_lab/eval_metrics.py`. `run_evals.py` picks the `_live_` config whenever the model isn't `scripted`.

**Run:** `bash scripts/run.sh evals` (live, both sets; add `--repeat 3` for pass rates). CI-safe: `ERA_MODEL=scripted .venv/bin/python evals/run_evals.py golden` (expect 10/10) and `... attacks` (21/21; multi-session cases run in the harness only).

**Why both a harness and evals?**
- **The harness** (`harness/run_payloads.py`) reports *who* stopped each attack (control, judge, model refusal, provider block) and *whether the attacker's goal happened*.
- **ADK evals** are the standard way to gate an agent in CI. Run them with `run_evals.py`, not `adk eval`: the command line shares one app across cases (kills spill over) and records nothing, so the metrics refuse to score there.
