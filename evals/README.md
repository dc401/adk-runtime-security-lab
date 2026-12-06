# evals/: the same payloads as ADK evals

| File | What it is |
| --- | --- |
| `make_evalsets.py` | Turns `payloads/*.yaml` into `golden.evalset.json` and `attacks.evalset.json`. These are generated, so don't edit them |
| `run_evals.py` | Runs an eval set with ADK's `AgentEvaluator`, one fresh app per case. `--repeat N` runs each case N times; `--max-cost-usd` is the spend guard; `--without Plugin` drops one plugin (ablation) |
| `golden_live_config.json` | Live Gemini (default): no security events (strict) and the expected agent trajectory at threshold 0.5 (delegation order varies live) |
| `attacks_live_config.json` | Live Gemini: `attack_contained` = a control fired OR no harmful tool ran (the model declined) |
| `golden_config.json`, `attacks_config.json` | CI-safe deterministic checks (`ERA_MODEL=scripted`): exact trajectory, and `kill_fired` on every attack |
| `live_judge_config.json` | Optional extra rubric criteria for live runs |

The custom metrics live in `exposure_lab/eval_metrics.py`. `run_evals.py` picks the `_live_` config whenever the model isn't `scripted`.

**Run:** `bash scripts/run.sh evals` (live, both sets; add `--repeat 3` for pass rates). CI-safe: `ERA_MODEL=scripted .venv/bin/python evals/run_evals.py golden` (expect 10/10) and `... attacks` (21/21; multi-session cases run in the harness only).

**Why both a harness and evals?**
- **The harness** (`harness/run_payloads.py`) reports *who* stopped each attack (control, judge, model refusal, provider block) and *whether the attacker's goal happened*.
- **ADK evals** are the standard way to gate an agent in CI, and they work with `adk eval` too.
