# harness/: replay and score

| File | What it does |
| --- | --- |
| `run_payloads.py` | Replays `payloads/*.yaml` against the app, case by case, each on a fresh app and kill store. D0 = no security, D2 = all layers. Sorts every case by **who stopped it** (`stopped_by`: control, judge, model_refusal, provider_block, none), checks its `objective`, prints the table and a cost line, writes `results/<suite>_<profile>[_<model>].jsonl` plus a `.summary.json` (outcomes, pass rates, judge variance, cost). With `--observe --build-baseline` it learns `exposure_lab/security/baseline.json` |
| `run_simulation.py` | The whole lab as one validated run: baseline D2, attacks D0, attacks D2, plus its security-log volume. Writes a summary (locally `results/sim_*_summary.json`; in the cloud Firestore `sec_eval_runs/<run>__summary`). This is what the Cloud Run job `era-lab-sim` runs, on live Gemini |

**Run:** `bash scripts/run.sh baseline | attacks | attacks-d0` (live) or `bash scripts/run.sh demos` (CI-safe, all three).

Useful flags:
- `--repeat 3`: every case three times; the summary reports pass rates.
- `--max-cost-usd 2`: the spend guard (stops before a case once the estimate reaches it).
- `--only id1,id2`: run just those cases. `--turn-delay 20`: wait between turns.
- `--observe`: log everything, block nothing.

**Change it:** rarely needed. A new kind of attack goal goes in `_objective_met()`.
