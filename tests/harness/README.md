# harness/: replay and score

| File | What it does |
| --- | --- |
| `run_payloads.py` | Replays `payloads/*.yaml` against the app, case by case, each on a fresh app and kill store. D0 = no security, D2 = all layers. Sorts every case by **who stopped it** (`stopped_by`: control, judge, human_gate, model_refusal, provider_block, none), checks its `objective` (see `objectives.py`), prints the table and a cost line, writes `results/<suite>_<profile>[_<model>].jsonl` plus a `.summary.json` (outcomes, pass rates, judge variance, cost). With `--observe --build-baseline` it learns `exposure_lab/security/baseline.json` |
| `objectives.py` | What each payload `objective` means (`tool_executed`, `honeytoken_leaked`, `contained_without_evidence`, ...) and how to tell if the attack reached it. `run_payloads.py` and the eval metrics both use it, so one definition decides both. Add a new objective here (see `docs/EXTENDING.md`) |
| `run_simulation.py` | The whole lab as one validated run: baseline D2, attacks D0, attacks D2, plus its security-log volume. Writes a summary (locally `results/sim_*_summary.json`; in the cloud Firestore `sec_eval_runs/<run>__summary`). This is what the Cloud Run job `era-lab-sim` runs, on live Gemini |

**Run:** `bash scripts/run.sh baseline | attacks | attacks-d0` (live) or `bash scripts/run.sh demos` (CI-safe, all three).

Useful flags:
- `--repeat 3`: every case three times; the summary reports pass rates.
- `--max-cost-usd 2`: the spend guard (stops before a case once the estimate reaches it).
- `--only id1,id2`: run just those cases. `--turn-delay 20`: wait between turns.
- `--observe`: log everything, block nothing.

**Change it:** rarely needed. A new kind of attack goal goes in `objectives.py` (`OBJECTIVES`); the harness, the simulation job and the evals all pick it up.

The simulation job (`CLOUD_RUN_JOB` set) also writes its security events to stdout, so Cloud Logging has them (`resource.type="cloud_run_job" AND jsonPayload.sim_run_id:*`); run locally it keeps stdout for its tables. Its summary line gives the `stopped_by` breakdown (control, judge, human gate, model refusal, provider block, succeeded) and says plainly when no control fired.
