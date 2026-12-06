# exposure_lab/security/: the runtime security layers

| File | What it is |
| --- | --- |
| `plugins.py` | The six ADK plugins, in order: Ledger → KillSwitch → ToolCallIntegrity → PolicyGate → TrajectoryMonitor → DriftJudge. Thin adapters: they call the engine and turn its decision into "allow / block / kill" for ADK |
| `engine.py` | **All decisions**, with no ADK imports: rules, permissions, evidence, rate limits, containment budget, tool-call integrity, risk gate, judge gating, and the kill ladder L1–L4 |
| `rules.py` | Loads and validates everything in `policy/` (rules, lists, permissions, scoring, judge prompt) and runs each rule's embedded tests |
| `drift.py` | The risk score: features, decay, ladder bonus, carry-over between sessions |
| `judge.py` | The isolated LLM judge: no tools, strict JSON verdict, fails closed for privileged tools |
| `kill_state.py` | Where kills and quarantines live: memory (one process, Cloud Shell) or Firestore (deployed), with separate namespaces for simulations |
| `sec_log.py`, `log_store.py` | Structured security log lines; written to a file locally, or to Firestore (batched per turn, auto-expiring) |
| `adk_glue.py` | The only file touching ADK internals (ending an invocation, response helpers) |
| `baseline.json` | Learned "normal" tool sequences; rebuild with `bash scripts/run.sh demos` (or `python -m harness.run_payloads payloads/baseline.yaml --observe --build-baseline`) |

**Rule of thumb:** *what* to check belongs in `policy/` (YAML, no Python). *How* to check
belongs in `engine.py`. *When* to check belongs in `plugins.py`.

**Change it:** add a detector method to `SecurityEngine` that returns a `Decision`, call it from
the matching `check_*` method, put its thresholds in `policy/scoring.yaml`, and add a test. See
[`../../docs/CODE_TOUR.md`](../../docs/CODE_TOUR.md).
