# tests/: CI-safe deterministic checks (about 210, no network, no cost, ~20 s)

| File | Covers |
| --- | --- |
| `test_rules.py` | Every rule's own hit/miss examples, and that bad rule files are rejected |
| `test_engine.py` | Permissions, evidence, rate limits, kill ladder, risk carry-over, port hints, judge fail-closed, agent instructions |
| `test_tool_integrity.py` | Tool registry checks and the containment budget |
| `test_kill_switch.py` | Kills really stop the root agent, not just the sub-agent |
| `test_anti_gaming.py` | The checks can't be passed by accident: observer fails closed, session budget, cost ledger |
| `test_payloads.py` | The whole baseline is quiet, every attack is stopped in D2, and attacks really work in D0; a failed model call ends only its case as a run error; live calls get a deadline and retries |
| `test_portability.py` | No cloud SDK client outside the adapter modules; the suite runs with the network blocked; a different model class (`fake_models.py`) gives identical security decisions |
| `test_bootstrap.py` | Bootstrap with a fake cloud: permissions, org policies, API enabling with polling, and that every Terraform resource type maps to an API in `infra/required_apis.yaml` |
| `test_cleanup_lab.py` | True cleanup with a fake cloud: label or era- name required, partial or missing state, retries, dry run changes nothing, careful log purge, `--fail-if-found` for teardown's check |
| `test_firestore_backends.py` | Firestore logging and kill state, against an in-memory fake |
| `test_simulation.py` | The simulation runner and `scripts/show_results.py` |
| `test_mock_lab.py` | The mock lab over HTTP (starts a real local server) and its namespaces |
| `test_server_identity.py` | The HTTP guard in `server.py`: verified mode (user from the caller's ID token, role from `policy/permissions.yaml`, 401/403 on mismatch), client mode (the lab switch), refused routes, refused `state_delta` and client-written state. A stub verifier stands in for Google's token check |
| `test_plugin_gaps.py` | The gaps the audit found and their fixes: blocked tool results never reach the model, text with a function call is still checked, evidence comes only from real findings, a kill counts toward its own ladder level |
| `test_evals_measure.py` | The eval metrics measure what they claim: a fresh app per case and per repeat, kills counted from security events, `attack_contained` from the payload objective; a 429 that ADK's eval service swallows is still retried |
| `test_rate_limit.py` | Model 429s: the adaptive gap between calls (5-30 s, shrinks as calls go through), the judge's single retry inside its timeout, Path 1 starting the simulation after the live steps, and `ask` resending a message the deployed agent answered with 429 |
| `test_trace.py` | The analyst trace: security lines, the mock lab's line per call and the request share `trace_id`, `root_session_id` and `call_id`; no secret reaches a log; `scripts/trace.py` joins Firestore and Cloud Logging into one timeline |
| `conftest.py`, `fake_firestore.py`, `fake_models.py` | Pin the deterministic driver and local backends; a tiny Firestore stand-in; a second model class for the swap test |

**Run:** `bash scripts/run.sh test`. Tests never touch the cloud or a model: `conftest.py` pins
`ERA_MODEL=scripted` and local backends, and the portability test refuses network sockets.
