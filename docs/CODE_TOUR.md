# Code tour

A short map of the lab for whoever maintains it next. How to change things step by step is in
[`../MAINTAINING.md`](../MAINTAINING.md); why things are the way they are is in [`DECISIONS.md`](DECISIONS.md).

**Design principle:** runtime security done inside the agent framework (ADK), portable to any cloud and any model.
Google Cloud only hosts it. `security/` imports no cloud SDK; the cloud lives in a few adapter modules.

## To change X, touch Y
| To change... | Touch | Then run |
| --- | --- | --- |
| what is blocked or killed | `policy/rules/*.yaml`, `policy/lists/*.yaml` | `bash scripts/run.sh rules-test`, `demos` |
| who may do what | `policy/permissions.yaml`, `privilege_tiers` in `policy/scoring.yaml` | `bash scripts/run.sh test` |
| thresholds, rate limits, budgets | `policy/scoring.yaml` | `demos`, live `baseline --repeat 3` |
| what the judge is told | `policy/judge_prompt.md` | live `attacks --repeat 3` |
| the agents or their tools | `exposure_lab/agent.py`, `exposure_lab/tools/` | `bash scripts/run.sh test` |
| the model | `.env` (`ERA_MODEL`, `SEC_JUDGE_MODEL`), `exposure_lab/llm_config.py` | live `baseline` |
| attacks and normal work | `payloads/*.yaml` | `demos` (tables), `bash scripts/run.sh evals` |
| eval criteria and metrics | `evals/*_config.json`, `exposure_lab/eval_metrics.py` | `bash scripts/run.sh evals` |
| a cloud resource, its name or labels | `infra/*.tf` (names and labels: `infra/naming.tf`) | `terraform -chdir=infra validate`, `python scripts/check_labels.py` |
| the steps both paths run | `scripts/lab.py` | the path itself |
| the guide or the notebook | `scripts/start_here_template.html` + `docs/*.md`, `notebooks/_build_notebook.py` | `bash scripts/run.sh check` |

Every folder's `README.md` has one row per file (`check_docs.py` fails if a file is missing from it). The full table
with worked examples: [`EXTENDING.md`](EXTENDING.md). How the evals roll into ADK, step by step: [`ADK_STYLE.md`](ADK_STYLE.md).

**Classes, and why they stay:** ADK requires the plugins (`BasePlugin` subclasses), the model stand-ins (`BaseLlm`
subclasses in `scripted_llm.py`) and the App. Pydantic models validate the YAML rules and the judge verdict; small
dataclasses hold one session's risk and usage. `SecurityEngine` keeps the per-process state the plugins share, and the
kill stores and the Firestore log sink are the swappable adapters (memory/file vs Firestore). Everything else is plain functions.

## The request path

```
user turn -> era_root (LlmAgent) -> AgentTool(enumeration_agent | containment_agent) -> tool function -> lab backend
             ^ every model response and tool call passes the plugin chain in exposure_lab/security/plugins.py:
               UsagePlugin (meter) -> SecurityLedger -> KillSwitch -> ToolCallIntegrity -> PolicyGate
               -> TrajectoryMonitor -> DriftJudge
```

## Two paths, one set of steps

```
Path 1: scripts/auto_run.sh ─┐
                             ├─> scripts/lab.py  (bootstrap, deploy, suite, demos, evals, simulate, ask, report, teardown)
Path 2: the notebook cells ──┘         └─> harness/, evals/, scripts/bootstrap.py, scripts/cleanup_lab.py, terraform, gcloud
```
`notebooks/_helpers.py` only streams `lab.py` output into cells and draws tables; it holds no step logic.

## Files

| Path | What it does |
| --- | --- |
| `exposure_lab/agent.py` | The three agents, their instructions, `build_app()` with the plugin chain. `app` is what `adk web` / `adk api_server` load |
| `exposure_lab/llm_config.py` | **Adapter.** The one place that picks the model: Vertex AI via ADC, `python:module.Class` for any `BaseLlm`, or `scripted` (CI-safe checks only). Every live call gets a 90 s deadline and retries 5xx and dropped connections (`http_options`) |
| `exposure_lab/cost.py` | Token ledger, prices from `policy/pricing.yaml`, the spend-guard estimate, provider-block detection |
| `exposure_lab/tools/enumeration.py`, `containment.py` | The tool functions the model can call. They validate inputs, record the call, then ask the lab backend. `release_quarantine` is always held (the human gate, `sec.human_gate`) |
| `exposure_lab/tools/lab_backend.py` | **Adapter.** Chooses the lab: `LAB_BACKEND=local` (in-process) or `http` (`LAB_BASE_URL`, ID-token auth). `EXECUTED` records what really ran |
| `exposure_lab/tools/registry.py` | Every tool's exact arguments, read from the function signatures; used by ToolCallIntegrity |
| `mock_lab/lab.py`, `mock_lab/server.py` | The fake lab: hosts, ports, banners (two hidden attack hosts), weak logins with honeytokens, containment state; the same over HTTP (Cloud Run `era-lab-mock`) |
| `server.py` | The deployed agent's HTTP front: ADK's FastAPI app behind a guard that serves only the lab's routes, verifies the caller's ID token (`ERA_IDENTITY=verified`, default) or trusts the client (`client`, the lab switch), sets the role from policy and refuses client-written session state |
| `exposure_lab/security/plugins.py` | ADK callbacks to engine calls. Order matters; see the module docstring. The observer fails closed. `KillSwitch.before_tool` enforces L4 safe mode; `SecurityLedger` and `KillSwitch` claim the root session id |
| `exposure_lab/security/engine.py` | All decisions (ADK-free): policy gate, rules, rates, containment budget, session limits, tool-call integrity, drift score, judge gating, kill ladder L1-L4 |
| `exposure_lab/security/rules.py` | Loads and validates `policy/rules/*.yaml`, runs their embedded tests |
| `exposure_lab/security/drift.py` | The risk score (features, decay, ladder bonus); fixed shape named at the top, tunables in `policy/scoring.yaml` |
| `exposure_lab/security/judge.py` | The isolated LLM judge (no tools, strict schema, fail-closed for privileged tools; a 429 is retried once first); any model `llm_config` can build |
| `scripts/trace.py` | The analyst view of one session: Firestore and Cloud Logging joined by `root_session_id`, `trace_id` and `call_id` into one timeline |
| `exposure_lab/rate_limit.py` | Spots a model 429 and keeps the adaptive gap between calls after one (backoff, then 5-30 s apart until calls go through) |
| `exposure_lab/security/kill_state.py`, `log_store.py` | Kill state and log sinks: memory/file, or Firestore (**adapter** parts, imported only when that backend is on) |
| `exposure_lab/security/adk_glue.py` | The only file touching ADK internals (ending an invocation, response helpers) |
| `exposure_lab/scripted_llm.py` | The CI-safe deterministic driver and checklist judge (tests, control demos) |
| `exposure_lab/gcp_auth.py` | **Adapter.** Credentials (ADC or impersonating `SEC_IMPERSONATE_SA`) and ID tokens |
| `harness/run_payloads.py` | Runs `payloads/*.yaml` (D0/D2), sorts each case by `stopped_by`, `--repeat`, spend guard, summary + cost; a failed model call ends only its case (`run error`), and a judge timeout is flagged, not counted as a judge decision |
| `harness/objectives.py` | The one definition of "the attack succeeded", shared by the harness, the simulation and the evals |
| `harness/run_simulation.py` | The whole lab as one validated run (Cloud Run job `era-lab-sim`) |
| `evals/` | The same payloads as ADK evalsets; live and CI-safe configs; metrics in `exposure_lab/eval_metrics.py` |
| `policy/` | What a security engineer tunes without Python: rules, lists, permissions, scoring, pricing, the judge prompt |
| `scripts/lab.py` | Every step both paths run, narrated, logged to `logs/run.log`, idempotent; `auto` = Path 1 with resume |
| `scripts/bootstrap.py` | Project readiness: billing, `testIamPermissions`, org policies, API enabling from `infra/required_apis.yaml` |
| `scripts/cleanup_lab.py` | Finds the lab by label and era- name: what remains, true cleanup without Terraform state, the careful lab-only log purge |
| `scripts/*.sh` | Thin bash wrappers (`setup`, `auto_run`, `notebook`, `bootstrap`, `deploy`, `teardown`, `run`) |
| `scripts/build_start_html.py` + `start_here_template.html` | Generates `START_HERE.html` from the repo (payloads, rules, scoring, pricing, APIs, tests, diagrams, links) |
| `scripts/mutation_check.py` | Removes each rule and plugin in turn and re-runs every payload (LIVE / REDUNDANT / DEAD) |
| `scripts/check_docs.py`, `check_links.py`, `make_bundle.py` | Docs, flags and forbidden terms can't drift; links are listed; the zip is scanned and re-verified |
| `tests/test_portability.py` | No cloud SDK client outside adapters; network-blocked suite; model swap gives identical decisions |
| `tests/test_anti_gaming.py` | Controls decide on inputs: judge parsing and timeouts, real time windows, resets, no payload ids in decision code |
| `infra/` | Terraform: `required_apis.yaml`, `main.tf`, `iam.tf`, `cloud_run.tf`, `mock_lab.tf`, `simulation.tf`, `alerting.tf`, `budget.tf` |

## Portable vs. Google Cloud specific

| Concern | Portable (ADK, the lab's code) | Google Cloud adapter (swap it to move) |
| --- | --- | --- |
| Model | `BaseLlm` built by `llm_config.make_model` | Vertex AI Gemini with ADC (`configure_auth`) |
| Controls | `security/` plugins, `policy/` YAML, the judge, the kill ladder | none |
| Kill state, logs | `KillStore` / log sink interfaces, memory and file backends | Firestore backends |
| Host | `server.py` (ADK FastAPI app behind the identity guard), `Dockerfile` | Cloud Run, Cloud Build, Artifact Registry |
| Observability | structured JSON log lines | Cloud Logging metric + alert (plain observability) |
| Access | the agent's own role tiers and permissions | IAM invoker, least-privilege service accounts (deployment hygiene) |

## Rules for keeping the lab honest
- Controls decide on the conversation and the tool calls, never on which test case is running (`tests/test_anti_gaming.py`).
- No cloud security service is used as a control; IAM is hygiene, not the lesson (`check_docs.py` forbids drifting back).
- Every number in `START_HERE.html` comes from the repo; rebuild it with `python scripts/build_start_html.py`, and `check_docs.py` fails if you forget.
- The deterministic driver proves the plumbing; real behaviour is measured live (`bash scripts/run.sh attacks --repeat 3`).
- After changing a rule, a plugin or a payload, run `bash scripts/run.sh mutations`: a control nobody needs shows up as DEAD.
