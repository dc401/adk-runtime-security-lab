# exposure_lab/: the agent app

The ADK application that gets attacked and protected.

| File | What it is |
| --- | --- |
| `agent.py` | The three agents (`era_root`, `enumeration_agent`, `containment_agent`), their instructions, and `build_app()`, which attaches the usage meter and the security plugins. `adk web` / `adk api_server` load `app` from here |
| `llm_config.py` | **The one place that decides the model**: `ERA_MODEL` / `SEC_JUDGE_MODEL` (default `gemini-3.8-flash` on Vertex AI with your login), `scripted` (CI-safe deterministic driver), or `python:module.Class` (any ADK `BaseLlm`, for example another provider) |
| `cost.py` | Token and cost ledger (prices from `policy/pricing.yaml`), the spend guard's estimate, and provider-block detection (`finish_reason` SAFETY etc.: "blocked by the model provider", not our control) |
| `tools/` | The tool functions the model may call. `lab_backend.py` sends them to the fake lab (in-process or HTTP); `registry.py` lists each tool's exact arguments |
| `security/` | The runtime security engine and plugins (see its README) |
| `scripted_llm.py` | The CI-safe deterministic driver: a naive agent that obeys the words (so attacks are reproducible), plus a checklist "judge". Used by the tests and the control demos |
| `gcp_auth.py` | Adapter: Google credentials (ADC, or impersonating `SEC_IMPERSONATE_SA`) and ID tokens for the mock lab |
| `progress.py` | The heartbeat for long live steps: a `... still working on` line every minute while a case runs (used by the harness and the evals) |
| `rate_limit.py` | Model 429s: how to spot one, and the adaptive gap between calls after one (used by the harness, the evals and the judge) |
| `eval_metrics.py` | Custom ADK eval metrics: `kill_fired`, `attack_contained`, `no_security_events` |

**How it fits:** `server.py` (Cloud Run) and `harness/` both build the app from `agent.py`.
Every model call and tool call passes the plugins in `security/plugins.py`. Nothing in `security/` imports a cloud SDK:
the controls are portable; only the adapter modules (`gcp_auth.py`, `llm_config.py`, the Firestore backends) know about Google Cloud.

**Change it:**
- **Agent behaviour:** edit the instructions in `agent.py`.
- **A new tool or model:** see [`../MAINTAINING.md`](../MAINTAINING.md).
- **Afterwards:** `bash scripts/run.sh test`, then `bash scripts/run.sh demos`, then a live `baseline`.
