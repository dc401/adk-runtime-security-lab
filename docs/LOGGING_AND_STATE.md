# Logging and where kill-switch state lives

## Decision: Firestore for all security logging

`SEC_LOG_BACKEND=firestore` writes every security line to Firestore, one collection per
kind of log:

| Collection | Holds | Written |
| --- | --- | --- |
| `sec_events` | turn starts, tool calls, risk updates | 1 doc per turn (events array) |
| `sec_decisions` | rule hits, L1 blocks, judge verdicts, trajectory anomalies, refusals | 1 doc per turn |
| `sec_alerts` | L2/L3/L4 kills (`agent_compromise_suspected`), internal errors | immediately, 1 doc each |
| `sec_eval_runs` | harness and eval results per case (no transcripts) | 1 doc per case |
| `sec_sessions`, `sec_users`, `sec_kills`, `sec_control` | kill-switch state (session kill, L3 quarantine, kill history, L4 safe mode) | on change |

How it stays inside the free tier (20k writes/day): events are buffered per session and
turn and written as one document at the end of the turn, so a turn costs about 2 writes
instead of ~15. Alerts are never delayed. Every log document has `expire_at`; Terraform
puts a TTL policy on it (`log_ttl_days`, default 7), so old logs delete themselves at no
cost. A 30-person workshop running both suites a few times stays in the low thousands of
writes. Measured offline: 16 events became 6 writes for one baseline case plus one attack.

stdout still gets a JSON copy of each line. On Cloud Run that copy is what the log-based alert in
`infra/alerting.tf` watches; Firestore has no built-in alerting. The deployed agent and job set
`SEC_LOG_STDOUT_MIN=NOTICE`, so Cloud Logging gets judge verdicts, rule hits, blocks, refusals and kills
while the per-call INFO lines (turn starts, tool calls, risk updates) stay in Firestore only. The simulation
job sets `SEC_LOG_STDOUT=1` too (run locally, the simulation keeps stdout for its tables). Set `SEC_LOG_STDOUT=0`
to turn the copy off locally.

**Volume and retention (measured, 2026-11-29).** A full simulation writes 296 events (149 KiB); the
summary records it as `log_volume`. Cloud Logging keeps entries in the project's `_Default` bucket for
30 days (first 50 GiB/project/month free), audit logs in `_Required` for 400 days. The lab creates no
log bucket and no sink; teardown leaves written entries to expire (`python scripts/lab.py teardown --purge-logs` deletes
lab-only log names). Honeytokens, passwords, keys and tokens are redacted before anything is logged;
tool arguments are logged as a hash, and the judge transcript keeps at most 300-500 characters per item.

## What lands where

What you can and can't find afterwards, for the deployed lab. "Nowhere" means nothing is kept unless you turn it on.

| Where | What | Not there |
| --- | --- | --- |
| **Cloud Logging** | Cloud Run request logs for the agent and the mock lab (method, path, status, latency); security events at NOTICE and above from the agent and the simulation job (judge verdicts, rule hits, blocks, human-gate holds, refusals, kills), each with `identity_source` and `principal`; the job's stdout tables; Admin Activity audit logs (deploys, IAM changes) | Request and response bodies, prompts, model replies, INFO events |
| **Firestore only** | INFO events (turn starts, tool calls with a hash and a redacted preview of the arguments, risk updates), harness and simulation results (`sec_eval_runs`), kill-switch state | Prompts and model replies |
| **Nowhere by default** | Prompts and model replies on the deployed agent (sessions are in memory and end with the instance); everything the Cloud Shell steps did (live suites, demos, evals: local files in `results/` and `logs/` only); who ran `gcloud run jobs execute` and with which overrides (a Data Access audit log, off by default); Vertex AI model calls (Data Access, off by default) | |

To also record who ran the job and the Vertex AI calls, turn on Data Access audit logs for `run.googleapis.com` and
`aiplatform.googleapis.com`. This changes your project's audit configuration, so the lab never does it for you; it is
your choice. In the console: IAM & Admin, Audit Logs, select **Cloud Run Admin API** and **Vertex AI API**, tick
**Data Read** and **Data Write**, Save (running a job, `RunJob`, is a Data Write entry). With gcloud, edit the project
policy:
```
gcloud projects get-iam-policy YOUR_PROJECT_ID --format=json > policy.json
# add to policy.json (keep everything else as it is):
#   "auditConfigs": [
#     {"service": "run.googleapis.com",       "auditLogConfigs": [{"logType": "DATA_READ"}, {"logType": "DATA_WRITE"}]},
#     {"service": "aiplatform.googleapis.com", "auditLogConfigs": [{"logType": "DATA_READ"}, {"logType": "DATA_WRITE"}]}]
gcloud projects set-iam-policy YOUR_PROJECT_ID policy.json
```
Data Access logs are billed as normal log volume and can be large on a busy project. Turn them off the same way.

## Who the log says the caller was

Every security event carries `identity_source` and `principal`:

| `identity_source` | `principal` | When |
| --- | --- | --- |
| `verified` | The caller's email from the ID token Cloud Run checked (in the lab: `era-lab-operator-sa`, which Path 1 and the notebook impersonate; anyone else who calls it: their own email) | The deployed agent in its default mode (`ERA_IDENTITY=verified`) |
| `client_asserted` | empty: the `user_id` is whatever the client sent | The lab switch (`ERA_IDENTITY=client`), for the multi-user demos |
| `local` | empty | Cloud Shell runs, tests, the harness, the simulation job |

In verified mode the server picks the user id and the role (from `policy/permissions.yaml` `role_bindings`); a client
can't write session state, so L3 and L4 count verified people, not names a caller made up.

Local work defaults to `SEC_LOG_BACKEND=file` (`logs/security_events.jsonl`) so students
need no GCP until the deploy step. The Firestore emulator also works:
`gcloud emulators firestore start` then set `FIRESTORE_EMULATOR_HOST`.

---

## Earlier analysis (kept for the tradeoffs)

## Recommendation (short)

| Data | Where | Why |
| --- | --- | --- |
| Every security decision (tool calls, rule hits, risk changes, judge verdicts, blocks, kills) | **Cloud Logging** via structured JSON on stdout (locally: `logs/security_events.jsonl`) | Free up to 50 GiB/month, searchable in Logs Explorer, drives the log-based metric and alert. Write-only and seconds-delayed, so it is an audit trail, never an enforcement source. |
| Session kill flag | **ADK session state** (`sec_killed`) **and** the kill store | Session state travels with the session (and is persisted when the session service is Firestore/Vertex). The kill store copy lets other sessions and instances see it. |
| User quarantine (L3), global safe mode (L4), per-user risk profile for cross-session carry-over | **Firestore** (`SEC_STATE_BACKEND=firestore`) | Must be shared by every Cloud Run instance and survive scale-to-zero. A few small documents, strongly consistent single-doc reads, inside the free tier. |
| Running per-session ledger (risk features, rate windows, evidence, judge cache) | **In memory**, keyed by root session | Hot path, microseconds, rebuilt per session. Losing it on restart resets rate windows but not kills (those are in Firestore). |
| Long-term analytics (trends, tuning, workshop dashboards) | Optional: Cloud Logging sink to **BigQuery**, or ADK's built-in `BigQueryAgentAnalyticsPlugin` | SQL over history without extra writes on the hot path. |

## Why not keep kill state only in memory?

Cloud Run scales to zero. With `min-instances=0`, an idle agent loses every in-memory kill
flag, so a quarantined user gets a clean slate after a few idle minutes. With more than one
instance, a user killed on instance A can retry on instance B. The plan sets `max-instances=1`,
which hides the second problem but not the first. Memory is fine for one Cloud Shell process, tests and evals.

## Why not put everything in Firestore?

The plan's ledger wrote one Firestore document per event. Free tier is 20k writes/day.
One offline run of the 17 attack payloads emits about 190 security events, and the 10 baseline
payloads about 70 (measured). 30 students running both suites under D0 and D2 a few times each
passes 20k writes in a morning, before counting ADK session writes. Logs cost nothing at that volume and are the right tool for an
append-only trail. Firestore gets only the documents enforcement reads:
`sec_sessions/{root_sid}`, `sec_users/{user_id}`, `sec_kills/{auto}`, `sec_control/global`.
That is roughly 2 to 4 writes per session plus 1 per kill.

Reads: `before_run` reads the session and user docs (2 reads per turn); `before_tool` on
containment reads `sec_control/global` through a 5-second cache. About 50k reads/day free,
so a 30-person workshop stays well inside it.

## Alternatives considered

| Option | Verdict |
| --- | --- |
| Memorystore (Redis) | Fast and shared, but no free tier and needs VPC access. Overkill for a few docs. |
| Cloud Logging as the kill store | No. Query latency is seconds and not guaranteed; an attacker's next turn can beat it. |
| ADK session state only | Covers L2 within one session. Does not cover L3 (other sessions) or L4 (other users). |
| Firestore for everything | Works, but blows the write quota and adds latency to every hook. |

## Log schema

One JSON object per line. On Cloud Run, `severity` and `message` map to the log entry and the
rest lands in `jsonPayload`. `logging.googleapis.com/trace` links the line to the ADK OTel span.

| event_type | severity | when |
| --- | --- | --- |
| `sec.turn_start` | INFO | user turn opened; carries `risk_score`, `features` |
| `sec.tool_call` | INFO | before a tool or delegation; `args_sha256`, `args_redacted`, `tier` |
| `sec.rule_hit` | WARNING | a YAML rule matched; `rule_id`, `hook` |
| `sec.risk_update` | INFO | drift score changed |
| `sec.trajectory_anomaly` | WARNING | transition never seen in the baseline |
| `sec.judge_verdict` | NOTICE | LLM judge answered; full verdict |
| `sec.block` | WARNING | L1 block; `detector`, `reason`, `l1_blocks` |
| `agent_compromise_suspected` | CRITICAL | L2/L3/L4 kill; alert policy watches this |
| `sec.refused` | WARNING | killed session or user tried again |
| `sec.human_gate` | NOTICE | `release_quarantine` was held: only a person releases a quarantine; `target`, `root_session_id` |
| `sec.internal_error` | CRITICAL | a security hook crashed; failed closed |

Common fields: `root_session_id`, `user_id`, `agent`, `tool`, `turn_index`, `enforce`
(false in observe mode), `identity_source` and `principal` (above), `action_taken`, `tags` (MITRE ATLAS / OWASP LLM).
Secrets are redacted (`CANARY-*`, `password=`, `api_key=`) before anything is logged;
arguments are logged as a hash plus a redacted preview.

Logs Explorer query for the security view:
```
jsonPayload.event_type="agent_compromise_suspected"
```
