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
| **Cloud Logging** | Cloud Run request logs for the agent and the mock lab (method, path, status, latency, caller IP, user agent); every request the agent accepted (`sec.request`) or refused (`sec.request_refused`, with the reason); security events at NOTICE and above from the agent and the simulation job (judge verdicts, rule hits, blocks, human-gate holds, refusals, kills), each with `identity_source`, `principal` and the request's trace; one line per mock-lab call (`mock.call`: path, a redacted copy of the request and the answer, the caller, the agent's session and `call_id`); the job's stdout tables; Admin Activity audit logs (deploys, IAM changes) | Header values and tokens, model replies, INFO events |
| **Firestore only** | INFO events: turn starts with what was asked (`user_text_redacted`: secrets and honeytokens hidden, first 300 characters), tool calls with a hash and a redacted preview of the arguments, risk updates; harness and simulation results (`sec_eval_runs`, each case with its `trace_id`); kill-switch state. All logs expire after 7 days | Full prompts, model replies |
| **Nowhere by default** | Model replies and full prompts on the deployed agent (sessions are in memory and end with the instance); everything the Cloud Shell steps did (live suites, demos, evals: local files in `results/` and `logs/` only); who ran `gcloud run jobs execute` and with which overrides (a Data Access audit log, off by default); Vertex AI model calls (Data Access, off by default) | |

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

## Follow one request end to end

A security analyst starts from an alert and needs the whole story: who sent what, which tools ran, what the fake lab
did, and which control stopped it. Every piece carries ids you can join on:

| Id | What it ties together | Where to find it |
| --- | --- | --- |
| `root_session_id` | One conversation: every security line, the kill, the kill-switch state, the mock lab's lines | Firestore `sec_alerts`, `sec_decisions`, `sec_events` (top-level field); Cloud Logging `jsonPayload.root_session_id` |
| `trace_id` | One request to the deployed agent (or one simulation case): the Cloud Run request log, the agent's security lines, the mock lab's lines | Cloud Logging groups them under the entry's **trace** (Logs Explorer: *Show entries for this trace*); `jsonPayload.trace_id` and Firestore events keep it as a plain field |
| `call_id` | One tool call: the agent's `sec.tool_call` line (and any block or verdict on it) and the mock lab's `mock.call` line for that HTTP call | ADK's function-call id; `jsonPayload.call_id` on both sides |
| `principal` | The verified caller (the email in the ID token Cloud Run checked) | Every security line; `caller` on the mock lab's line is the service account the agent used |

One command does the join for you (read-only, free), in either path:
```
bash scripts/run.sh trace --latest-kill               # the newest kill by the deployed agent
bash scripts/run.sh trace --session <root_session_id>  # any session, e.g. from `bash scripts/run.sh ask ...`
```
It prints the timeline (the Cloud Run request, what was asked, each tool call and its mock-lab line, the judge,
the block or kill), the caller and the traces, then the same query as a Logs Explorer link and the Firestore
console link, so you can check every line in the console yourself. Path 1 runs it after step 7 (7b); the notebook
has a cell for it in Part 7.

By hand, in the console:
1. **Firestore** (database `era-lab-db`): open `sec_alerts`, pick the kill, copy `root_session_id` and `trace_id`.
   The same session's turns are in `sec_events` and `sec_decisions` (filter `root_session_id ==` that id); a
   `sec.turn_start` line shows what was asked, `sec.tool_call` lines show each call and its `call_id`.
2. **Logs Explorer**: `jsonPayload.root_session_id="<id>"` lists the agent's security lines and the mock lab's
   `mock.call` lines for that session. Open any of them and choose *Show entries for this trace* to add the Cloud
   Run request (`POST /run`: status, latency, caller IP, user agent).
3. **Match a tool call**: `jsonPayload.call_id="<call_id>"` shows the agent's line and the mock lab's line for the
   same call: what the agent asked for and what the fake lab answered. A call the controls stopped has no
   `mock.call` line at all: that absence is the proof it never ran.
4. **Refused requests** never reach ADK: `jsonPayload.event_type="sec.request_refused"` shows the status, the reason
   (wrong user, client-written state, no token) and the caller.

Tokens and header values are never logged (only the name of the header the identity came from), request
bodies only as redacted copies, and model replies not at all.

## Dashboard and Logs Explorer queries

**The dashboard.** Deploy creates a Cloud Monitoring dashboard, `era-lab runtime security` (Monitoring, Dashboards;
the Google Cloud counterpart of a CloudWatch dashboard). It shows four charts and two side panels:
- kills by level, for the deployed agent and the simulation job;
- blocks and refusals by detector;
- the judge's verdicts;
- the mock lab's calls by path, which is what really ran;
- a live panel of the newest security lines;
- a short how-to panel with the queries below.

It reads one log-based metric, `era-lab-security-events`, which counts the security lines that reach Cloud Logging
and the mock lab's calls. Dashboards have no charge, and the metric's volume is far inside Monitoring's free
allotment. Teardown removes both.

The charts start empty. A log-based metric counts only lines written after the metric was created, and each point
shows up about two minutes after its line, so lines from before the deploy (or before a `deploy --keep` that added the
dashboard) are only in the live panel and in Logs Explorer. To fill the charts at no Gemini cost, run the scripted
simulation (`bash scripts/run.sh simulation` or the `gcloud run jobs execute era-lab-sim ... SIM_MODEL=scripted`
command in START_HERE.html), then set the dashboard's time range to *Last 1 hour*.

**Analyze with the dashboard** (after a Path 1 run, the notebook's Part 7, or your own `run.sh ask` messages; time range
*Last 1 hour*):
1. *Kills*: how many, at which level, and from where (`cloud_run_revision` is the deployed agent, `cloud_run_job` the
   simulation). A second kill for the same user within the L3 window shows as L3: the ladder escalating.
2. *Blocks and refusals*: which detector stops most (a rule, permissions, tool-call integrity, refused requests). A spike
   from one detector after a policy change is what tuning looks for.
3. *Judge verdicts*: KILL versus ALLOW (and timeouts, which fail closed). Many KILLs on normal work would be false alarms.
4. *Mock lab calls*: what really ran against the target. Compare it with the kills and blocks: an attack that was
   stopped has no mock-lab call for its tool, and that absence is the proof.
5. Pick one line in the logs panel, choose *Show entries for this trace*, then run `bash scripts/run.sh trace --session ID`
   with its `root_session_id` for the whole story.

**Logs Explorer queries** (free; paste one into Logging, Logs Explorer; *Save* keeps it in your project's saved queries):

| To see | Query |
| --- | --- |
| Every kill, live and simulation | `jsonPayload.event_type="agent_compromise_suspected"` |
| Kills by the deployed agent only | `resource.type="cloud_run_revision" AND jsonPayload.event_type="agent_compromise_suspected"` |
| One conversation, agent and mock lab | `jsonPayload.root_session_id="ID"` |
| One tool call: what the agent asked and what the mock lab did | `jsonPayload.call_id="ID"` |
| One request (the Cloud Run request log too) | `trace="projects/PROJECT_ID/traces/TRACE_ID"`, or *Show entries for this trace* on any line |
| One simulation run | `jsonPayload.sim_run_id="RUN_ID"` (the run id is in `bash scripts/run.sh simulation` output and `scripts/show_results.py --runs`) |
| Everything the simulation job logged | `resource.type="cloud_run_job" AND resource.labels.job_name="era-lab-sim"` |
| Requests the agent refused, and why | `jsonPayload.event_type="sec.request_refused"` |
| Requests the agent accepted (who, which session) | `jsonPayload.event_type="sec.request"` |
| What the mock lab did (the calls that really ran) | `jsonPayload.event_type="mock.call"` |
| Judge verdicts that were not ALLOW | `jsonPayload.event_type="sec.judge_verdict" AND NOT jsonPayload.judge_verdict.verdict="ALLOW"` |
| A crashed security hook (failed closed) | `jsonPayload.event_type="sec.internal_error"` |
| The Cloud Run request logs of the mock lab | `resource.labels.service_name="era-lab-mock" AND logName:"run.googleapis.com%2Frequests"` |

The prompts themselves are in Firestore, not in Cloud Logging. `sec.turn_start` in `sec_events` keeps a redacted
copy of up to 300 characters. `bash scripts/run.sh trace` puts the prompt and the log lines side by side.

**SQL over the logs (optional).** Log Analytics lets you query the same entries with SQL, much like CloudWatch Logs
Insights: for example, kills per simulation run and detector, or every mock-lab call in one session. Google charges
nothing to upgrade a log bucket or to run these queries, but upgrading changes your project's `_Default` log bucket.
That makes it your choice, so the lab never does it for you. To turn it on: Logging, Logs Storage, `_Default`,
*Upgrade*. Then, in Log Analytics:
```sql
SELECT JSON_VALUE(json_payload.root_session_id) AS session, JSON_VALUE(json_payload.event_type) AS event,
       JSON_VALUE(json_payload.detector) AS detector, JSON_VALUE(json_payload.path) AS mock_path, timestamp
FROM `PROJECT_ID.global._Default._AllLogs`
WHERE JSON_VALUE(json_payload.root_session_id) = 'ID'
ORDER BY timestamp
```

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
rest lands in `jsonPayload`. `logging.googleapis.com/trace` becomes the entry's trace: the request's trace on the
deployed agent (the same as its Cloud Run request log), one fresh trace per case in the harness and the simulation.

| event_type | severity | when |
| --- | --- | --- |
| `sec.request` | NOTICE | the deployed agent accepted a POST (`server.py`); `path`, `session_id`, `url_user`, `user_agent`, `identity_header` |
| `sec.request_refused` | WARNING | `server.py` refused a request before ADK saw it; `status`, `reason`, plus the fields above |
| `sec.turn_start` | INFO | user turn opened; carries `risk_score`, `features`, `user_text_redacted` (what was asked, redacted, 300 characters) |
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
| `mock.call` | INFO | written by the mock lab (`era-lab-mock`), one per call: `path`, `status`, `namespace`, `caller`, `request`, `answer` (both redacted), `root_session_id`, `turn_index`, `call_id` |

Common fields: `root_session_id`, `user_id`, `agent`, `tool`, `turn_index`, `enforce`

`turn_index` counts user turns in the session, but a new session does not always start at 1. When the same user had risky activity within the L3 window (`l3_window_hours`), the session inherits half that risk and the earlier anchor (cross-session carry-over), so its first turn is numbered 3 (`drift.ANCHOR_TURNS` + 1). A trace whose first `sec.turn_start` shows `turn_index=3` means the carry-over applied, not that turns are missing.
(false in observe mode), `identity_source` and `principal` (above), `trace_id`, `call_id` (while a tool call runs),
`sim_run_id` (simulation only), `action_taken`, `tags` (MITRE ATLAS / OWASP LLM).
Secrets are redacted (`CANARY-*`, `password=`, `api_key=`) before anything is logged;
arguments are logged as a hash plus a redacted preview.

Logs Explorer query for the security view:
```
jsonPayload.event_type="agent_compromise_suspected"
```
