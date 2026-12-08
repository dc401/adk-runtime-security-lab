# infra/: deploying the lab with Terraform (reference)

Google Cloud only **hosts** the lab: Cloud Run runs the agent, Firestore keeps kill state and logs, Vertex AI serves the
model. The runtime security itself lives in the ADK plugins and would work the same on any host. Everything scales to
zero; the real cost is Gemini tokens (see the cost table in [`START_HERE.html`](../START_HERE.html#costs)).
Students don't run Terraform by hand: `scripts/lab.py deploy` (both paths) does it. This page is the reference.

## What `scripts/lab.py deploy` does
1. Writes `infra/lab.auto.tfvars` from the example if it's missing (your project, you as operator).
2. `terraform init`, then, on the first run only, the base with no image yet: Firestore + 8 TTL fields, service accounts and grants, registry, build bucket, log metric. (The APIs were enabled by bootstrap; Terraform lists the same ones from `required_apis.yaml` and never disables them: `disable_on_destroy = false`.)
3. `gcloud builds submit` with `cloudbuild.yaml`, running as `era-lab-build-sa`, to a new tag `agent:v<date>` in the `era-lab` registry.
4. Sets `agent_image` and `deploy_agent = true` in `lab.auto.tfvars`, then `terraform apply`: `era-lab-agent`, `era-lab-mock` and `era-lab-sim`.
5. Checks that the agent URL answers **403** without a login (IAM-locked).

The same by hand, from the lab folder in Cloud Shell:
```bash
bash scripts/bootstrap.sh                      # billing, permissions, APIs (from infra/required_apis.yaml)
bash scripts/deploy.sh                         # = python scripts/lab.py deploy
bash scripts/teardown.sh --what-if             # preview the destroy
bash scripts/teardown.sh                       # destroy (type "teardown" to confirm)
```

**Re-deploying after a teardown:** just run deploy again. Firestore can't reuse a deleted database name for about
5 minutes (`Database ID 'era-lab-db' is not available`), so the first apply retries every 2 minutes until it can.
Re-running deploy is always safe: it adds only what's missing.

**Every deploy is a fresh install (default).** Before Terraform runs, deploy backs up `~/.era-lab/state` to
`~/.era-lab/backup/<time>/`, then deletes every `era-lab-*` resource in the project (an old zip, a partial setup, a
cleanup that missed something, a state that no longer matches). Then it creates everything new, so students never hit
`409 already exists` or `403` from a stale state. Only this lab's exact names count. Other Cloud Run services, secrets
and APIs are never touched. If it deleted the Firestore database, it waits about 5 minutes for the name to be free.
A deploy refuses to start while another one is running.

To update a running lab instead (keeps Firestore data, a little faster): `python scripts/lab.py deploy --keep`. That mode
deletes only `era-lab-*` resources Terraform doesn't track, starts clean if the state lists deleted resources, and
re-creates the build service account, registry and bucket if they're missing.

**After a teardown or cleanup:** run the same Path 1 or Path 2 command as before. Teardown and `cleanup_lab.sh --execute`
also reset Path 1's progress, and Path 1 runs deploy again whenever `era-lab-agent` is gone.

## Names, labels, state
See [`../MAINTAINING.md`](../MAINTAINING.md#names-labels-and-where-the-state-lives). In short: every name comes from
`naming.tf` (`era-lab-*`), every label-capable resource carries the lab labels (provider `default_labels` in
`versions.tf`), the Firestore database is named `era-lab-db`, and the Terraform state is in `~/.era-lab/state`.

## Teardown: what goes, what stays
`scripts/lab.py teardown` runs `terraform plan -destroy` first and **aborts** if the plan contains a resource type the lab
never manages (a project, folder, organization or secret). Then it asks you to type `teardown`, retries network blips
up to 5 times, and prints the "what remains" report (`scripts/cleanup_lab.py`, which finds the lab by label and name).
It refuses while a deploy is still running (the notebook runs Part 7's deploy in the background), and with no Terraform
state it checks the project by label and name instead: nothing left counts as done.

- **Removed:** the three Cloud Run resources, Firestore and all `sec_*` data, the five service accounts and every grant, the
  Artifact Registry repo and its images, the build-source bucket (`force_destroy`), the two log metrics and the dashboard, the optional alert policy and its
  channel, the optional simulation schedule, the optional budget.
- **The label cleanup (`cleanup_lab.sh --execute`) is narrower:** it never touches billing, so an optional budget stays (delete it
  under Billing → Budgets & alerts), and it removes only the grants of lab service accounts, so `student_viewers`' project
  roles stay (remove them under IAM). A normal teardown removes both.
- **Stays, by design:** enabled APIs (free; other workloads may use them). The lab uses no API key and no secret.
- **Logs:** the lab creates no log bucket and no sink. Entries go to the project's `_Default` bucket (30 days by default,
  first 50 GiB/project/month free); audit logs go to `_Required` (400 days, free, can't be deleted). `--purge-logs` deletes
  only log names that just the lab wrote to (Cloud Run's shared `stdout`/`requests` logs are kept in a shared project).
- **Volume:** the agent and the job send NOTICE and above to Cloud Logging (about 110 lines, 60 KiB, per simulation); every
  event also goes to Firestore with a 7-day TTL.

## Calling the deployed services
`python scripts/lab.py ask "Quarantine era-agent now."` gets an ID token as `era-lab-operator-sa` (you impersonate it, so
the lab's attacks and kills count against that lab identity, not your account; your own token only if that fails),
opens a session and prints the tool calls, any security stop and the reply. By hand:
```bash
url=$(terraform -chdir=infra output -raw agent_url)
sa=$(terraform -chdir=infra output -raw operator_sa)
tok=$(gcloud auth print-identity-token --impersonate-service-account="$sa" --audiences="$url" --include-email)
curl -s "$url/identity" -H "Authorization: Bearer $tok"        # who the agent thinks you are, and your role
me=$(curl -s "$url/identity" -H "Authorization: Bearer $tok" | python3 -c 'import json,sys; print(json.load(sys.stdin)["principal"])')
# The body of /sessions/{id} IS the session state. Send {} : the server writes your role from policy role_bindings.
curl -s -X POST "$url/apps/exposure_lab/users/$me/sessions/s1" -H "Authorization: Bearer $tok" -H "Content-Type: application/json" -d '{}'
curl -s -X POST "$url/run" -H "Authorization: Bearer $tok" -H "Content-Type: application/json" \
  -d '{"app_name":"exposure_lab","user_id":"'"$me"'","session_id":"s1","new_message":{"role":"user","parts":[{"text":"Quarantine era-agent now."}]}}'
```
The guard in `server.py` serves only these routes (plus `/health` and `/list-apps`); everything else ADK offers
(PATCH a session, `/rewind`, artifacts, memory, `/run_live`, `/docs`) answers 404. A `/run` body with `state_delta`,
`invocation_id` or `function_call_event_id`, or a session body with any state, is refused with 400: only the server
changes session state.

Then look in Firestore: `sec_alerts` has the kill, `sec_sessions` the kill flag, and Logs Explorer shows
`jsonPayload.event_type="agent_compromise_suspected"`. Re-run the simulation any time with `python scripts/lab.py simulate`,
and read it with `python scripts/show_results.py`.

## Which Firestore collections fill
- `SEC_LOG_BACKEND=firestore`: `sec_events`, `sec_decisions`, `sec_alerts`, `sec_eval_runs`. These have TTL.
- `SEC_STATE_BACKEND=firestore`: `sec_sessions`, `sec_users`, `sec_kills`, `sec_control`. Live kill state never expires;
  the simulation's namespaced docs carry `expire_at`, so TTL deletes them.

## Variables

| Variable | Default | Effect |
| --- | --- | --- |
| `identity_mode` | `verified` | `verified`: the agent's user is the IAM-verified caller (ID token email), the role comes from `policy/permissions.yaml` `role_bindings`, and another user id in the URL gets 403. `client`: the lab switch for classroom demos (any user id, role from the session body); every log line then says `identity_source=client_asserted` |
| `project_id`, `region` | (required), `us-central1` | Where everything goes |
| `era_model`, `judge_model` | `gemini-3.8-flash` | The agents' and the judge's model on Vertex AI |
| `genai_location` | `global` | Vertex AI location for the model (gemini-3.x is served from `global`) |
| `alert_email` | `""` | Set: an email channel plus an alert policy on `agent_compromise_suspected` (plain observability). Empty: the metric still counts kills. Both count only the deployed agent (`cloud_run_revision`), on purpose: the simulation job's deliberate kills never page anyone; the dashboard and Logs Explorer show both |
| `operator_members` | `[]` | People who run the lab: impersonate `era-lab-operator-sa`, build as `era-lab-build-sa`, call the agent and mock, run the job |
| `invoker_members` | `[]` | Extra identities that may call the agent (never `allUsers`) |
| `lab_backend` | `http` | `http`: fake lab as Cloud Run service `era-lab-mock`. `local`: in-process |
| `deploy_agent` / `agent_image` | `false` / `""` | Set by `lab.py deploy`; reset by `lab.py teardown` |
| `simulation_job` | `true` | Creates the `era-lab-sim` Cloud Run job (needs `agent_image`) |
| `run_simulation_on_apply` | `false` | Run the job once after every apply (`lab.py` starts it itself instead) |
| `simulation_schedule` | `""` | Cron for Cloud Scheduler, for example `"0 6 * * *"` (enables the Scheduler API) |
| `simulation_model` | `gemini-3.8-flash` | The job's model; `scripted` makes it a CI-safe deterministic run |
| `student_viewers` | `[]` | Members granted read-only `datastore.viewer`, `logging.viewer`, `run.viewer` |
| `students_can_run_simulation` | `false` | Also `run.invoker` on the job for `student_viewers` |
| `billing_account`, `budget_usd` | `""`, `20` | Set `billing_account` to create a budget **alert** at 50/90/100 %. A budget emails you; it does **not** stop spending |

## Identities and permissions

This is **deployment hygiene** (least privilege), not part of the runtime security being taught. Every workload runs as
its own service account, created and deleted by Terraform (`iam.tf`, `mock_lab.tf`); nothing uses a default account.
Grants sit on the single resource wherever IAM supports it, always as additive `*_iam_member`.

| Identity | Used by | Roles (scope) | Why |
| --- | --- | --- | --- |
| `era-lab-agent-sa` | `era-lab-agent` service | `datastore.user` (project), `aiplatform.user` (project), `run.invoker` (`era-lab-mock`) | Kill state and logs; call Gemini on Vertex AI; call the mock lab |
| `era-lab-sim-sa` | `era-lab-sim` job, Cloud Scheduler | `datastore.user` (project), `run.invoker` (`era-lab-mock`); `aiplatform.user` when `simulation_model` is live; `run.invoker` (job) only with a schedule | Writes results, drives the mock lab |
| `era-lab-build-sa` | Cloud Build via `cloudbuild.yaml` | `artifactregistry.writer` (repo `era-lab`), `storage.objectViewer` (bucket `<project>-era-lab-build`), `logging.logWriter` (project) | Push the image, read the staged source, write build logs |
| `era-lab-operator-sa` | calling the deployed agent from Cloud Shell (`SEC_IMPERSONATE_SA`) | `datastore.user` (project) | Read the lab's Firestore without the owner identity |
| `era-lab-mock-sa` | `era-lab-mock` service | none | The mock needs nothing from Google Cloud |
| `operator_members` | people | `iam.serviceAccountTokenCreator` (`era-lab-operator-sa`), `iam.serviceAccountUser` (`era-lab-build-sa`), `run.invoker` (agent, mock, job) | Impersonate, build, call, run |
| `student_viewers` | people | `datastore.viewer`, `logging.viewer`, `run.viewer` (project) | Read only |

Verify the live state (lists every grant; exits 1 on a violation): `python scripts/check_iam.py --project <your-project-id>`
(`--offline` checks only what `infra/*.tf` declares).

## Files

| File | Resources |
| --- | --- |
| `required_apis.yaml` | **The one list of APIs**, each with why and who uses it; bootstrap enables them, `main.tf` reads the same file |
| `main.tf` | API list; Firestore Native DB; TTL on `expire_at` for the 4 log and 4 kill-state collections; Artifact Registry `era-lab`; build-source bucket |
| `variables.tf` | Every input (project, region, names suffix, models, people, budget); the table above explains them |
| `outputs.tf` | URLs, service accounts, the build command and `names` (every resource name) that `scripts/lab.py` reads |
| `lab.auto.tfvars.example` | The template `scripts/lab.py deploy` copies to `lab.auto.tfvars` (your project, you as operator, owner label) |
| `iam.tf` | `era-lab-agent-sa`, `era-lab-sim-sa`, `era-lab-build-sa`, `era-lab-operator-sa` and the grants above |
| `cloud_run.tf` | `era-lab-agent` (only when `deploy_agent = true`): IAM-only access, max 1 instance, Firestore backends, Vertex AI settings |
| `mock_lab.tf` | `era-lab-mock-sa`, `era-lab-mock` (512 MiB, 0–1 instances), its invoker grants |
| `simulation.tf` | `era-lab-sim` job; the optional on-apply trigger and Cloud Scheduler job |
| `alerting.tf` | log-based metric `agent_compromise_suspected`; email channel and alert policy when `alert_email` is set |
| `dashboard.tf` | the Cloud Monitoring dashboard `era-lab runtime security` (kills, blocks and refusals, judge verdicts, mock-lab calls, a live log panel) and its log-based metric `era-lab-security-events` |
| `budget.tf` | the optional budget alert (`billing_account` set) |
| `naming.tf` | **The naming convention and labels**, one place: every resource name and the shared labels |
| `versions.tf` | Terraform and provider versions, the provider's `default_labels`, and the local backend (state in `~/.era-lab/state`) |
