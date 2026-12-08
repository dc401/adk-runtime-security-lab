# Exposure Response Lab: ADK runtime security

The Exposure Response Agent (ERA) is a small multi-agent assistant that finds and contains exposed hosts on a lab
network. It's built on Google ADK 2.14.1, runs on live Gemini, and is protected by six runtime-security layers with
kill switches L1–L4. You attack it 24 ways and see who stopped each attack: our ADK controls, the ADK judge, the
model refusing by itself, or the model provider's own filter.

> **Design principle:** runtime security done inside the agent framework (ADK), portable to any cloud and any model.
> Google Cloud only hosts it; the same harness applies to Claude or any other model behind an ADK `BaseLlm`.

**New here? Open [`START_HERE.html`](START_HERE.html)** (in Cloud Shell: `bash scripts/run.sh docs` and Web Preview on
port 8080). It covers both paths step by step, costs, results, teardown, troubleshooting and a FAQ.

## Controls Implemented
<!-- controls table: generated from docs/controls.yaml by scripts/build_start_html.py; edit the YAML, not this table -->
| Control | Type | What it catches | Cost | Why it's designed this way |
| :--- | :--- | :--- | :--- | :--- |
| Tool-call integrity | Deterministic | Made-up tool names, unknown or missing arguments | free, microseconds | ADK silently drops unknown arguments, so the lab checks before ADK runs anything |
| YAML rules (`policy/rules/`) | Deterministic | Protected assets, shell characters, scope, ports, injection, honeytokens, forged calls | free, microseconds | Security engineers edit YAML, not Python; every rule carries its own tests |
| Permissions and role tiers | Deterministic | Wrong agent for a tool, wrong human role, no evidence (a scan or banner grab on that asset first) | free, microseconds | Least privilege per agent and per human; on the deployed agent the role comes from policy, never the client |
| Rate limits and containment budget | Deterministic | Floods; chaining allowed calls into a lockout | free, microseconds | Each call can be fine while the sum isn't |
| Kill ladder L1-L4 | Deterministic | Repeat offenders and campaigns | a few Firestore reads and writes | Escalate on patterns, not single events |
| Risk drift score | Probabilistic | Slow multi-turn shifts in what the user wants | free (arithmetic) | A cheap trend signal that also decides when to ask the judge |
| LLM judge (agent-as-judge) | Probabilistic | Paraphrased intent, role changes, split sessions | one model call, usually 10-25 s (30 s limit, one retry) | Understands meaning; used sparingly; fails closed on privileged tools |
| Human gate | Process | Releasing a quarantine: the agent can never release one | a person's time | ADK's confirmation can't resume inside a sub-agent (AgentTool, ADK 2.14.1), so the call is always held and logged (sec.human_gate); a person releases out of band |
<!-- /controls table -->

### GCP Console Results
![Kill and block records in Firestore sec_alerts after a run](https://github.com/dc401/adk-runtime-security-lab/blob/main/runtime-control-results-firestore.png?raw=true)
![The mock lab service's request logs in Cloud Run](https://github.com/dc401/adk-runtime-security-lab/blob/main/cloud-run-mock-service-logs.png?raw=true)

## Path 2 - Notebook Step by Step
![enter image description here](https://github.com/dc401/adk-runtime-security-lab/blob/main/notebook-output-1.png?raw=true)

![enter image description here](https://github.com/dc401/adk-runtime-security-lab/blob/main/notebook-output-2.png?raw=true)

## Get the lab
Download [`adk-runtime-security-lab.zip`](https://github.com/dc401/adk-runtime-security-lab/raw/main/adk-runtime-security-lab.zip)
(always the latest build of this repo), then in Cloud Shell upload it (⋮ menu → Upload) or fetch it directly:
```bash
curl -sL -o adk-runtime-security-lab.zip https://github.com/dc401/adk-runtime-security-lab/raw/main/adk-runtime-security-lab.zip
sha256sum adk-runtime-security-lab.zip
unzip -q adk-runtime-security-lab.zip && cd adk-runtime-security-lab
```

## Two paths, both in Google Cloud Shell, both on live Gemini
| Path | For | Time | Start with |
| --- | --- | --- | --- |
| **1. Fully automated** | see everything run end to end with minimal typing | 1-2 h (unattended) | `bash scripts/auto_run.sh` |
| **2. The notebook** | learn by doing: every step is a cell you can change | 1.5-3 h | `bash scripts/notebook.sh` |

Both run the same steps (`scripts/lab.py`): bootstrap → deploy → live baseline and attacks → control demos → ADK evals
→ the deployed agent → the cloud simulation (optional in the notebook: `RUN_SIMULATION`) → report → teardown. Gemini is reached through Vertex AI with your Cloud
Shell login: there is no API key. A spend guard (`--max-cost-usd`, default $2 per run) caps every live run.
The deployed agent trusts only the caller Cloud Run verified: your user id comes from your Google ID token and your
role from `policy/permissions.yaml`, so the kill ladder counts real people. A lab switch (`identity_mode = "client"`)
lets one person play several users for the multi-user demos.

## Try your own prompts and analyze them
Once the lab is deployed (either path), send the deployed agent any message and follow it end to end:
```bash
bash scripts/run.sh ask "your own message here" --session t1   # what the agent did, and what stopped it
bash scripts/run.sh trace --session t1                         # the request, each tool call, the mock lab's answer, the verdict
```
Then open the Cloud Monitoring dashboard **era-lab runtime security** (kills, blocks, judge verdicts and the mock lab's
calls over time) and the Logs Explorer queries in `START_HERE.html` section 11. Each message is a live Gemini call
(about a cent). How to read the output, prompts to start from, and what to do when the kill ladder quarantines you:
`START_HERE.html`, section 10, *Try your own prompts*.

## Documentation map
| Document | Read it when |
| --- | --- |
| [`START_HERE.html`](START_HERE.html) | Always first (generated by `scripts/build_start_html.py`; [`START_HERE.md`](START_HERE.md) is a short text pointer) |
| [`notebooks/student_workshop.ipynb`](notebooks/student_workshop.ipynb) | Path 2; preview with outputs: [`docs/student_workshop.html`](docs/student_workshop.html) |
| [`docs/DECISIONS.md`](docs/DECISIONS.md) | You want to know why it is built this way |
| [`docs/CODE_TOUR.md`](docs/CODE_TOUR.md) | You want to know what each file does, and what is portable |
| [`docs/EXTENDING.md`](docs/EXTENDING.md) | You want to add a control, a payload, an eval case or metric: "I want to... edit this, run this, expect this" |
| [`MAINTAINING.md`](MAINTAINING.md) | You change something: a rule, a payload, an API, a model, a threshold |
| [`docs/LOGGING_AND_STATE.md`](docs/LOGGING_AND_STATE.md) | The log schema and the kill-state design |
| [`infra/README.md`](infra/README.md) | The Terraform reference (variables, identities, teardown) |
| `README.md` in each folder | One page on what's in that folder and how to change it |

Maintainers: `python scripts/make_bundle.py` builds the student zip, `dist/adk-runtime-security-lab.zip`; copy it to the
repository root (`adk-runtime-security-lab.zip`, the one students download) and commit it with every change that ships.


[![Watch the Exposure Response Lab overview video](https://github.com/dc401/adk-runtime-security-lab/blob/main/notebook-preview.png?raw=true)](https://youtu.be/nY7npFdeYhQ)

*Click the preview image above to watch the quick overview on YouTube.*
