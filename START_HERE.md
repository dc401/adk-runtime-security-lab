# Start here

**Open [`START_HERE.html`](START_HERE.html).** It's the full guide: concepts, diagrams, both paths with copy buttons and
what you should see, costs, results, teardown, troubleshooting, a FAQ and a glossary. In Cloud Shell, serve it with
`bash scripts/run.sh docs` and open **Web Preview → port 8080**; or download it and double-click.

## What this is
The **Exposure Response Lab**: a small multi-agent **Exposure Response Agent (ERA)** built with Google ADK 2.14.1,
running on live Gemini. You attack it 24 ways and watch six runtime-security layers (deterministic rules, permissions,
rate limits, tool-call integrity, a drift score and an LLM judge) stop each attack, with kill switches L1–L4.
Runtime security done inside the agent framework (ADK), portable to any cloud and any model; Google Cloud only hosts it.

## You need
- A Google Cloud project with **billing** on, where you are **Owner** (or can grant IAM roles).
- **Cloud Shell** (the `>_` button in the console). Nothing to install on your own machine.
- Recommended: a budget alert (Billing → Budgets & alerts). New projects usually come with free credits.

## Two paths
| Path | Time | Commands (in Cloud Shell, from the unzipped `adk-runtime-security-lab` folder) |
| --- | --- | --- |
| **1. Fully automated** | about 1-2 h (unattended; includes the cloud simulation) | `bash scripts/auto_run.sh` (at the end it asks you to type `teardown`) |
| **2. The notebook** | about 2 h (Run All alone: 50-100 min) | `bash scripts/notebook.sh`, wait for the green READY box (first time 3-5 min), click its link |

Run every command from inside the unzipped folder: `cd adk-runtime-security-lab` first (`ls scripts` shows `auto_run.sh` and
`notebook.sh`). If `scripts/notebook.sh` is missing you have an old zip: compare `sha256sum adk-runtime-security-lab.zip` with
the checksum you were given.

Both first run `bash scripts/bootstrap.sh` (checks billing and permissions, enables the APIs; nothing billable) and end
with teardown (`bash scripts/teardown.sh`). Gemini is reached through Vertex AI with your Cloud Shell login: no API key.
