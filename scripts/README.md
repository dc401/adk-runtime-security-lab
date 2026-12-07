# scripts/: run, deploy, inspect (bash and Python, for Google Cloud Shell)

**Both paths use the same steps.** `lab.py` holds every step once; Path 1 (`auto_run.sh`) runs them in order,
Path 2 (the notebook) calls them cell by cell.

| Script | What it does | Touches the cloud? |
| --- | --- | --- |
| `setup.sh` | Creates `.venv`, installs requirements (`--notebook` adds Jupyter) and Terraform 1.9.8 (checksum-verified) into `~/.local/bin` | no |
| `auto_run.sh` | **Path 1**: `lab.py auto` (bootstrap → deploy → live suites → control demos → ADK evals → deployed agent → simulation → report → asks before teardown). Resumes after a timeout; `--restart`, `--auto-teardown`, `--repeat N`, `--max-cost-usd X` | yes |
| `notebook.sh` | **Path 2**: sets up the venv (progress shown), stops an older notebook server, starts Jupyter on port 8080 (Web Preview's default) and prints one READY box with the link. Jupyter listens on 127.0.0.1 only, with no token (Web Preview's proxy is the lock; a token login leaves JupyterLab blank behind it). Ctrl+C stops it; safe to re-run | no |
| `bootstrap.sh` / `bootstrap.py` | Checks billing, your permissions (asks IAM) and org policies; enables every API in `infra/required_apis.yaml`, waiting until each is ready; one tiny Gemini call. Prints a green / amber / red checklist and a fallback `gcloud services enable` command. Creates nothing billable, never disables anything. `--dry-run` only checks | yes (enables APIs) |
| `lab.py` | The shared steps: `bootstrap`, `deploy`, `suite`, `demos`, `evals`, `simulate`, `ask`, `report`, `teardown`, `remains`, `auto`. Run `python scripts/lab.py --help` | yes, per step |
| `run.sh <task>` | One entry point: CI-safe `test`, `rules-test`, `mutations`, `demos`, `check`; live `baseline`, `attacks`, `attacks-d0`, `evals`; cloud `bootstrap`, `deploy`, `simulation`, `ask` (your own message to the deployed agent), `trace` (follow a session end to end), `report`, `teardown`, `remains`; `docs` (serves `START_HERE.html` on port 8080), `notebook` | per task |
| `deploy.sh` / `teardown.sh` | Shortcuts for `lab.py deploy` (a fresh install: deletes old `era-lab-*` resources first; `--keep` updates instead) and `lab.py teardown` (teardown asks you to type `teardown`; `--what-if` previews; it refuses if the plan would destroy anything the lab doesn't manage) | yes |
| `cleanup_lab.sh` / `cleanup_lab.py` | True cleanup that needs no Terraform state: finds lab resources by label (`lab=exposure-response-lab`) or `era-` name and deletes them in dependency order. Dry run by default; `--execute` asks for the project id; `--purge-logs`; `--reset-local-state`. Teardown falls back to it | reads; `--purge-logs` deletes lab-only log names |
| `status.sh` | Where is my run: state, last step, elapsed time, cost so far, what's deployed, and what to run next (resume or teardown). Path 1 runs detached; this reads `~/.era-lab/status.json` | no |
| `check_labels.py` | Fails if a label-capable Terraform resource has no component label, or a `google_*` type isn't classified | no |
| `show_results.py` | Reads Firestore: latest simulation, per-case table, kills, kill state. Read-only | reads |
| `trace.py` | `run.sh trace`: one session end to end for an analyst: Firestore and Cloud Logging joined by session, trace and tool-call id into one timeline (the request, what was asked, each tool call and the mock lab's answer, verdicts, the kill), plus the console links. Read-only | reads |
| `check_iam.py` | Lists every IAM grant of the lab and fails on anything broader than the design (deployment hygiene). `--offline` checks only `infra/*.tf` | reads (none with `--offline`) |
| `safe_mode.py` | Analyst switch: L4 safe mode status/on/off, lift a user quarantine (`--project` uses the deployed Firestore kill state) | yes |
| `mutation_check.py` | Removes each YAML rule and each security plugin in turn, re-runs every payload, and checks that exactly the attacks the payloads name for it now fail (LIVE / REDUNDANT / DEAD report) | no |
| `check_docs.py` | Links, mentioned files, `run.sh` tasks and `--flags` in every doc, and the forbidden terms (what the lab deliberately is not) | no |
| `check_links.py` | Every outbound link against `docs/links.json`. `--offline`: listed only; default: fetch and verify; `--update`: refresh | reads the web |
| `build_lab_map.py` | Generates `docs/LAB_MAP.md` (folders, file formats, where the checks hook into ADK, excerpts read from the real files). Run it before `build_start_html.py`, which includes the page | no |
| `build_start_html.py` | Generates `START_HERE.html` from `start_here_template.html` and real repo data. `--check` reports if it's stale | no |
| (`make_bundle.py --preview`) | Maintainers: an executed notebook to `docs/student_workshop.html`, with your project, account and URLs replaced by placeholders | no |
| `make_bundle.py` | Maintainers: builds `dist/adk-runtime-security-lab.zip`; refuses on anything key-like or personal, or a stale `START_HERE.html`; re-opens the zip and checks every required file | no |

Everything is bash or Python and runs in Cloud Shell. Maintainers who drive Cloud Shell from another machine: see [`../MAINTAINERS.md`](../MAINTAINERS.md).
