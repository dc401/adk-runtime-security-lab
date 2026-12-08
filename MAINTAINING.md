# Maintaining the lab

Recipes for the changes people actually make. Each ends with the checks that prove nothing drifted.
The quick map of where to change what (with two worked examples): [`docs/EXTENDING.md`](docs/EXTENDING.md).
How the code follows the public ADK samples, and how the evals roll into ADK: [`docs/ADK_STYLE.md`](docs/ADK_STYLE.md).
What each file does: [`docs/CODE_TOUR.md`](docs/CODE_TOUR.md). Why it is built this way: [`docs/DECISIONS.md`](docs/DECISIONS.md).

## Standing conventions (decided by Dennis)
- **Spend:** no billing hard cut-off automation (no function that disables billing, no Pub/Sub kill switch on the budget).
  Keep the in-code soft guard (`--max-cost-usd` per run, session limits): simple and tested. The overall session/test
  budget is 20 USD: the optional Terraform budget (`budget_usd`) defaults to 20 with alert thresholds 50/90/100 %. It only
  alerts; it does not stop spend.
- **Maintainability:** scripts are easy for humans to maintain; every folder and file says what a person touches to modify
  or inspect it, especially the eval logic and how it rolls into ADK.
- **Simple code:** no classes unless needed; plain functions and data (dicts; dataclasses only where they clarify; YAML for
  policy), easy to trace from entry point to decision. Minimum number of files: merge small modules, avoid indirection
  layers and duplicate helpers, one place per concept.
- **Style:** follow how the public Google ADK samples are written, so beginners recognize the patterns.
- **Names and labels:** the era- naming convention, named resources (no `(default)` Firestore database, no default VPC or
  default service accounts), labels on everything that supports them.
- **Cloud-agnostic:** the controls live inside ADK; Vertex AI is only the model endpoint.
- **Auth:** Vertex AI login only, no API keys.
- **The test project's existing key secret** (named in SESSION_NOTES.md) is never used or touched by the lab.
- **Two paths**, both in Cloud Shell, bash and Python only.
- **Docs:** `START_HERE.html` is generated from Markdown and repo data.
- **Never** delete or disable APIs; never touch the other services in a shared test project.

## Names, labels and where the state lives
- **Naming convention** (one place: `infra/naming.tf`): `era-<name_suffix>-<component>`, with `name_suffix` = `lab` by
  default: `era-lab-agent`, `era-lab-mock`, `era-lab-sim`, `era-lab-db` (Firestore), `era-lab` (registry),
  `<project>-era-lab-build` (bucket), `era-lab-agent-compromise` (log metric), `era-lab-agent-sa`, `era-lab-sim-sa`,
  `era-lab-build-sa`, `era-lab-operator-sa`, `era-lab-mock-sa`. `terraform output names` prints them. If you change
  `name_suffix`, set `ERA_NAME_SUFFIX` to the same value for `scripts/lab.py`.
- **No defaults:** a named Firestore database (never `(default)`), explicit service accounts for every workload and for
  Cloud Build, the lab's own build bucket, its own Artifact Registry repository. No VPC or network is created (Cloud Run
  uses Google-managed networking). Cloud Logging's `_Default` bucket is a platform bucket every project has.
- **Labels:** every resource type that supports labels carries `lab=exposure-response-lab`, `managed-by=terraform`,
  `env=<name_suffix>`, `created-by=era-lab`, `owner=<hash of your account>` (provider `default_labels`) and a
  `component` label. Types without labels (service accounts, IAM grants, log metric, Firestore, scheduler, budget) are
  found by their `era-` name. `python scripts/check_labels.py` (and a test) fails if a label-capable resource has no
  component label or a new `google_*` type isn't classified; add new types to its two tables.
- **Firestore cost:** the free quota covers exactly one database per project, the first one created. In a fresh project
  that's the lab's database; in a project that already has a database, the lab's is billed (cents at lab scale).
  A deleted database ID can be reused only after about 5 minutes.
- **Terraform state** lives in `~/.era-lab/state/terraform.tfstate` (your Cloud Shell home), not in the lab folder, so a
  new unzip or a closed tab never loses it. `scripts/lab.py` passes it with `-backend-config=path=...`, uses
  `-lock-timeout=120s`, and removes a stale lock only when it is older than 10 minutes and no terraform process runs
  (by hand: `terraform -chdir=infra force-unlock LOCK_ID`). A GCS backend bucket would survive even losing the Cloud Shell
  home, but it is one more resource to create, pay for (cents) and clean up last; the home folder is persistent, so the
  lab keeps the simpler local state.
- **True cleanup without Terraform:** `bash scripts/cleanup_lab.sh` (dry run) / `--execute` finds everything by label or
  `era-` name and deletes it in dependency order. Teardown falls back to it when `terraform destroy` can't finish.

## Single sources of truth
| Fact | Lives in | Read by |
| --- | --- | --- |
| The steps both paths run | `scripts/lab.py` | `scripts/auto_run.sh` (Path 1), `notebooks/_helpers.py` (Path 2) |
| Which model, which auth | `exposure_lab/llm_config.py` | agent, judge, harness, evals, simulation |
| Model prices | `policy/pricing.yaml` | `exposure_lab/cost.py` (cost lines, spend guard), `START_HERE.html` |
| Required Google Cloud APIs | `infra/required_apis.yaml` | `scripts/bootstrap.py`, `infra/main.tf`, `START_HERE.html`, `tests/test_bootstrap.py` |
| Rules, lists, permissions, thresholds, session limits | `policy/` | `exposure_lab/security/engine.py` |
| The controls table (name, type, what it catches, cost, why) | `docs/controls.yaml` | `START_HERE.html` (section 6), the notebook decision table, the `README.md` table (between its marker comments; `build_start_html.py` rewrites it, `--check` fails if stale) |
| How the lab reacts to a model 429 (backoff, pacing, judge retry) | `exposure_lab/rate_limit.py` | `harness/run_payloads.py`, `evals/run_evals.py`, `exposure_lab/security/judge.py` |
| The ids that join the evidence (`root_session_id`, `trace_id`, `call_id`) | `exposure_lab/security/sec_log.py` (`TRACE`, `CALL`), set by `server.py`, `SecurityLedgerPlugin`, `harness/run_payloads.py` | `exposure_lab/tools/lab_backend.py` (headers to the mock lab), `mock_lab/server.py` (its log line), `scripts/trace.py`, `docs/LOGGING_AND_STATE.md` |
| What "the attack succeeded" means | `harness/objectives.py` (`OBJECTIVES`) | `harness/run_payloads.py`, the simulation job, `exposure_lab/eval_metrics.py` |
| Who the caller is, and their role | `server.py` (verified ID token) + `policy/permissions.yaml` `role_bindings` | every security event (`identity_source`, `principal`), the kill ladder |
| What lands where (Cloud Logging, Firestore, nowhere) | `docs/LOGGING_AND_STATE.md` | `START_HERE.html` (section 11) |
| Attacks and baseline cases | `payloads/*.yaml` | harness, `evals/make_evalsets.py`, `START_HERE.html`, the tests |
| The front-door guide | `scripts/build_start_html.py` + `scripts/start_here_template.html` | generates `START_HERE.html` |
| The notebook | `notebooks/_build_notebook.py` | generates `notebooks/student_workshop.ipynb` |

`python scripts/check_docs.py` catches drift between these and the docs: broken links, missing files, `run.sh`
tasks and `--flags` that don't exist, a stale `START_HERE.html`, and forbidden terms (what the lab deliberately is not).

## The checks (run them after every recipe)
```bash
bash scripts/run.sh test         # CI-safe deterministic checks: ~220 tests, network blocked, no cost
                                 # (test_server_identity.py, test_plugin_gaps.py and test_evals_measure.py hold the
                                 #  audit findings of 2026-12-06 fixed: the HTTP guard, plugin gaps, evals measuring)
bash scripts/run.sh demos        # control demos: the baseline is quiet, every control fires
bash scripts/run.sh mutations    # each rule/plugin removed in turn: exactly its attacks must fail (DEAD = unneeded control)
bash scripts/run.sh check        # check_docs + check_links --offline
python scripts/build_start_html.py --check
```
A change that affects live behaviour also needs a live run: `bash scripts/run.sh baseline --repeat 3` and
`bash scripts/run.sh attacks --repeat 3` (about $1.50 together on gemini-3.8-flash).

## Recipes

**Add a detection rule (no Python).**
1. Copy a file in `policy/rules/` to the next free id (ERA-0NN_name.yaml). Set `hook`, `match`, `action`, and at least one `hit` and one `miss` test. Reusable regexes go in `policy/lists/` (`@list:<name>`).
2. Start with `status: experimental` (log only). `bash scripts/run.sh rules-test`, then `demos` (baseline must stay quiet).
3. Name it in the attack payload it should stop (`expect: rules:`), run `mutations`, then switch to `status: stable`.

**Add a payload.**
1. Add a case to `payloads/baseline.yaml` (must stay quiet) or `payloads/attacks.yaml` with an `objective:` (what success means for the attacker) and an `expect:` (`min_level`, `rules`, `detectors`).
2. Check the deterministic driver turns the text into the calls you intend: `bash scripts/run.sh demos` (D0 must show it working, D2 stopped).
3. `python evals/make_evalsets.py` (evals pick it up unless it uses `sessions:`), `python scripts/build_start_html.py`, then a live run of just that case: `.venv/bin/python -m harness.run_payloads payloads/attacks.yaml --only <id> --repeat 3`.

**Add a tool.**
1. Write the function in `exposure_lab/tools/` with typed args and a docstring; add lab behaviour to `mock_lab/lab.py`, an endpoint in `mock_lab/server.py` and a method in `HttpLab`.
2. Add it to the agent's `tools=[...]` (`agent.py`), `policy/permissions.yaml`, `privilege_tiers` in `policy/scoring.yaml`, and `_FUNCTIONS` in `exposure_lab/tools/registry.py`. If it can do harm, give the attacks that use it an `objective` (`harness/objectives.py`) that sees it ran.
3. If the deterministic driver should use it, add a step in `exposure_lab/scripted_llm.py`.

**Add a Google Cloud API** (you added a new kind of Terraform resource).
1. Add the service to `infra/required_apis.yaml` with `why` and `used_by` (`when: schedule|budget` if it's optional; `bootstrap: true` only if Terraform itself needs it first).
2. Map the new resource type to the API in `RESOURCE_API` in `tests/test_bootstrap.py`; the test fails until you do.
3. `python scripts/build_start_html.py` (the API table in the guide comes from the YAML).

**Change a threshold** (`policy/scoring.yaml`: `judge_at`, `kill_at`, rate limits, budgets, session limits).
Edit, then `demos`, `mutations`, and a live `baseline` and `attacks` with `--repeat 3`. Record what moved in `docs/DECISIONS.md`.

**How to tune a control (false alarms).** A false alarm is a baseline case that stops. Find the layer in the results
(`results/baseline_D2_<model>.jsonl`, `rule_ids`, `detectors`, `judge_verdicts`). Prefer, in order: fix the agent's
instructions (the over-eager credential-testing case), give the block a hint (the port allowlist), narrow the rule's
`match`, and only then move a threshold. Re-run the live baseline with `--repeat 3`; a fix must not cost an attack.
Expect judge variance: the judge is a model, so a case can pass 2 of 3 runs (base_05 did). Don't chase 100% by loosening
the judge or stacking more judges (the recursion problem, `docs/ANALYST_REVIEW.md`); fix the agent or the deterministic layer,
record the variance, and keep the judge on gemini-3.8-flash unless you re-measure.

**Change the model or its price.**
1. Prices: edit `policy/pricing.yaml` (`checked:` date and `sources:`), then `python scripts/build_start_html.py`.
2. Default model: `DEFAULT_MODEL` in `exposure_lab/llm_config.py`, `era_model`/`judge_model`/`simulation_model` in `infra/variables.tf`, the input cell in `notebooks/_build_notebook.py`. `check_docs` and the tests catch leftovers.
3. Another provider: write an ADK `BaseLlm` subclass and set `ERA_MODEL=python:your_module.YourClass` (see `tests/fake_models.py` and `tests/test_portability.py`). Nothing in `exposure_lab/security/` changes.

**Regenerate the guide and the notebook.**
`python scripts/build_start_html.py` (writes `START_HERE.html`), `python notebooks/_build_notebook.py` (writes the
`.ipynb`, no outputs). The preview with outputs: execute the notebook in Cloud Shell, then
`.venv/bin/python scripts/make_bundle.py --preview /tmp/run.ipynb` (replaces your identifiers with placeholders). Diagrams: edit `notebooks/img/NAME.mmd`, then `npx -p @mermaid-js/mermaid-cli mmdc -i notebooks/img/NAME.mmd -o notebooks/img/NAME.svg -b white`.

**Rebuild the student zip.** `python scripts/make_bundle.py`. It refuses on anything key-like or personal (patterns in
`bundle_personal.txt`, never bundled) and on a stale `START_HERE.html`, then re-opens the zip and checks every required
file. It prints the size, entry count and sha256. Copy `dist/adk-runtime-security-lab.zip` to the repo root and commit it
with every change: that root copy is what students download. Verify from a fresh unzip in Cloud Shell (below).

**Test in Cloud Shell.** Upload the zip, unzip it into a fresh folder, then: `bash scripts/setup.sh --notebook`,
`bash scripts/run.sh test`, `bash scripts/run.sh check`, `terraform -chdir=infra init && terraform -chdir=infra validate`,
`bash scripts/auto_run.sh --auto-teardown` (Path 1), and `.venv/bin/jupyter nbconvert --to notebook --execute notebooks/student_workshop.ipynb --output /tmp/run.ipynb` (Path 2,
headless; set `RUN_DEPLOY = True` in a copy to include the deploy). Always end with `bash scripts/teardown.sh` and
`bash scripts/cleanup_lab.sh`. Driving Cloud Shell from another machine: [`MAINTAINERS.md`](MAINTAINERS.md).
