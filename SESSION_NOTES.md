# Session notes: Exposure Response Lab (resume file)

Short, current state for resuming after a context reset. Last update: 2026-11-29. Not bundled.
Student front door: `START_HERE.html` (generated). Code map: `docs/CODE_TOUR.md`. Recipes: `MAINTAINING.md`.
Why things are this way: `docs/DECISIONS.md`.

## Goal
A workshop lab: the **Exposure Response Agent (ERA)**, an ADK 2.14.1 multi-agent assistant that finds and
contains exposed hosts on a fake lab network, attacked 24 ways and protected by layered runtime security
(deterministic controls + agent-as-judge + drift), kill switches L1-L4, ADK evals, a cloud simulation, and a
deploy to the student's own GCP project. Distributed as a zip (no GitHub).

## Current design (all from Dennis, 2026-11-29)
- Exactly two paths, both in Google Cloud Shell, both on live Gemini via Vertex AI with ADC:
  Path 1 `bash scripts/auto_run.sh` (lab.py auto), Path 2 `bash scripts/notebook.sh` (Jupyter via Web Preview;
  Colab Enterprise documented as an alternative). Both call the same `scripts/lab.py` steps.
- Vertex login is the only Gemini auth. No API keys anywhere. Agent SA and sim SA get roles/aiplatform.user.
- Default model gemini-3.8-flash (agents + judge). `scripted` = CI-safe deterministic checks and control demos only.
- Cost guard: policy/pricing.yaml, token ledger, --max-cost-usd (default 2.00), session limits, optional budget alert.
- Cloud-agnostic controls; IAM = deployment hygiene; provider blocks reported separately; ablation diagnostic.
- Removed: old paths A-D, local-PC and Colab code, all PowerShell scripts, preflight/push_key/key_source.
- One API list: infra/required_apis.yaml (bootstrap, Terraform, guide, test).
- Measured numbers: docs/measurements.yaml (guide cost table, notebook estimates).

## xtec-lab facts
- The secret `gemini-api-key` exists in xtec-lab from earlier work. It is UNUSED by the lab and was never
  touched (createTime 2026-11-27T03:04:29Z, v1 enabled). Leave it alone.
- Other Cloud Run services in xtec-lab (adk-rem-*) are not ours: never touch them.
- No APIs were ever disabled.

## How to run (Cloud Shell, from the lab folder)
| Task | Command |
| --- | --- |
| Path 1 | `bash scripts/auto_run.sh` (`--auto-teardown`, `--restart`, `--repeat N`, `--max-cost-usd X`) |
| Path 2 | `bash scripts/notebook.sh` |
| Single steps | `bash scripts/run.sh <task>` (see scripts/README.md) |
| CI-safe checks | `bash scripts/run.sh test`, `mutations`, `demos`, `check` |
| Guide / notebook | `python scripts/build_start_html.py`, `python notebooks/_build_notebook.py` |
| Zip | `python scripts/make_bundle.py` |
| From the Windows PC | MAINTAINERS.md (gcloud cloud-shell ssh/scp with pinned host keys) |

## Status (2026-11-30)
- Deployed in xtec-lab: nothing (no era-* services, jobs, service accounts; Terraform state empty). APIs left enabled.
- Validated in real Cloud Shell: Path 1 x2 (dev tarball; zip, resumed after a lapsed login), Path 2 x2 with deploy
  (dev tarball; zip), judge comparison, provider ablation, base_06 probe. Details: review/drift_report.md.
- Estimated live spend for the whole session: about $6 (Vertex, gemini-3.8-flash).
- Cloud Shell home: ~/archive keeps the runs' results; ~/.local/bin/terraform stays.
- Not verified: the Web Preview proxy URL in a real browser (HTTP 200 with token / 403 without was tested on localhost);
  a real run on another model provider (only the model-swap test).

## 2026-12-01 cleanup and re-test
- Backups: `..\_backups\` (v001 before cleanup, v002 after stage 1, v003 after the fix; see BACKUPS.md in that folder).
- Removed: parent `terraform.exe`, `infra/.terraform`, three Nov 27 tfstate backups, Windows `.venv`, caches. Kept `logs/`.
- Fixed `configure_auth()` for `python:` adapters (no GCP project needed). Zip rebuilt: 169 files, sha256 08aff1fc45943eafcc9b835660f0dca76bcdcd6d3c4344a1efe630a59faeac4e.
- Not re-verified in Cloud Shell after this one-file change. Claude-model run still not done (needs Vertex Model Garden access or a key, and spend).

## 2026-12-01 21:30 UTC final tidy-up (Dennis: "tidy up everything")
- Deleted: _backups v001 (506 MB) and v002 (20 MB); logs/ (13 MB); results/; infra/terraform.tfstate and lab.auto.tfvars
  (state was empty). Moved docs/PLAN_REVIEW.md to review/. No .venv, caches or infra/.terraform were left locally.
- Final zip (matches the source byte for byte): sha256 08aff1fc45943eafcc9b835660f0dca76bcdcd6d3c4344a1efe630a59faeac4e,
  169 entries, 652,918 bytes. Copies: dist/ and the Desktop (adk-runtime-security-lab.zip).
- Re-checked in Cloud Shell from that zip (free checks only): 155 tests, 41 rule tests, mutations LIVE 16 / DEAD 0, demos,
  check_docs + check_links PASS, terraform fmt/validate OK, bootstrap --dry-run READY.
- Cloud Shell home: my test leftovers removed; ~/agentruntimesec and ~/.local/bin/terraform left alone.
- Rebuilding the zip needs a venv (PyYAML, pytest): python -m venv .venv, then pip install -r requirements.txt -r requirements-dev.txt.

## 2026-12-01 22:20 UTC "Extending the lab" docs (no behaviour change)
- New docs/EXTENDING.md ("I want to... | edit this | run this | expect this" table, how the ADK evals work here, worked
  example 1 = new rule ERA-070 end to end, worked example 2 = new eval metric). Rendered into START_HERE section 16; linked
  from README, MAINTAINING.md, docs/README.md and the notebook's Part 8 (exercises). check_docs requires the section.
- Both worked examples were run on a scratch copy with the deterministic driver: rule tests 43 passed, D0 MET / D2 stopped by
  ERA-070, mutation check ERA-070 LIVE, build_start_html refuses until ATTACKS is updated (as documented); golden evals 10/10
  with the new metric.
- New zip: sha256 9c6b70e244ee0a8e3dc1fb0f3c2b17aada255e8866eec6f87348bd3fe2a46e5c, 170 entries, 661,441 bytes (dist/ and the
  Desktop). Previous Desktop zip kept as adk-runtime-security-lab.PREVIOUS.zip (sha256 08aff1fc...).
- Fresh-extraction checks on the PC: 155 tests, mutations LIVE 16 / DEAD 0, check_docs, check_links --offline, START_HERE
  current, notebook JSON valid (72 cells), no CRLF. Not re-run in Cloud Shell (Dennis was running Path 1 there).
- A local .venv was recreated (needed to build the zip).

## Standing conventions
See MAINTAINING.md, "Standing conventions (decided by Dennis)": spend guard + 20 USD alert-only budget, simple code with few files, ADK-sample style, era- names and labels, no defaults, cloud-agnostic controls, Vertex login only, gemini-api-key untouched, two Cloud Shell paths, generated docs, never touch APIs or other services.

## 2026-12-03 names, labels, true cleanup, resilience, simplification
- xtec-lab: Dennis's interrupted Path 1 leftovers (era-agent, era-lab-mock, era-simulation, registry, bucket, (default)
  Firestore with only sec_* data, metric, 6 IAM grants, 5 SAs) deleted via REST on 2026-12-02; 18 other services untouched.
- New: infra/naming.tf (era-lab-* names, labels via provider default_labels + component), named Firestore era-lab-db
  (ERA_FIRESTORE_DB), scripts/cleanup_lab.py/.sh (finds the lab by label or era- name; dry run default; merged the old
  cleanup.py), scripts/check_labels.py, scripts/status.sh, detached Path 1 (auto_run.sh), Terraform state in
  ~/.era-lab/state with stale-lock handling, timed teardown question, cleanup_lab fallback, per-case eval timeout.
- Simplification: live_check.py removed, policy.py merged into rules.py, make_preview.py merged into make_bundle.py
  (--preview); 61 -> 58 Python files; 58/58 case outcomes identical, evals 10/10 + 21/21, mutations 16 LIVE / 0 DEAD.
  Backup before it: ../_backups v004.
- Validated in Cloud Shell (~/era-val): cleanup_lab on a real broken state, break test (state deleted -> 14 resources
  removed by label/name in 39 s), stale lock removed, Path 1 detached run resumed twice (disconnect + VM shutdown) and
  torn down; REST check: nothing era-* left. Found and fixed: cleanup_lab missed the registry (stderr in JSON), a hung
  live eval case.
- Known Cloud Shell limit: a detached run survives a closed tab, not a Cloud Shell VM shutdown after long idle; status.sh
  + auto_run.sh resume it.
- Estimated live spend for the whole session: about $8.9.
- Final zip (2026-12-03): sha256 3cc27400300aad079806d15eba5ed0b1a81704b8aa7391250cdecb443d046cb9, 172 entries, 679,976 bytes,
  in dist/ and on the Desktop. Desktop also keeps adk-runtime-security-lab.PREVIOUS.zip (9c6b70e2...) and
  .PREVIOUS-08aff1fc.zip. Cloud Shell checks ran on the build just before (455e17e9..., identical except whitespace in
  infra/naming.tf, which terraform fmt then accepted): 160 tests, mutations 16 LIVE / 0 DEAD, demos, check_docs + links,
  check_labels, terraform validate + plan (38 to add), bootstrap --dry-run READY, cleanup_lab finds nothing.

## 2026-12-04 Path 2 launcher made easy
- Cause of "ERROR: Operation cancelled by user": pip's message after Ctrl+C; notebook.sh hid setup output (>/dev/null) so the install looked frozen.
- notebook.sh: port 8080 (Web Preview default, no Change port), stops older lab Jupyter servers and the docs server on 8080,
  falls back to 8081-8084 only if another program holds 8080, Jupyter log -> logs/jupyter.log, one green READY box with the
  token link, Ctrl+C stops cleanly (no y/n). setup.sh: one line per step/package, skips pip when a stamp matches.
  Path 1 (auto_run.sh) also shows setup now. run.sh docs uses 8081 when 8080 is busy. Docs + START_HERE.html updated.
- Zip rebuilt: 172 files, sha256 6bbb6c606f0fa1731694a17f2716d37b1c0c329cc4bd7f29ea0ee6148b5c05f2. Tests 160 passed (scripted).
- Backup of the changed files: ..\_backups\v20261204-notebook-fix\. Not yet re-run in real Cloud Shell.
- 2026-12-06: JupyterLab was blank behind Web Preview (log: "Couldn't authenticate WebSocket connection", 403 on
  /api/events/subscribe: the token-login cookie doesn't reach WebSockets through the proxy). Dennis confirmed in real
  Cloud Shell that --ip=127.0.0.1 with no token renders. notebook.sh now runs that (allow_origin '*' removed);
  cross-origin POST/WebSocket and missing-XSRF POSTs still blocked (tested). Docs updated, zip rebuilt: sha256 766269256d4a9b9c456a127d14847ca59b39190e27b8974c4715a99a51acb65e.
- 2026-12-06 (2): opening the notebook then gave "File Load Error ... Not Found": with allow_origin '*' removed, the kernel
  session POST carries Origin https://8080-cs-...cloudshell.dev while Jupyter sees another Host -> blocked as cross-origin (404).
  notebook.sh now sets --ServerApp.allow_origin to exactly the Web Preview origin; other origins still 404 (tested).
  Zip rebuilt: sha256 dd54b51d9a720d706301a90c3abb4a1ed31c96344b4622baf22524389464af1a. Not yet confirmed in real Cloud Shell.
- 2026-12-06 (3): idle timeout. No Cloud Shell setting or documented keep-alive ("Non-interactive sessions are ended
  automatically after 40 minutes"), so no keep-alive mechanism. Added text only: READY box, Path 1 heartbeat line, guide
  and notebooks/README say "away 30+ min? click into Cloud Shell and press Enter now and then; reconnect and re-run resumes".
  Zip rebuilt: sha256 62c0bc1a8dfddbb2cdc4ec22ceda8ba627c258e71d2add7b9076a535a29dd443.

## 2026-12-06 (4): notebook polish, lab map, deploy-by-default, clean-up commands

- Path 2 launcher writes JupyterLab settings so links to .md files open as rendered Markdown and the news/update popups stay off.
- Callouts and diagrams in the notebook are now static Markdown, so they show without running cells. Dollar signs no longer render as math.
- New docs/LAB_MAP.md (built by scripts/build_lab_map.py): folders, ADK plugin hooks, policy rule anatomy, payload to evalset flow, eval config per eval type, with code snippets and file links. Shown inside START_HERE.html too.
- New diagrams: 09_file_map, 10_sim_to_real, 11_eval_pipeline.
- Part 7 is now "Deploy to Cloud Run and see the proof": RUN_DEPLOY defaults to True, RUN_SIMULATION to False. A new evidence cell reads Firestore alerts and the kill-switch log lines and links the consoles. Firestore links now point at era-lab-db.
- Clean-up commands (teardown.sh, cleanup_lab.sh, Python equivalents) are printed at the end of auto_run.sh and status.sh, listed in Part 9 (teardown, after the Part 8 exercises), and in the START_HERE teardown section. Both paths use the same commands.
- Bundle now skips .ipynb_checkpoints. Zip sha256 6050699...bdf54e9, 180 entries.

## 2026-12-06 (5): deploy clobbers leftovers

- Before applying, deploy now looks for era-lab-* resources that exist in the project but not in the Terraform state (left by an old zip, a deleted ~/.era-lab, or an interrupted teardown). It deletes them so Terraform recreates them, instead of failing with "409 already exists". Only names with the exact era-lab prefix count. If the Firestore database was among them, it waits about 5 minutes for the name to be free.
- The first (base) apply now retries up to 3 times, 2 minutes apart.
- Logic in scripts/cleanup_lab.py (state_names, leftovers) with 2 new tests; wired in scripts/lab.py (clear_leftovers). Docs: infra/README.md, START_HERE troubleshooting row.
- Zip sha256 eecdfd4...7f76f3f1b.
