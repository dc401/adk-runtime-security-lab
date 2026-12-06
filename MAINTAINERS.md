# For maintainers: driving Cloud Shell from your own computer

Students never need this: they work in Cloud Shell in the browser. Maintainers who build and test the zip on a
Windows (or other) workstation can drive Cloud Shell over SSH with the gcloud CLI, so every check runs where students
run it. Everything below uses your own login; nothing is stored in the lab.

## Once
```
gcloud auth login
gcloud config set project YOUR_TEST_PROJECT
gcloud cloud-shell ssh --authorize-session --command "echo ok"   # starts the Cloud Shell VM (first time: ~1 min)
```
On Windows, gcloud uses PuTTY's `plink`/`pscp`. The first connection prints the VM's host-key fingerprints: compare
them with the console's Cloud Shell, then pin them for batch use with `--ssh-flag=-hostkey --ssh-flag=SHA256:...`
(and `--scp-flag=...` for copies) plus `--ssh-flag=-batch`, so a changed key fails instead of prompting.

## Every test round
```
python scripts/make_bundle.py                                         # dist/adk-runtime-security-lab.zip + sha256
gcloud cloud-shell scp localhost:dist/adk-runtime-security-lab.zip cloudshell:~/
gcloud cloud-shell ssh --authorize-session --command "rm -rf ~/t && mkdir ~/t && cd ~/t && unzip -q ~/adk-runtime-security-lab.zip && cd adk-runtime-security-lab && bash scripts/setup.sh --notebook && bash scripts/run.sh test && bash scripts/run.sh check"
```
Then Path 1 (`bash scripts/auto_run.sh --auto-teardown`) and Path 2 headless
(`.venv/bin/jupyter nbconvert --to notebook --execute notebooks/student_workshop.ipynb --output /tmp/run.ipynb`), as in
[`MAINTAINING.md`](MAINTAINING.md#recipes). Long runs: start them with `nohup ... > ~/run.out 2>&1 &` and poll the file,
because an SSH command session ends after about 40 minutes.

## Rules for test projects
- Only `era-*` resources; tear down after each cloud run (`bash scripts/teardown.sh`), and abort a destroy whose plan shows anything else.
- Never disable APIs (`disable_on_destroy = false` stays); other workloads may use them.
- Leave nothing running: finish with `bash scripts/cleanup_lab.sh` (its dry run must list no lab resources).
- Track live spend: every run prints a cost line; `results/*.summary.json` keeps it.
