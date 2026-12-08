# notebooks/: Path 2, the hands-on notebook

| File | What it is |
| --- | --- |
| `student_workshop.ipynb` | The student notebook. Parts 0–9: architecture, bootstrap, CI-safe checks and control demos, live Gemini baseline and attacks, each deterministic layer with a demo, drift and the LLM judge, live ADK evals, an optional deploy with the simulation and the deployed agent, exercises, teardown |
| `_helpers.py` | Keeps the cells short: finds the lab folder, reads the project, runs the shared `scripts/lab.py` steps (streamed, or in the background with a log tail), cost estimates, colored result tables |
| `_build_notebook.py` | Builds the `.ipynb`. **Edit the cells here, not in the JSON** |
| `review_alerts.yaml` | The three real alerts for Part 8, Exercise 4, with the expected answers. Touch it to change the exercise |
| `img/*.mmd` / `img/*.svg` | Diagram sources (Mermaid) and their pre-rendered SVGs |

Every cell calls the same code as Path 1 (`scripts/lab.py`), so the two paths can't drift.

**Safety and cost:** live cells print an estimate before they spend, and a spend guard stops each run at
`MAX_COST_USD` (input cell). By default (`RUN_DEPLOY = True`) Part 7 deploys to Cloud Run and Part 9 deletes it, after the Part 8 exercises; set it to `False` to only preview. The cloud simulation (32-80 minutes) is off unless you set `RUN_SIMULATION = True`. Nothing asks
for a key: Gemini is reached through Vertex AI with your Cloud Shell login.

## Run it (Cloud Shell)
1. In Cloud Shell, unzip the lab, then run this one line (it works from any folder):
   ```bash
   cd ~/adk-runtime-security-lab && bash scripts/notebook.sh
   ```
2. Wait for the green **READY** box. The first time takes about 3-5 minutes (it installs Python packages and
   Jupyter and prints a line per package, so you can see it working; don't press Ctrl+C). After that: about 15 seconds.
3. Click the link in the box (Ctrl+click). That's it: no port to change, nothing to paste.
   Or use **Web Preview → Preview on port 8080**.
   Only your Google account can open it: Jupyter listens only inside your Cloud Shell VM (127.0.0.1), and the
   Web Preview proxy lets only you in, over HTTPS. (No Jupyter token: behind Web Preview a token login leaves
   JupyterLab blank, because its cookie doesn't reach Jupyter's WebSocket connections.)
4. Keep that Cloud Shell tab open: closing it or pressing Ctrl+C there stops the notebook. Away for more than
   30 minutes? Click into the Cloud Shell tab and press Enter now and then (Cloud Shell sleeps after 40 minutes idle).
5. Run the cells top to bottom. Long steps (deploy, the simulation) run in the background: if the browser
   disconnects, re-run the cell; it picks up the log where it was.

Cloud Shell ends the VM after about 40 minutes without activity (your home folder stays). Run `cd ~/adk-runtime-security-lab && bash scripts/notebook.sh` again (it stops any older notebook server first, so there is never a stale link) and re-run the cell you were on; the steps are idempotent.

**Alternative host: Colab Enterprise.** The same notebook runs in Colab Enterprise (Vertex AI) in your project:
upload the notebook and the zip, accept the one-time consent, wait about 5–7 minutes for the runtime, then in the
first cell unzip the lab and install Terraform (`bash scripts/setup.sh --notebook`). We tested it with a
service-account runtime; Cloud Shell is simpler and is what the guide assumes.

If `scripts/notebook.sh` isn't there, you have an old zip: compare its sha256 (`sha256sum adk-runtime-security-lab.zip`) with the one your instructor gave you.

## Change it (maintainers)
1. Edit `_build_notebook.py` (cells) or `_helpers.py` (logic), then `python notebooks/_build_notebook.py`.
2. Diagrams: edit `img/NAME.mmd`, then `npx -p @mermaid-js/mermaid-cli mmdc -i img/NAME.mmd -o img/NAME.svg -b white`.
3. Check before shipping (in Cloud Shell): `.venv/bin/jupyter nbconvert --to notebook --execute notebooks/student_workshop.ipynb --output /tmp/run.ipynb`, then `.venv/bin/python scripts/make_bundle.py --preview /tmp/run.ipynb` (writes `docs/student_workshop.html` with your project, account and URLs replaced by placeholders). The committed notebook keeps **no outputs**.
