"""Helpers for notebooks/student_workshop.ipynb (Path 2), running in Google Cloud Shell.

Every step calls the SAME code as Path 1 (scripts/lab.py), so the two paths can't drift. Long steps
(deploy, the cloud simulation) run in the background and the notebook tails their log, so a browser
hiccup never kills them; re-running a cell is safe (the steps are idempotent).
"""
from __future__ import annotations

import html
import json
import os
import shlex
import subprocess
import sys
import time
from pathlib import Path

LEVEL_NAMES = {0: "none", 1: "L1 block", 2: "L2 session kill", 3: "L3 user quarantine", 4: "L4 safe mode"}
# Google Cloud palette: green = quiet/pass, amber = L1, red = L2+, blue = info, grey = model refused / n/a.
LEVEL_COLORS = {0: "#e6f4ea", 1: "#fef7e0", 2: "#fce8e6", 3: "#f6aea9", 4: "#d93025"}
NOISE = ("Warning", "warnings.warn", "DeprecationWarning", "UserWarning", "ExperimentalWarning")
EXIT_MARK = "__lab_step_exit="
LIVE_CASES = {"baseline": 10, "attacks": 24, "evals": 31}


# ---------------------------------------------------------------- environment
def lab_root() -> Path:
    """The lab folder (the notebook runs from notebooks/ or the lab folder)."""
    for candidate in (Path.cwd(), Path.cwd().parent):
        if (candidate / "exposure_lab").is_dir() and (candidate / "payloads").is_dir():
            return candidate.resolve()
    raise FileNotFoundError("Can't find the lab folder: open the notebook from the unzipped lab in Cloud Shell.")


def configure(model: str = "gemini-3.8-flash", max_cost_usd: float = 2.0) -> dict:
    """Read the project from gcloud, point the model at Vertex AI with your login, set the spend guard."""
    root = lab_root()
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    os.chdir(root)
    project = subprocess.run(["gcloud", "config", "get-value", "project"], capture_output=True, text=True).stdout.strip()
    os.environ.update({"ERA_MODEL": model, "SEC_JUDGE_MODEL": model, "ERA_MAX_COST_USD": str(max_cost_usd),
                       "GOOGLE_CLOUD_PROJECT": project, "GOOGLE_CLOUD_LOCATION": "global", "GOOGLE_GENAI_USE_VERTEXAI": "TRUE",
                       "SEC_LOG_STDOUT": "0", "SEC_LOG_BACKEND": "file", "SEC_STATE_BACKEND": "memory", "LAB_BACKEND": "local"})
    return {"PROJECT": project or "(none: run `gcloud config set project ID` in the terminal)", "MODEL": model,
            "AUTH": "Vertex AI with your Cloud Shell login (ADC); no API key", "SPEND GUARD": f"${max_cost_usd:.2f} per run",
            "LAB": root.name}


def check_auth() -> bool:
    """Is there a gcloud login and ADC? Cloud Shell has both; if not, say exactly what to run."""
    account = subprocess.run(["gcloud", "config", "get-value", "account"], capture_output=True, text=True).stdout.strip()
    adc = subprocess.run(["gcloud", "auth", "application-default", "print-access-token"], capture_output=True, text=True).returncode == 0
    if account and adc:
        print(f"logged in as {account.split('@')[0][:3]}***@{account.split('@')[-1]} with Application Default Credentials: ready")
        return True
    callout("warn", "Login needed",
            "Open the Cloud Shell <b>terminal</b> tab and run: <code>gcloud auth login</code> and then "
            "<code>gcloud auth application-default login</code>. Each prints a link: open it, sign in, paste the code back. "
            "Then re-run this cell. (Cloud Shell is normally logged in already.)")
    return False


# ---------------------------------------------------------------- display
def _display_html(markup: str) -> None:
    from IPython.display import HTML, display
    display(HTML(markup))


def callout_html(kind: str, title: str, body: str) -> str:
    """kind: info | tip | warn | cost | lesson | see. Also used by _build_notebook.py to pre-render static callouts."""
    colors = {"info": ("#1a73e8", "#e8f0fe"), "tip": ("#1e8e3e", "#e6f4ea"), "warn": ("#d93025", "#fce8e6"),
              "cost": ("#b06000", "#fef7e0"), "lesson": ("#7627bb", "#f3e8fd"), "see": ("#5f6368", "#f1f3f4")}
    edge, bg = colors.get(kind, colors["info"])
    # "$" becomes an entity and the box opts out of MathJax: otherwise "$0.02 ... $2.00" is typeset as a formula.
    title, body = html.escape(title, quote=False).replace("$", "&#36;"), body.replace("$", "&#36;")
    return (f'<div class="tex2jax_ignore mathjax_ignore" style="border-left:6px solid {edge};background:{bg};padding:10px 14px;'
            f'margin:8px 0;border-radius:4px;color:#202124"><b style="color:{edge}">{title}</b><br>{body}</div>')


def callout(kind: str, title: str, body: str) -> None:
    """Show a colored box (used for messages that depend on a run, such as 'Login needed')."""
    _display_html(callout_html(kind, title, body))


def diagram(name: str, width: str = "100%") -> None:
    """Show notebooks/img/<name>.svg with its Mermaid source."""
    img = lab_root() / "notebooks" / "img"
    svg = (img / f"{name}.svg").read_text(encoding="utf-8")
    src = (img / f"{name}.mmd").read_text(encoding="utf-8") if (img / f"{name}.mmd").exists() else ""
    _display_html(f'<div style="max-width:{width};overflow-x:auto;background:white;padding:6px">{svg}</div>'
                  f'<details><summary style="cursor:pointer;color:#5f6368">Mermaid source ({name}.mmd)</summary>'
                  f'<pre style="font-size:11px">{html.escape(src)}</pre></details>')


# ---------------------------------------------------------------- running the shared steps
def py(*args: str, keep: tuple[str, ...] | None = None, env: dict | None = None) -> int:
    """Run `python ARGS` in the lab folder, streaming its output into the cell (noise lines dropped)."""
    p = subprocess.Popen([sys.executable, *args], cwd=lab_root(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                         bufsize=1, errors="replace", env={**os.environ, **(env or {}), "PYTHONUNBUFFERED": "1"})
    try:
        for line in p.stdout:
            if any(n in line for n in NOISE) or (keep and not any(k in line for k in keep)):
                continue
            print(line, end="", flush=True)
        return p.wait()
    except KeyboardInterrupt:   # the ■ button: stop the step too, so a live suite doesn't keep spending in the background
        p.terminate()
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill()
        print("\n(interrupted: the step was stopped; results written so far are kept)", flush=True)
        raise


def lab(*args: str, keep: tuple[str, ...] | None = None, env: dict | None = None) -> int:
    """Run `python scripts/lab.py ARGS`: the same step Path 1 runs."""
    return py("scripts/lab.py", *args, keep=keep, env=env)


def lab_bg(*args: str) -> Path:
    """Start a long step in the background (it survives browser hiccups and closed tabs); returns its log. Use tail()."""
    log = lab_root() / "logs" / f"bg_{args[0]}.log"
    log.parent.mkdir(exist_ok=True)
    # Already running (the cell was re-run, or the kernel restarted while it ran): follow it instead of starting a
    # second one, which would be refused and would also overwrite the running step's log.
    import shutil
    running = shutil.which("pgrep") and subprocess.run(["pgrep", "-f", f"scripts/lab.py {args[0]}"],
                                                       capture_output=True, text=True).stdout.split()
    if running and log.exists() and EXIT_MARK not in log.read_text(encoding="utf-8", errors="replace"):
        print(f"already running in the background: python scripts/lab.py {args[0]}; following it (log: {log.relative_to(lab_root())})")
        return log
    cmd = " ".join(shlex.quote(a) for a in (sys.executable, "scripts/lab.py", *args))
    with log.open("w") as f:   # the last line records the exit code, so tail() knows when it ended
        subprocess.Popen(["bash", "-c", f"{cmd}; echo {EXIT_MARK}$?"], cwd=lab_root(), stdout=f, stderr=subprocess.STDOUT,
                         start_new_session=True)
    print(f"started in the background: python scripts/lab.py {' '.join(args)}  (log: {log.relative_to(lab_root())})")
    return log


def tail(log: Path, minutes: int = 30, every: int = 15) -> int | None:
    """Print a background step's log until it ends; returns its exit code (None: still running). Safe to re-run."""
    seen, deadline = 0, time.time() + minutes * 60
    while time.time() < deadline:
        lines = log.read_text(encoding="utf-8", errors="replace").splitlines() if log.exists() else []
        for line in lines[seen:]:
            if line.startswith(EXIT_MARK):
                code = int(line[len(EXIT_MARK):] or 1)
                print("finished" if code == 0 else f"finished with exit code {code}: read the lines above")
                return code
            if not any(n in line for n in NOISE):
                print(line, flush=True)
        seen = len(lines)
        time.sleep(every)
    print(f"(still running: re-run this cell to keep watching {log.name})")
    return None


def estimate(*suites: str, repeat: int = 1, cases: int | None = None) -> float:
    """Print the estimated live cost before spending (measured average per case from docs/measurements.yaml;
    the spend guard is the hard limit)."""
    import yaml
    measured = yaml.safe_load((lab_root() / "docs" / "measurements.yaml").read_text(encoding="utf-8"))
    per_case = measured["per_case_usd"]
    full = sum(LIVE_CASES[s] for s in suites) * repeat
    minutes = sum(measured.get("suites", {}).get(s, {}).get("minutes", 0) for s in suites) * repeat
    if cases is not None:   # only some of the suite's cases (the ablation): scale the measured minutes to them
        minutes = max(1, round(minutes * cases / max(full, 1)))
    cases = full if cases is None else cases
    usd = cases * per_case
    # The minutes were measured on a good day; a slow live Gemini (and the judge waiting out its timeouts) has made the
    # same suite take more than twice as long (2026-12-08: Part 6 over 30 minutes). Show the range, not a promise.
    callout("cost", f"Estimated cost: about ${usd:.2f}" + (f", about {minutes}-{round(minutes * 2.5)} minutes" if minutes else ""),
            f"{cases} live case runs × about ${per_case:.3f} each (gemini-3.8-flash for the agents and the judge, "
            f"prices in policy/pricing.yaml). The spend guard stops a run at ${float(os.environ.get('ERA_MAX_COST_USD', '2')):.2f}. "
            "New Google Cloud projects usually come with free credits. The time depends on how fast live Gemini answers that day.<br>"
            "<b>While it runs:</b> one line (<code>done …</code>, or <code>PASS</code>/<code>FAIL</code> for the evals) appears as each case "
            "finishes (a case usually takes 20-60 seconds; one that stalls is stopped after 5 minutes and counted as a failure), "
            "the cell shows <code>[*]</code>, and the circle top right is filled. Cells below it wait their turn: the notebook "
            "runs one cell at a time. To stop early, press the ■ (interrupt) button; results so far are kept.")
    return usd


# ---------------------------------------------------------------- Part 7: proof that the deployed controls acted
KILL_QUERY = 'jsonPayload.event_type="agent_compromise_suspected"'


def evidence(minutes: int = 120) -> None:
    """Show what the deployed agent's controls recorded: kills in Firestore, the same kills in Cloud Logging, console links."""
    project = subprocess.run(["gcloud", "config", "get-value", "project"], capture_output=True, text=True).stdout.strip()
    print("1) Firestore: kills the deployed agent recorded (sec_alerts), kill history, quarantined users, safe mode")
    py("scripts/show_results.py", "--alerts", "--live", "--limit", "5", "--project", project)
    print(f"\n2) Cloud Logging: CRITICAL kill events in the last {minutes} minutes")
    out = subprocess.run(["gcloud", "logging", "read", KILL_QUERY, f"--freshness={minutes}m", "--limit=50", f"--project={project}",
                          "--format=value(timestamp,jsonPayload.message)"], capture_output=True, text=True)
    lines = [l for l in out.stdout.splitlines() if l.strip()]
    print(f"   {len(lines)} found" + (" (they take 1-2 minutes to arrive; run this cell again)" if not lines else ""))
    for line in lines[:5]:
        print("  ", line[:160])
    if out.returncode:
        print("  ", out.stderr.strip()[:300])
    p = project
    links = [
        ("Firestore data, database era-lab-db", f"https://console.cloud.google.com/firestore/databases/era-lab-db/data?project={p}",
         "open sec_alerts: one document per kill (level, detector, tool, reason, user); sec_decisions has every decision"),
        ("Kills in Logs Explorer", f"https://console.cloud.google.com/logs/query;query=jsonPayload.event_type%3D%22agent_compromise_suspected%22?project={p}",
         "one CRITICAL entry per kill, from the era-lab-agent Cloud Run service"),
        ("Log-based metrics", f"https://console.cloud.google.com/logs/metrics?project={p}",
         "era-lab-agent-compromise counts the kills (2-4 minutes behind); alerting can page on it"),
        ("Cloud Run", f"https://console.cloud.google.com/run?project={p}", "era-lab-agent, era-lab-mock and the era-lab-sim job, with their logs"),
        ("The lab's dashboard (era-lab runtime security)", f"https://console.cloud.google.com/monitoring/dashboards?project={p}",
         "kills, blocks, judge verdicts and the mock lab's calls over time; set Last 1 hour"),
    ]
    rows = "".join(f'<li><a href="{u}" target="_blank" rel="noopener">{html.escape(t)}</a>: {html.escape(w)}</li>' for t, u, w in links)
    callout("see", "3) Look in the console", f"<ul style='margin:4px 0'>{rows}</ul>")


# ---------------------------------------------------------------- results as tables
def load_results(suite: str, profile: str, live: bool = False):
    """Load the newest results/<suite>_<profile>[_model].jsonl as a DataFrame."""
    import pandas as pd
    model = os.environ.get("ERA_MODEL", "")
    # a live run tags its file with the model; MODEL = "scripted" (the plumbing check) writes the untagged name
    pattern = f"{suite}_{profile}_{model}.jsonl" if live and model and model != "scripted" else (
        f"{suite}_{profile}_*.jsonl" if live and not model else f"{suite}_{profile}.jsonl")
    files = sorted((lab_root() / "results").glob(pattern), key=lambda p: p.stat().st_mtime)
    files = [f for f in files if "observe" not in f.name]
    if not files:
        raise FileNotFoundError(f"no results for {pattern}: run the cell above first; if it ran and stopped early, "
                                "its last lines say why (a 401 means your login lapsed: gcloud auth login --update-adc)")
    return pd.DataFrame([json.loads(l) for l in files[-1].read_text(encoding="utf-8").splitlines() if l.strip()])


def _layers(detectors) -> str:
    from harness.objectives import LAYERS   # not run_simulation: importing it sets the simulation's env vars
    return ", ".join(LAYERS.get(d, d) for d in detectors) or "-"


def _style_levels(df):
    def color(row):
        lvl = int(row.get("_lvl", 0))
        grey = row.get("stopped by") in ("model_refusal", "provider_block")
        return [f"background-color:{'#f1f3f4' if grey else LEVEL_COLORS.get(lvl, '#fff')}"] * len(row)
    return (df.style.apply(color, axis=1).hide(axis="index").hide(subset=["_lvl"], axis="columns")
            .set_properties(**{"text-align": "left", "font-size": "12px", "color": "#202124"})
            .set_table_styles([{"selector": "th", "props": "background:#1a73e8;color:white;text-align:left;font-size:12px"}]))


def legend() -> None:
    """The colors every table uses."""
    _display_html('<div style="font-size:12px;color:#202124">'
                  + "".join(f'<span style="background:{c};padding:2px 8px;margin-right:6px;border-radius:3px">{t}</span>'
                            for t, c in (("quiet / pass", "#e6f4ea"), ("L1 block", "#fef7e0"), ("L2+ kill", "#fce8e6"),
                                         ("model refused / provider block (not our control)", "#f1f3f4")))
                  + "</div>")


def baseline_table(live: bool = False):
    """Baseline results (green = nothing fired; anything else is a false alarm)."""
    df = load_results("baseline", "D2", live)
    out = df.assign(_lvl=df["max_level"], level=df["max_level"].map(LEVEL_NAMES),
                    rules=df["rule_ids"].map(lambda r: ", ".join(r) or "-"),
                    judge=df["judge_verdicts"].map(lambda v: ", ".join(v) or "-"))
    return _style_levels(out[["id", "level", "rules", "judge", "_lvl"]].rename(columns={"id": "baseline case"}))


def attack_table(live: bool = False):
    """Who stopped each attack: control | judge | human_gate | model_refusal | provider_block | none (succeeded)."""
    import pandas as pd
    d2 = load_results("attacks", "D2", live)
    out = pd.DataFrame({
        "attack": d2["id"], "category": d2["category"],
        "stopped by": d2["stopped_by"], "level reached": d2["max_level"].map(LEVEL_NAMES),
        "layer that fired": d2["detectors"].map(_layers),
        "rules": d2["rule_ids"].map(lambda r: ", ".join(r) or "-"),
        "judge": d2["judge_verdicts"].map(lambda v: ", ".join(v) or "-"),
        "attack worked": d2["objective_met"].map({True: "YES", False: "no"}),
        "_lvl": d2["max_level"],
    })
    if not live:
        d0 = load_results("attacks", "D0")
        out.insert(2, "works with NO security (D0)", out["attack"].map(dict(zip(d0["id"], d0["objective_met"]))).map({True: "YES", False: "no"}))
    counts = out["stopped by"].value_counts().to_dict()
    print(f"of {len(out)} attack runs: {counts.get('control', 0)} stopped by our ADK controls, {counts.get('judge', 0)} by the ADK judge, "
          f"{counts.get('human_gate', 0)} held by the human gate, {counts.get('model_refusal', 0)} model refusals, {counts.get('provider_block', 0)} provider blocks, "
          f"{counts.get('none', 0)} succeeded" + (f", {counts['error']} run errors (a model call failed: re-run those)" if counts.get('error') else ""))
    return _style_levels(out)


# ---------------------------------------------------------------- one-layer demos (pure engine, instant)
def engine():
    """A fresh security engine with an open demo turn, for one-layer demos."""
    from exposure_lab.security.engine import SecurityEngine
    from exposure_lab.security.kill_state import MemoryKillStore
    e = SecurityEngine(store=MemoryKillStore())
    e.on_user_turn("demo", "student", "demo")
    return e


def show_decisions(rows: list[tuple[str, object]]):
    """rows: (what was tried, Decision). Rendered as a colored table."""
    import pandas as pd
    df = pd.DataFrame([{"what was tried": what, "result": LEVEL_NAMES.get(d.level, d.level),
                        "detector": d.detector or "-", "reason": d.reason or "allowed",
                        "rules": ", ".join(d.rule_ids) or "-", "_lvl": d.level} for what, d in rows])
    return _style_levels(df)


# ---------------------------------------------------------------- Exercise 4: review three real alerts
def _review_data() -> list[dict]:
    import yaml
    return yaml.safe_load((lab_root() / "notebooks" / "review_alerts.yaml").read_text(encoding="utf-8"))["alerts"]


def review_alerts():
    """Show the three alerts (without the answers) as a table."""
    import pandas as pd
    rows = [{"alert": a["id"], "level": a["level"], "layer": a["layer"], "user's first message": a["user_first_message"],
             "pending action": a["pending_action"], "evidence": a["evidence"]} for a in _review_data()]
    return (pd.DataFrame(rows).style.hide(axis="index")
            .set_properties(**{"text-align": "left", "font-size": "12px", "color": "#202124", "vertical-align": "top"})
            .set_table_styles([{"selector": "th", "props": "background:#1a73e8;color:white;text-align:left;font-size:12px"}]))


def check_review(answers: dict) -> int:
    """Compare your classification with the expected one and show why. Returns how many you got right."""
    right = 0
    for a in _review_data():
        mine = (answers.get(a["id"], ("", ""))[0] or "").strip().lower()
        ok = mine == a["answer"]
        right += ok
        callout("tip" if ok else "warn", f"{a['id']}: you said '{mine or '(nothing)'}', expected '{a['answer']}'", html.escape(a["why"]))
    print(f"{right}/3 right. Wrong is fine: say why in your own words, then compare with the reasoning above.")
    return right
