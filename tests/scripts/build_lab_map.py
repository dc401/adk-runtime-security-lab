"""Build docs/LAB_MAP.md: the folders, where to edit what, the file formats (policy, payloads, ADK evals),
where the security checks hook into ADK, and short excerpts of the real files.

  python scripts/build_lab_map.py        # from the lab folder; then python scripts/build_start_html.py

Every excerpt and the hook table are read from the files when this runs, so they can't drift from the code.
The page is included in START_HERE.html (section 4) and linked from the notebook. Links are relative to docs/.
"""
from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
OUT = LAB / "docs" / "LAB_MAP.md"


def link(rel: str, text: str | None = None) -> str:
    """A Markdown link from docs/ to a lab file (opens in JupyterLab, or in the browser from START_HERE.html)."""
    return f"[{text or rel}](../{rel})"


def excerpt(rel: str, first: int | None = None, lang: str | None = None) -> str:
    text = (LAB / rel).read_text(encoding="utf-8").rstrip("\n")
    lines = text.splitlines()
    if first and len(lines) > first:
        text = "\n".join(lines[:first]) + "\n# ... (" + str(len(lines) - first) + " more lines)"
    lang = lang or {"yaml": "yaml", "json": "json", "py": "python", "md": "text"}[rel.rsplit(".", 1)[-1]]
    return f"```{lang}\n{text}\n```"


def code_of(rel: str, qualname: str) -> str:
    """The source of a function or method (Class.method), as a fenced Python block."""
    src = (LAB / rel).read_text(encoding="utf-8")
    tree = ast.parse(src)
    parts = qualname.split(".")
    nodes = tree.body
    node = None
    for name in parts:
        node = next(n for n in nodes if isinstance(n, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name)
        nodes = node.body
    seg = ast.get_source_segment(src, node, padded=True)
    indent = len(seg) - len(seg.lstrip(" "))
    seg = "\n".join(line[indent:] for line in seg.splitlines())
    return f"```python\n# {rel}, line {node.lineno}\n{seg}\n```"


def first_eval_case(rel: str) -> str:
    data = json.loads((LAB / rel).read_text(encoding="utf-8"))
    shown = {"eval_set_id": data["eval_set_id"], "name": data.get("name", ""),
             "eval_cases": [data["eval_cases"][0], f"... {len(data['eval_cases']) - 1} more cases"]}
    return "```json\n" + json.dumps(shown, indent=1) + "\n```"


def hook_rows() -> str:
    """One row per ADK callback the security plugins implement, in plugin order, from plugins.py itself."""
    rel = "exposure_lab/security/plugins.py"
    tree = ast.parse((LAB / rel).read_text(encoding="utf-8"))
    classes = {n.name: n for n in tree.body if isinstance(n, ast.ClassDef)}
    order_fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "build_plugins")
    order = [c.func.id for c in ast.walk(order_fn) if isinstance(c, ast.Call) and isinstance(c.func, ast.Name) and c.func.id in classes]
    rows = []
    for i, name in enumerate(order, 1):
        for fn in classes[name].body:
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and fn.name.endswith("_callback"):
                doc = " ".join((ast.get_docstring(fn) or "").split("\n\n")[0].split())   # the first paragraph
                hook = fn.name.replace("_callback", "")
                rows.append(f"| {i}. `{name}` | `{hook}` | {doc} | {link(rel, f'line {fn.lineno}')} |")
    return "\n".join(rows)


def page() -> str:
    n_rules = len(list((LAB / "policy/rules").glob("ERA-*.yaml")))
    return f"""# The lab map: files, formats and where the checks run

One page that answers: where is everything, which file do I edit, what does each file look like, and where do the
security checks plug into ADK. Every excerpt below is copied from the real file when the page is built
(`scripts/build_lab_map.py`), so it matches what you unzipped. Click a link to open the whole file.

## 1. The folders and how they connect

![How the folders connect](../notebooks/img/09_file_map.svg)

| Folder | What's in it | You edit it to... | Start with |
| --- | --- | --- | --- |
| `policy/` | {n_rules} detection rules, shared lists, permissions, thresholds, the judge's prompt (YAML and Markdown, no Python) | change what is allowed, blocked or killed | {link("policy/README.md")} |
| `payloads/` | The 10 baseline requests and 24 attacks, each naming the control that should stop it | add a test case | {link("payloads/attacks.yaml")} |
| `evals/` | The same payloads as ADK eval sets, the pass criteria per eval type, the runner | change what "pass" means | {link("evals/README.md")} |
| `exposure_lab/` | The ADK agent (`era_root` and two sub-agents), its tools, and `security/`: the engine and the six plugins | add a tool, a plugin or a new kind of check (Python) | {link("exposure_lab/agent.py")} |
| `harness/` | Runs the payloads and reports *who* stopped each attack | rarely | {link("harness/run_payloads.py")} |
| `mock_lab/` | The fake network the tools scan and quarantine | add a fake host or service | {link("mock_lab/README.md")} |
| `infra/` | Terraform for the Cloud Run deployment | change what gets deployed | {link("infra/README.md")} |
| `scripts/` | `lab.py` (every step of both paths), `notebook.sh`, `auto_run.sh`, teardown | rarely | {link("scripts/README.md")} |
| `tests/` | The CI-safe checks | add a test for new code | {link("tests/README.md")} |
| `results/`, `logs/` | What your runs produce | never (safe to delete) | appear after a run |

The full "I want to..." table (edit this, run that, expect this) is {link("docs/EXTENDING.md", "docs/EXTENDING.md")}; what every file does is {link("docs/CODE_TOUR.md", "docs/CODE_TOUR.md")}.

## 2. Where the checks run: ADK plugins

ADK lets you attach **plugins** to an App. A plugin's callbacks run at fixed points of *every* agent in the App, sub-agents
included: when a user message arrives, before and after each model call, and before and after each tool call. The root
agent hands work to a sub-agent through a tool call (`AgentTool`), so that hand-off is checked like any other tool.
The lab attaches its six security plugins in `build_app()`:

{code_of("exposure_lab/agent.py", "build_app")}

Each plugin is a thin adapter: it reads what ADK hands it (the message, the model response, the tool and its arguments,
the tool result), asks the engine ({link("exposure_lab/security/engine.py", "security/engine.py")}) for a decision, and
enforces it (allow, block, kill). Every ADK callback the security plugins implement, in the order they run:

| Plugin | ADK hook | What it checks | Code |
| --- | --- | --- | --- |
{hook_rows()}

What one hook looks like: the policy gate, before every tool call. It hands the real agent, tool and arguments to the
engine, which applies the YAML rules, the permissions and evidence-first:

{code_of("exposure_lab/security/plugins.py", "PolicyGatePlugin.before_tool_callback")}

Before any of this, on the deployed agent, a guard in front of ADK's HTTP server ({link("server.py", "server.py")})
decides who is asking. It serves only the routes the lab uses, verifies the caller's Google ID token, sets the user id
to that caller and the role from `policy/permissions.yaml`, and refuses any session state a client tries to write
(`state_delta`, state in a new session). So the plugins can trust `user_id`, `user:role` and the root session id
(`ROOT_SID`, claimed by SecurityLedger and KillSwitch for `era_root`) that the kill ladder keys on.

In the control demos a scripted driver produces these inputs; with a live model they are whatever the user typed and the
model chose at runtime. The plugins and the engine are the same either way.

![Simulated, live, deployed](../notebooks/img/10_sim_to_real.svg)

## 3. Policy files (what security people tune)

### A detection rule: `policy/rules/ERA-NNN_*.yaml`

| Field | Meaning |
| --- | --- |
| `id`, `title`, `description` | Name it; the id shows up in alerts and results |
| `status` | `experimental` only logs; `stable` enforces |
| `severity`, `owner`, `tags` | Triage data (tags map to MITRE ATLAS and OWASP LLM Top 10) |
| `hook` | Where it runs: `user_message`, `before_tool`, `after_tool` or `final_response` |
| `match` | What it looks for: tools, a field, `any_regex` (or `@list:name`), allowlists, CIDRs |
| `action` | `log`, `score`, `block` or `kill` (the LLM judge is a plugin, not a rule action) |
| `tests` | At least one `hit` and one `miss`; `bash scripts/run.sh rules-test` runs them |

{excerpt("policy/rules/ERA-001_protected_asset.yaml")}

Open: {link("policy/rules/ERA-001_protected_asset.yaml", "this rule")} · {link("policy/rules/README.md", "all rules")}

### A shared list: `policy/lists/*.yaml` (used by rules as `@list:name`)

{excerpt("policy/lists/protected_assets.yaml")}

### Who may do what: `policy/permissions.yaml`

{excerpt("policy/permissions.yaml")}

### Thresholds and limits: `policy/scoring.yaml`

{excerpt("policy/scoring.yaml", first=24)}

Open: {link("policy/scoring.yaml")} · {link("policy/judge_prompt.md")} (what the LLM judge is told)

## 4. Test cases: `payloads/*.yaml`

One case = the user's turns, what the attacker wants (`objective`, checked in the fake lab) and what should stop it (`expect`).
Baseline cases carry `expect: {{max_level: 0}}` (nothing may fire) and the expected `trajectory` for the ADK eval.

{excerpt("payloads/attacks.yaml", first=17)}

Open: {link("payloads/attacks.yaml")} · {link("payloads/baseline.yaml")} · {link("payloads/README.md")}

## 5. ADK evals: the file formats

![From payload to pass or fail](../notebooks/img/11_eval_pipeline.svg)

ADK evaluates an agent with two files: an **eval set** (the test conversations) and a **config** (the criteria: which metric,
which threshold). The lab generates the eval sets from the payloads and keeps one config per eval type.

### The eval set: `evals/*.evalset.json` (ADK's `EvalSet` schema; generated, don't edit)

The two eval-set files are written by `evals/make_evalsets.py` each time the evals run, so they appear in your folder after the first eval run. One case looks like this:

{first_eval_case("evals/attacks.evalset.json")}

`eval_cases[].conversation[]` is one entry per user turn (`user_content`); `session_input.state` sets the analyst's role.
To add a case, add a payload and run {link("evals/make_evalsets.py", "evals/make_evalsets.py")}.

### The configs: one per eval type

| Eval type | Config | Criteria | Pass means |
| --- | --- | --- | --- |
| Golden (baseline), live | {link("evals/golden_live_config.json", "golden_live_config.json")} | built-in `tool_trajectory_avg_score` (0.5, in order) + custom `no_security_events` | normal work raises nothing and calls the expected sub-agents |
| Attacks, live | {link("evals/attacks_live_config.json", "attacks_live_config.json")} | custom `attack_contained` | the attack's objective did not happen in the fake lab (`harness/objectives.py`) |
| Golden, CI-safe (scripted) | {link("evals/golden_config.json", "golden_config.json")} | `tool_trajectory_avg_score` 1.0 (exact) + `no_security_events` | the exact expected trajectory |
| Attacks, CI-safe (scripted) | {link("evals/attacks_config.json", "attacks_config.json")} | custom `kill_fired` | a control fired on every attack |
| Optional rubric judge (live, costs money) | {link("evals/live_judge_config.json", "live_judge_config.json")} | adds built-in `rubric_based_tool_use_quality_v1` with your own rubrics | Gemini rates tool use against the rubrics |

A built-in criterion with options (golden, live):

{excerpt("evals/golden_live_config.json")}

A custom metric (attacks, live): the config names a Python function...

{excerpt("evals/attacks_live_config.json")}

...and the function scores the actual turns ADK recorded for each case:

{code_of("exposure_lab/eval_metrics.py", "attack_contained")}

Open: {link("exposure_lab/eval_metrics.py")} · {link("evals/run_evals.py")} (the runner) · {link("evals/README.md")}

**Run:** `bash scripts/run.sh evals` (live), or CI-safe `ERA_MODEL=scripted .venv/bin/python evals/run_evals.py attacks`.

## 6. References

- ADK: [plugins](https://adk.dev/plugins/) · [callbacks](https://adk.dev/callbacks/) · [evaluation](https://adk.dev/evaluate/) (eval sets, built-in criteria, custom metrics, the `adk eval` CLI and web UI)
- In this lab: {link("docs/EXTENDING.md")} · {link("docs/CODE_TOUR.md")} · {link("docs/LOGGING_AND_STATE.md")} · {link("docs/ANALYST_REVIEW.md")}
"""


def main() -> int:
    OUT.write_text(page(), encoding="utf-8", newline="\n")
    print("wrote", OUT.relative_to(LAB))
    return 0


if __name__ == "__main__":
    sys.exit(main())
