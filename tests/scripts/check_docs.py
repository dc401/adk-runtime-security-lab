"""Check the docs against the code, so they can't drift silently.

  python scripts/check_docs.py

For every Markdown file in the lab (not .venv, results, logs, dist):
  1. relative links [text](path#anchor) point at files that exist (and #anchors at real headings)
  2. file paths written in `backticks` (scripts/x.sh, policy/rules/..., notebooks/img/...) exist
  3. every `run.sh <task>` mentioned is a task that scripts/run.sh really has
And for START_HERE.html (the generated front door):
  4. it is current: scripts/build_start_html.py --check (rebuild it after changing payloads, rules, docs)
  5. every in-page #link points at an element id, and every backticked path in it exists
And everywhere (Markdown, START_HERE.html, the notebook, .env.example, the tfvars example, scripts/*.sh):
  6. every --flag written after a scripts/, harness/ or evals/ Python file is one of its argparse options
  7. no forbidden term (FORBIDDEN below): removed paths and tools, API keys, cloud security services used as
     controls, old names. They are what the lab deliberately is NOT; a hit means a doc drifted back.
Exits 1 and lists the problems if anything is broken.
"""
from __future__ import annotations

import html as html_mod
import re
import subprocess
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
SKIP_PARTS = {".venv", "results", "logs", "dist", ".pytest_cache", ".terraform", "__pycache__", "review"}
LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
TICKED = re.compile(r"`([^`\s]+)`")
PATHLIKE = re.compile(r"^[\w.\-/]+\.(py|sh|md|yaml|yml|json|tf|ipynb|html|svg|mmd|txt|example|hcl)$")
RUN_TASK = re.compile(r"(?<![\w-])run\.sh\s+([a-z][\w-]*)")   # not auto_run.sh
# Files that exist only after you run something, or that each student creates for themselves.
GENERATED = ("results/", "logs/", "dist/", ".env", "lab.auto.tfvars", "baseline.json", "evalset.json",
             "security_events.jsonl", "summary.json", "student_executed", "report.md", "report.html",
             "bundle_personal.txt", "SESSION_NOTES.md",   # maintainer-only files, never in the zip
             "ERA-0NN", "ERA-070_")   # files the docs ask you to create (docs/EXTENDING.md worked example)

# What the lab deliberately is NOT. Only the maintainer notes and the decision trace may name these.
FORBIDDEN = {
    "a removed path (A-D)": re.compile(r"\bPath [A-D]\b"),
    "PowerShell / .ps1": re.compile(r"\.ps1\b|\bpwsh\b|PowerShell", re.I),
    "Google Colab (only Colab Enterprise is a documented alternative)": re.compile(r"Google Colab\b|colab\.research|\bColab\b(?! Enterprise)"),
    "a laptop/PC path": re.compile(r"\blaptops?\b|\b(your|a|local) PC\b", re.I),
    "API key plumbing": re.compile(r"\bpreflight\b|Secret Manager|gemini-api-key|GEMINI_API_KEY|GOOGLE_API_KEY|express mode|AI Studio", re.I),
    "a cloud security service used as a control": re.compile(
        r"Model Armor|Security Command Center|VPC Service Controls|VPC-SC|Cloud Armor|\bDLP\b|Sensitive Data Protection|Binary Authorization"),
    "the old SOC naming": re.compile(r"\bSOC\b|soc-agent|SOC-\d{3}"),
    "scripted as the default": re.compile(r"scripted \(default\)|default[^.\n]{0,30}\bscripted\b|runs? offline for free", re.I),
}
API_KEY = re.compile(r"\bAPI keys?\b", re.I)
NEGATION = re.compile(r"\b(no|never|not|without|nothing|none)\b", re.I)
FORBIDDEN_OK = {"MAINTAINERS.md", "SESSION_NOTES.md", "DECISIONS.md"}

KNOWN_NAMES = {p.name for p in LAB.rglob("*") if p.is_file() and not SKIP_PARTS & set(p.relative_to(LAB).parts)}


def headings(md: Path) -> set[str]:
    """GitHub-style anchors for every heading, plus explicit <a id=...> anchors."""
    text = md.read_text(encoding="utf-8")
    anchors = set(re.findall(r'<a id="([^"]+)"', text))
    for line in text.splitlines():
        if line.startswith("#"):
            title = line.lstrip("#").strip().lower()
            anchors.add(re.sub(r"[^\w\- ]", "", title).replace(" ", "-"))
    return anchors


def run_tasks() -> set[str]:
    """The task names scripts/run.sh understands (its case labels)."""
    text = (LAB / "scripts" / "run.sh").read_text(encoding="utf-8")
    labels = re.findall(r"^\s*([a-z][\w|-]*)\)", text, re.M)
    return {name for label in labels for name in label.split("|")}


def resolve(doc: Path, target: str) -> Path | None:
    """Find a path relative to the doc, or to the lab folder."""
    for base in (doc.parent, LAB):
        candidate = (base / target).resolve()
        if candidate.exists():
            return candidate
    return None


def check(doc: Path, tasks: set[str]) -> list[str]:
    """Links, mentioned files and run.sh tasks in one Markdown file."""
    problems, text = [], doc.read_text(encoding="utf-8")
    for target in LINK.findall(text):
        if target.startswith(("http://", "https://", "mailto:")):
            continue
        path, _, anchor = target.partition("#")
        dest = doc if not path else resolve(doc, path)
        if dest is None:
            problems.append(f"broken link -> {target}")
        elif anchor and dest.suffix == ".md" and anchor not in headings(dest):
            problems.append(f"missing anchor -> {target}")
        elif anchor and dest.suffix == ".html" and f'id="{anchor}"' not in dest.read_text(encoding="utf-8"):
            problems.append(f"missing anchor -> {target}")
    for token in TICKED.findall(text):
        token = token.rstrip(".,:;")
        if not PATHLIKE.match(token) or any(g in token for g in GENERATED) or "NAME" in token:
            continue
        if "/" not in token:   # a bare name in a folder table ("agent.py"): it must exist somewhere
            if token not in KNOWN_NAMES:
                problems.append(f"mentioned file not found anywhere: {token}")
        elif resolve(doc, token) is None:
            problems.append(f"mentioned file not found: {token}")
    for task in RUN_TASK.findall(text):
        if task not in tasks:
            problems.append(f"run.sh has no task '{task}'")
    return problems


def check_html() -> list[str]:
    """START_HERE.html: up to date with the repo, in-page anchors resolve, mentioned paths exist."""
    page = LAB / "START_HERE.html"
    if not page.exists():
        return ["START_HERE.html is missing: run python scripts/build_start_html.py"]
    problems = []
    r = subprocess.run([sys.executable, str(LAB / "scripts" / "build_start_html.py"), "--check"], capture_output=True, text=True)
    if r.returncode != 0:
        problems.append(((r.stdout + r.stderr).strip().splitlines() or ["build_start_html.py --check failed"])[-1])
    text = page.read_text(encoding="utf-8")
    ids = set(re.findall(r'\sid="([^"]+)"', text))
    for anchor in set(re.findall(r'href="#([\w-]+)"', text)):
        if anchor not in ids:
            problems.append(f"in-page link to missing id #{anchor}")
    for token in set(re.findall(r"<code>([\w.\-/]+)</code>", text)):
        if (PATHLIKE.match(token) and "/" in token and not any(g in token for g in GENERATED) and "NAME" not in token
                and resolve(page, token) is None):
            problems.append(f"mentioned file not found: {token}")
    return problems


def script_flags() -> dict[str, set[str]]:
    """argparse options (every alias) of the Python files in scripts/, harness/ and evals/."""
    flags: dict[str, set[str]] = {}
    for folder in ("scripts", "harness", "evals"):
        for py in (LAB / folder).glob("*.py"):
            calls = re.findall(r"add_argument\(([^)]*)\)", py.read_text(encoding="utf-8"))
            flags[py.name] = {f.lower() for call in calls for f in re.findall(r'"(--[\w-]+)"', call)}
    return flags


# One command: the script name, then single-space-separated tokens up to a separator.
FLAG_USE = re.compile(r"(?:scripts|harness|evals)[\\/.]([\w-]+?)(?:\.py)?((?:[ ](?:-{1,2}[A-Za-z][\w-]*|[^\s`<|;#\\(),\[\]]+))*)")


def check_flags(text: str, flags: dict[str, set[str]]) -> list[str]:
    """--flags written right after a Python script name must exist in that script."""
    problems = []
    for script, tail in FLAG_USE.findall(text):
        script += ".py"
        if script not in flags:
            continue
        for flag in re.findall(r"(?<![\w-])(--[A-Za-z][\w-]*)", tail):
            if flag.lower() not in flags[script]:
                problems.append(f"{script} has no option {flag}")
    return sorted(set(problems))


def check_forbidden(name: str, text: str) -> list[str]:
    """Forbidden terms, plus 'API key' on a line that doesn't say there is none."""
    if name in FORBIDDEN_OK:
        return []
    problems = [f"forbidden term ({why}): {m.group(0)!r}" for why, rx in FORBIDDEN.items() for m in [rx.search(text)] if m]
    for line in text.splitlines():
        if API_KEY.search(line) and not NEGATION.search(line) and "hardcoded" not in line:
            problems.append(f"mentions an API key without saying there is none: {line.strip()[:90]!r}")
    return problems


# Sections that must exist in the generated guide and the notebook (Dennis, 2026-11-29: judge limits and human review).
REQUIRED_SECTIONS = {
    "START_HERE.html": ['id="review"', 'id="analyst-review"', 'id="judge-limits"', "not a benchmark", "recursion problem",
                        'id="extending"', "Worked example 1", "Worked example 2"],
    "student_workshop.ipynb": ["What a judge can and can't promise", "Exercise 4: review three alerts", "H.check_review(ANSWERS)",
                               "docs/EXTENDING.md"],
}


def check_required_sections() -> list[str]:
    """The judge-limits and analyst-review material is present where students read."""
    problems = []
    for name, needles in REQUIRED_SECTIONS.items():
        path = LAB / ("notebooks/" + name if name.endswith(".ipynb") else name)
        text = path.read_text(encoding="utf-8") if path.exists() else ""
        problems += [f"{name}: required section text missing: {n!r}" for n in needles if n not in text]
    return problems


# Every file in these folders must be named in the folder's README.md (one table row per file: what it is, when to touch it).
FILE_MAP_FOLDERS = ["exposure_lab", "exposure_lab/security", "exposure_lab/tools", "harness", "evals", "scripts", "tests",
                    "policy", "payloads", "mock_lab", "notebooks", "infra", "docs"]
NOT_LISTED = {"README.md", "__init__.py", ".gitignore", ".terraform.lock.hcl", "lab.auto.tfvars", "baseline.json"}


def check_file_maps() -> list[str]:
    """A file that its folder's README doesn't mention is a file nobody knows when to touch."""
    problems = []
    for folder in FILE_MAP_FOLDERS:
        readme = LAB / folder / "README.md"
        text = readme.read_text(encoding="utf-8") if readme.exists() else ""
        for f in sorted((LAB / folder).iterdir()):
            n = f.name
            if not f.is_file() or n in NOT_LISTED or n.endswith((".evalset.json", ".pyc")):
                continue
            if not any(s in text for s in (f"`{n}`", f"({n})", f"`{n} ", f"/{n}`")):
                problems.append(f"{folder}/README.md: does not mention {n} (add a row: what it is, when to touch it)")
    return problems


def main() -> int:
    """Check every Markdown file, START_HERE.html, the notebook and the student scripts; print problems."""
    tasks = run_tasks()
    docs = [p for p in sorted(LAB.rglob("*.md")) if not SKIP_PARTS & set(p.relative_to(LAB).parts)]
    found: list[str] = []
    for doc in docs:
        found += [f"{doc.relative_to(LAB)}: {p}" for p in check(doc, tasks)]
    found += [f"START_HERE.html: {p}" for p in check_html()]
    found += check_required_sections()
    found += check_file_maps()
    flags = script_flags()
    sources = docs + [LAB / "START_HERE.html", LAB / "notebooks" / "student_workshop.ipynb", LAB / "docs" / "student_workshop.html", LAB / ".env.example",
                      LAB / "infra" / "lab.auto.tfvars.example", *sorted((LAB / "scripts").glob("*.sh"))]
    for doc in sources:
        if doc.exists():
            text = html_mod.unescape(doc.read_text(encoding="utf-8")).replace("\\\\", "\\")
            found += [f"{doc.relative_to(LAB)}: {p}" for p in check_flags(text, flags) + check_forbidden(doc.name, text)]
    for line in found:
        print(line)
    print(f"checked {len(docs)} Markdown files, START_HERE.html, the notebook and the student scripts; {len(tasks)} run.sh tasks: "
          + ("all links, references and terms OK" if not found else f"{len(found)} problem(s)"))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
