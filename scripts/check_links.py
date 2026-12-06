"""Check every outbound (http/https) link in the student materials against docs/links.json.

  python scripts/check_links.py --offline     # no network: every link must be listed in docs/links.json
  python scripts/check_links.py               # network: fetch every listed link, report status/title drift
  python scripts/check_links.py --update      # network: refresh status, final URL, title, last_checked

Scanned: START_HERE.html, every *.md, and the notebook. docs/links.json holds, per link:
url, concept, expect (words the page must contain, to prove it's the right page), and the last check's
status ("ok", "manual check" when a site blocks automated fetches, or the error), final_url and title.
Offline mode exits 1 when a link is missing from links.json; network mode also exits 1 when a link no
longer answers 200 or no longer matches its `expect` words.
"""
from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import re
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
LINKS = LAB / "docs" / "links.json"
URL_RE = re.compile(r"https?://[^\s\"'<>)\]`]+")
# Links that are templates or destinations, not documentation (console pages need a login).
IGNORE_PREFIXES = ("https://console.cloud.google.com/", "http://localhost", "https://localhost",
                   "http://www.w3.org/", "https://era-agent-", "https://era-lab-agent-", "https://era-lab-mock-", "https://8080-", "https://8081-")
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"


def sources() -> list[Path]:
    """The files students read: the HTML front door, all Markdown, and the notebook."""
    skip = {".venv", ".terraform", "dist", "results", "logs", "__pycache__", "node_modules", ".pytest_cache"}
    files = [p for p in LAB.rglob("*.md") if not set(p.relative_to(LAB).parts) & skip]
    files += [LAB / "START_HERE.html", LAB / "notebooks" / "student_workshop.ipynb"]
    return [p for p in files if p.exists() and p.name not in {"SESSION_NOTES.md", "PLAN_REVIEW.md"}]


def found_links() -> dict[str, list[str]]:
    """url -> files it appears in (http/https only, templates ignored)."""
    out: dict[str, list[str]] = {}
    for path in sources():
        text = path.read_text(encoding="utf-8")
        for url in URL_RE.findall(html.unescape(text)):
            url = url.rstrip(".,;:\\")
            if url.startswith(IGNORE_PREFIXES) or "{" in url or "YOUR_PROJECT_ID" in url:
                continue
            out.setdefault(url, []).append(path.relative_to(LAB).as_posix())
    return out


def fetch(url: str) -> dict:
    """GET with a browser-like User-Agent, following redirects; returns status, final URL, title, text."""
    import requests
    try:
        r = requests.get(url, headers={"User-Agent": UA, "Accept-Language": "en"}, timeout=30, allow_redirects=True)
    except Exception as exc:  # network error: report it, don't crash
        return {"code": None, "error": type(exc).__name__}
    m = re.search(r"<title[^>]*>(.*?)</title>", r.text, re.S | re.I)
    title = html.unescape(re.sub(r"\s+", " ", m.group(1))).strip() if m else ""
    return {"code": r.status_code, "final_url": r.url, "title": title, "text": r.text}


def verdict(entry: dict, got: dict) -> str:
    """ok / manual check / an error string, from the fetch result and the entry's `expect` words."""
    if got.get("code") in (401, 403, 429) or (got.get("code") == 200 and entry.get("manual")):
        return "manual check"
    if got.get("code") != 200:
        return f"HTTP {got.get('code') or got.get('error')}"
    blob = (got.get("title", "") + " " + got.get("text", "")).lower()
    missing = [w for w in entry.get("expect", []) if w.lower() not in blob]
    return "ok" if not missing else "content mismatch: missing " + ", ".join(missing)


def main() -> int:
    """Check or refresh the outbound links."""
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--offline", action="store_true", help="only check that every link is listed in docs/links.json")
    ap.add_argument("--update", action="store_true", help="fetch and write the results back to docs/links.json")
    args = ap.parse_args()
    data = json.loads(LINKS.read_text(encoding="utf-8"))
    by_url = {e["url"]: e for e in data["links"]}
    found = {}
    for u, files in found_links().items():   # treat https://x and https://x/ as the same link
        key = u if u in by_url else (u + "/" if u + "/" in by_url else u.rstrip("/") if u.rstrip("/") in by_url else u)
        found.setdefault(key, []).extend(files)
    problems = [f"not in docs/links.json: {u}  (in {', '.join(sorted(set(f)))})" for u, f in sorted(found.items()) if u not in by_url]
    unused = sorted(set(by_url) - set(found))
    if args.offline:
        print(f"offline: {len(found)} outbound links in {len(sources())} files; {len(by_url)} in docs/links.json")
        for u in unused:
            print(f"  (unused entry) {u}")
        for p in problems:
            print("  !", p)
        print("PASS" if not problems else "FAIL")
        return 0 if not problems else 1
    today = dt.date.today().isoformat()
    for entry in data["links"]:
        got = fetch(entry["url"])
        v = verdict(entry, got)
        mark = "ok  " if v == "ok" else ("~   " if v == "manual check" else "!!  ")
        print(f"{mark}{entry['url']}  [{got.get('code')}] {got.get('title', '')[:70]}  -> {v}")
        if v not in ("ok", "manual check"):
            problems.append(f"{entry['url']}: {v}")
        if args.update:
            entry.update(status=v, http=got.get("code"), final_url=got.get("final_url", entry["url"]),
                         title=got.get("title", ""), last_checked=today)
    if args.update:
        data["links"].sort(key=lambda e: (e["concept"], e["url"]))
        LINKS.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"updated {LINKS.relative_to(LAB)}")
    for p in problems:
        print("  !", p)
    print("PASS" if not problems else "FAIL")
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main())
