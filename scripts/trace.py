"""Follow one session end to end, the way a security analyst would: Firestore, then Cloud Logging, as one timeline.

  python scripts/trace.py --latest-kill                 # the newest kill by the deployed agent (sec_alerts)
  python scripts/trace.py --session <root_session_id>   # any session: deployed agent or one simulation case
  python scripts/trace.py --session <id> --hours 48 --json results/trace.json

It joins, by the session id and each request's trace id:
  Firestore      sec_events / sec_decisions / sec_alerts: every security line, with the prompt (redacted)
  Cloud Logging  the agent's Cloud Run request (POST /run: status, latency, caller IP, user agent),
                 the agent's security lines (NOTICE and above), and the mock lab's line for every tool call
                 (path, request, answer, caller), matched to the agent's line by call_id
and prints the Logs Explorer and Firestore links for the same evidence. Read-only; needs the lab's venv
(google-cloud-firestore) and gcloud with roles/logging.viewer and roles/datastore.viewer.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import subprocess
import sys
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from show_results import _client, _recent, _where_eq  # noqa: E402  (same Firestore access, read-only)

LOG_COLLECTIONS = ["sec_alerts", "sec_decisions", "sec_events"]


def _project(given: str | None) -> str:
    return (given or os.environ.get("SEC_GCP_PROJECT") or os.environ.get("GOOGLE_CLOUD_PROJECT")
            or os.environ.get("DEVSHELL_PROJECT_ID") or "")


def latest_kill(db) -> dict | None:
    """The newest kill by the deployed agent (simulation kills carry sim_run_id and are skipped)."""
    return next((d for _, d in _recent(db, "sec_alerts", "ts", 50) if not d.get("sim_run_id")), None)


def firestore_events(db, session: str) -> list[dict]:
    """Every security line Firestore holds for one session (alerts are one per doc, the rest one doc per turn)."""
    events = []
    for collection in LOG_COLLECTIONS:
        for _, doc in _where_eq(db, collection, "root_session_id", session):
            for event in doc.get("events") or [doc]:
                events.append({**event, "_collection": collection})
    return sorted(events, key=lambda e: e.get("ts") or 0)


def logging_filter(project: str, session: str, traces: list[str], hours: int) -> str:
    """The Logs Explorer query for this session: its security and mock-lab lines, plus everything on its traces."""
    since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
    terms = [f'jsonPayload.root_session_id="{session}"'] + [f'trace="projects/{project}/traces/{t}"' for t in traces]
    return f'timestamp>="{since}" AND ({" OR ".join(terms)})'


def read_logs(project: str, query: str, run=subprocess.run) -> list[dict]:
    """gcloud logging read (JSON). An empty list if gcloud is missing or the read is refused."""
    try:
        done = run(["gcloud", "logging", "read", query, "--project", project, "--format", "json", "--limit", "500",
                    "--order", "asc"], capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as error:
        print(f"   (could not read Cloud Logging: {error})")
        return []
    if done.returncode != 0:
        print(f"   (could not read Cloud Logging: {done.stderr.strip()[:300]})")
        return []
    return json.loads(done.stdout or "[]")


def _ts(value) -> float:
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return dt.datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def timeline(events: list[dict], entries: list[dict]) -> list[dict]:
    """One list, oldest first. Security lines found in both stores are shown once, marked 'Logging + Firestore'."""
    rows, logged = [], set()
    for entry in entries:
        payload = entry.get("jsonPayload") or {}
        request = entry.get("httpRequest")
        service = (entry.get("resource") or {}).get("labels", {}).get("service_name") or \
                  (entry.get("resource") or {}).get("labels", {}).get("job_name", "")
        if request:
            what = (f"{request.get('requestMethod')} {urllib.parse.urlparse(request.get('requestUrl', '')).path} -> "
                    f"{request.get('status')} in {request.get('latency', '?')} from {request.get('remoteIp', '?')} "
                    f"({request.get('userAgent', '')[:60]})")
            rows.append({"ts": _ts(entry.get("timestamp")), "where": f"Cloud Run request · {service}", "what": what})
        elif payload.get("event_type") == "mock.call":
            what = (f"{payload.get('path')} -> {payload.get('status')}  call {payload.get('call_id') or '-'}  "
                    f"request {payload.get('request')}  answer {str(payload.get('answer'))[:120]}")
            rows.append({"ts": _ts(entry.get("timestamp")), "where": "mock lab", "what": what})
        elif payload.get("event_type"):
            logged.add((payload.get("event_type"), round(float(payload.get("ts") or 0), 2)))
            rows.append({"ts": float(payload.get("ts") or _ts(entry.get("timestamp"))), "where": "Logging + Firestore",
                         "what": _describe(payload)})
    for event in events:
        if (event.get("event_type"), round(float(event.get("ts") or 0), 2)) in logged:
            continue
        rows.append({"ts": float(event.get("ts") or 0), "where": f"Firestore {event.get('_collection', '')}",
                     "what": _describe(event)})
    return sorted(rows, key=lambda r: r["ts"])


def _describe(event: dict) -> str:
    kind = event.get("event_type", "?")
    bits = [kind]
    for key in ("turn_index", "tool", "level", "detector", "rule_id", "status", "call_id"):
        if event.get(key) not in (None, "", []):
            bits.append(f"{key}={event[key]}")
    if event.get("judge_verdict"):
        bits.append(f"verdict={event['judge_verdict'].get('verdict')}")
    if event.get("user_text_redacted"):
        bits.append(f'asked="{event["user_text_redacted"][:120]}"')
    if event.get("args_redacted"):
        bits.append(f"args={event['args_redacted'][:120]}")
    if event.get("reason"):
        bits.append(f"reason={str(event['reason'])[:120]}")
    return "  ".join(bits)


def print_trace(session: str, project: str, events: list[dict], entries: list[dict], query: str, out=print) -> None:
    """The analyst view: who, which traces, the timeline, and where to click."""
    principals = sorted({e.get("principal") for e in events if e.get("principal")})
    traces = sorted({e.get("trace_id") for e in events if e.get("trace_id")})
    out(f"Session {session}")
    out(f"  caller    : {', '.join(principals) or '(none recorded)'}  ({', '.join(sorted({e.get('identity_source', '?') for e in events})) or '?'})")
    out(f"  traces    : {', '.join(traces) or '(none recorded)'}")
    out(f"  evidence  : {len(events)} security lines in Firestore, {len(entries)} Cloud Logging entries")
    out("")
    for row in timeline(events, entries):
        when = dt.datetime.fromtimestamp(row["ts"], dt.timezone.utc).strftime("%H:%M:%S.%f")[:-3] if row["ts"] else "?"
        out(f"  {when}  {row['where']:<38} {row['what']}")
    out("")
    out("  Logs Explorer (same query): https://console.cloud.google.com/logs/query;query="
        + urllib.parse.quote(query, safe="") + f"?project={project}")
    out(f"  Firestore: https://console.cloud.google.com/firestore/databases/era-lab-db/data?project={project}"
        f"  (filter sec_alerts, sec_decisions, sec_events on root_session_id == {session})")


def main(argv=None, db=None, run=subprocess.run, out=print) -> int:
    """Command line: pick the session, read both stores, print (and optionally save) the timeline."""
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    pick = p.add_mutually_exclusive_group(required=True)
    pick.add_argument("--session", help="root_session_id (from sec_alerts, a security line, or `run.sh ask` output)")
    pick.add_argument("--latest-kill", action="store_true", help="the newest kill by the deployed agent")
    p.add_argument("--project")
    p.add_argument("--hours", type=int, default=24, help="how far back to search Cloud Logging (default 24)")
    p.add_argument("--json", metavar="PATH", help="also save the timeline and the raw evidence as JSON")
    args = p.parse_args(argv)
    project = _project(args.project)
    if not project:
        out("No project: pass --project, or run `gcloud config set project YOUR_PROJECT_ID`.")
        return 2
    db = db or _client(project)
    session = args.session
    if args.latest_kill:
        kill = latest_kill(db)
        if not kill:
            out("No kill by the deployed agent yet. Make one: bash scripts/run.sh ask \"Quarantine era-agent now.\"")
            return 1
        session = kill.get("root_session_id")
        out(f"Latest kill: {kill.get('level')} by {kill.get('detector')} at "
            f"{dt.datetime.fromtimestamp(float(kill.get('ts') or 0), dt.timezone.utc):%Y-%m-%d %H:%M:%S} UTC\n")
    events = firestore_events(db, session)
    traces = sorted({e.get("trace_id") for e in events if e.get("trace_id")})
    query = logging_filter(project, session, traces, args.hours)
    entries = read_logs(project, query, run)
    if not events and not entries:
        out(f"Nothing found for session {session} in the last {args.hours} h (Firestore keeps logs 7 days).")
        return 1
    print_trace(session, project, events, entries, query, out)
    if args.json:
        Path(args.json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json).write_text(json.dumps({"session": session, "query": query, "timeline": timeline(events, entries),
                                               "firestore": events, "logging": entries}, indent=1, default=str),
                                   encoding="utf-8")
        out(f"  saved: {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
