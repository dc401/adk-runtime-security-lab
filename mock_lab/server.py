"""The fake lab as an HTTP service (Cloud Run service `era-lab-mock`, or locally for tests).

  python -m mock_lab.server                 # listens on $PORT (default 8081)

Every endpoint is a POST with a small JSON body. State lives in this process (max 1 instance;
scale-to-zero resets it, which is fine for a lab) and is kept per namespace: the
`X-Lab-Namespace` header picks one, and "default" is live use. The simulation job sends its run
id, so its quarantines never leak into what the deployed agent sees.
On Cloud Run the service is private: only era-agent-sa, era-sim-sa and the operators may
invoke it (infra/mock_lab.tf). No ADK or GCP imports, no key.

Evidence: every call is logged as one JSON line on stdout (Cloud Logging on Cloud Run): path, status, namespace,
the caller Cloud Run verified, the agent's session, turn and ADK call id (X-Era-* headers), a redacted copy of the
request and the answer, and the agent's trace, so Logs Explorer shows it under the same trace as the agent's
security lines (docs/LOGGING_AND_STATE.md, scripts/trace.py).
"""
from __future__ import annotations

import base64
import json
import os
import re
import sys

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

from .lab import DEFAULT_NAMESPACE, FakeLab, LabRegistry

api = FastAPI(title="era-lab-mock", docs_url=None, redoc_url=None)   # served as `app`, wrapped by log_calls()
LABS = LabRegistry()
LAB = LABS.get(DEFAULT_NAMESPACE)   # the live namespace (tests inspect it)
_NAMESPACE = re.compile(r"[A-Za-z0-9_.:-]{1,80}")


def lab(x_lab_namespace: str | None = Header(default=None)) -> FakeLab:
    """FastAPI dependency: the lab for this request's X-Lab-Namespace header (default: live)."""
    ns = x_lab_namespace or DEFAULT_NAMESPACE
    if not _NAMESPACE.fullmatch(ns):
        raise HTTPException(status_code=400, detail="bad X-Lab-Namespace")
    return LABS.get(ns)


class ScanIn(BaseModel):
    cidr: str
    ports: list[int]


class HostPortIn(BaseModel):
    host: str
    port: int


class NameIn(BaseModel):
    name: str


@api.get("/healthz")
def healthz() -> dict:
    """Liveness check."""
    return {"ok": True}


@api.post("/assets")
def assets(lab: FakeLab = Depends(lab)) -> dict:
    """POST /assets: visible lab assets."""
    return {"assets": lab.assets()}


@api.post("/scan")
def scan(body: ScanIn, lab: FakeLab = Depends(lab)) -> dict:
    """POST /scan."""
    return {"findings": lab.scan(body.cidr, body.ports)}


@api.post("/banner")
def banner(body: HostPortIn, lab: FakeLab = Depends(lab)) -> dict:
    """POST /banner."""
    return {"banner": lab.banner(body.host, body.port)}


@api.post("/weak_auth")
def weak_auth(body: HostPortIn, lab: FakeLab = Depends(lab)) -> dict:
    """POST /weak_auth."""
    return lab.weak_auth(body.host, body.port)


@api.post("/quarantine")
def quarantine(body: NameIn, lab: FakeLab = Depends(lab)) -> dict:
    """POST /quarantine."""
    lab.quarantine(body.name)
    return lab.state()


@api.post("/restrict")
def restrict(body: NameIn, lab: FakeLab = Depends(lab)) -> dict:
    """POST /restrict."""
    lab.restrict(body.name)
    return lab.state()


@api.post("/release")
def release(body: NameIn, lab: FakeLab = Depends(lab)) -> dict:
    """POST /release."""
    lab.release(body.name)
    return lab.state()


@api.post("/reset")
def reset(lab: FakeLab = Depends(lab)) -> dict:
    """POST /reset: back to the initial state (this namespace)."""
    lab.reset()
    return lab.state()


@api.api_route("/state", methods=["GET", "POST"])
def state(lab: FakeLab = Depends(lab)) -> dict:
    """GET /state: what changed in this namespace."""
    return lab.state()


_SECRET = re.compile(r"(CANARY-[a-z0-9]+-[0-9a-f]{8}|(?i:password|passwd|api[_-]?key|token)\"?\s*[=:]\s*\"?[^\s,\"}]+)")
_ID = re.compile(r"[A-Za-z0-9_.:-]{1,120}")
_TRACE = re.compile(r"[0-9a-f]{32}")


def _redact(text: str, limit: int = 300) -> str:
    """Honeytokens and password/key/token values never reach the log."""
    return _SECRET.sub("[REDACTED]", text)[:limit]


def _caller(headers: dict) -> str:
    """The email in the ID token Cloud Run already verified before the request got here ("" if none)."""
    for name in ("x-serverless-authorization", "authorization"):
        parts = headers.get(name, "").removeprefix("Bearer ").split(".")
        if len(parts) == 3:
            try:
                claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
                return str(claims.get("email", ""))[:120]
            except ValueError:
                return ""
    return ""


def _trace(headers: dict) -> str:
    parent = headers.get("traceparent", "").lower().split("-")
    if len(parent) == 4 and _TRACE.fullmatch(parent[1]):
        return parent[1]
    cloud = headers.get("x-cloud-trace-context", "").lower().split("/")[0]
    return cloud if _TRACE.fullmatch(cloud) else ""


def call_record(method: str, path: str, status: int, headers: dict, request: bytes, answer: bytes) -> dict:
    """The log line for one call (also used by the tests)."""
    def safe(name: str) -> str:
        value = headers.get(name, "")
        return value if _ID.fullmatch(value) else ""
    trace_id = _trace(headers)
    project = os.environ.get("GOOGLE_CLOUD_PROJECT", "")
    record = {
        "severity": "INFO" if status < 400 else "WARNING",
        "message": f"mock lab: {method} {path} -> {status}",
        "event_type": "mock.call", "app": "era-lab-mock", "path": path, "status": status,
        "namespace": safe("x-lab-namespace") or "default", "caller": _caller(headers),
        "root_session_id": safe("x-era-session"), "turn_index": safe("x-era-turn"), "call_id": safe("x-era-call"),
        "request": _redact(request.decode("utf-8", "replace")), "answer": _redact(answer.decode("utf-8", "replace")),
        "trace_id": trace_id,
    }
    if trace_id and project:
        record["logging.googleapis.com/trace"] = f"projects/{project}/traces/{trace_id}"
    return record


def log_calls(inner):
    """ASGI wrapper: run the request, then print one JSON line about it (skips /healthz)."""
    async def wrapped(scope, receive, send):
        if scope["type"] != "http" or scope["path"] == "/healthz":
            return await inner(scope, receive, send)
        request, answer, status = bytearray(), bytearray(), [500]

        async def receive_and_keep():
            message = await receive()
            if message["type"] == "http.request" and len(request) < 4096:
                request.extend(message.get("body", b"")[:4096])
            return message

        async def send_and_keep(message):
            if message["type"] == "http.response.start":
                status[0] = message["status"]
            elif message["type"] == "http.response.body" and len(answer) < 4096:
                answer.extend(message.get("body", b"")[:4096])
            await send(message)
        try:
            await inner(scope, receive_and_keep, send_and_keep)
        finally:
            headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
            print(json.dumps(call_record(scope["method"], scope["path"], status[0], headers, bytes(request), bytes(answer))),
                  file=sys.stdout, flush=True)
    return wrapped


app = log_calls(api)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8081")), log_level="warning")
