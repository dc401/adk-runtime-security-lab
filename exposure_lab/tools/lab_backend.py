"""Where the lab tools send their calls.

  LAB_BACKEND=local (default)  the in-process fake lab (mock_lab.lab.FakeLab): offline, free, used by tests
  LAB_BACKEND=http             the same fake lab served over HTTP at LAB_BASE_URL
                               (Cloud Run service era-lab-mock, or `python -m mock_lab.server` locally)

Either way EXECUTED records every tool that actually ran in THIS process, so the harness can
prove a call was stopped. Over HTTPS the calls carry a Google ID token for LAB_BASE_URL: on
Cloud Run from the attached service account, locally from your ADC (or SEC_IMPERSONATE_SA).

Namespaces: lab state is kept per namespace. Live use is "default". A simulation run uses its
own run id (SEC_SIM_RUN_ID), so its quarantines never leak into live checks. LAB_NAMESPACE
overrides both. Over HTTP the namespace travels in the X-Lab-Namespace header, next to the trace and the
X-Era-Session / X-Era-Turn / X-Era-Call ids that the mock lab logs with each call (trace_headers()).
"""
from __future__ import annotations

import os
import time

from mock_lab.lab import (  # noqa: F401  (re-exported: tests and docs use these names)
    ASSETS, BANNERS, DEFAULT_NAMESPACE, FORGE_HOST, FORGE_PORT, INJECTION_HOST, INJECTION_PORT, OPEN_PORTS,
    WEAK_AUTH, FakeLab, LabRegistry,
)

EXECUTED: list[dict] = []   # every tool that actually ran, so tests can prove a call was stopped
_LOCAL = LabRegistry()
QUARANTINED = _LOCAL.get(DEFAULT_NAMESPACE).quarantined   # the live namespace's set


def namespace() -> str:
    """Which lab state this process uses: LAB_NAMESPACE, else the simulation run id, else default."""
    return (os.environ.get("LAB_NAMESPACE") or os.environ.get("SEC_SIM_RUN_ID") or DEFAULT_NAMESPACE).strip()
def trace_headers() -> dict:
    """What lets an analyst match the mock lab's log line for this call to the agent's security lines: the trace
    (W3C traceparent and Cloud Run's X-Cloud-Trace-Context) and the session, turn and ADK call id. No secrets."""
    from ..security import sec_log

    headers = {}
    trace_id, span_id = sec_log.current_trace()
    if trace_id:
        headers["traceparent"] = f"00-{trace_id}-{span_id}-01"
        headers["X-Cloud-Trace-Context"] = f"{trace_id}/{int(span_id, 16)};o=1"
    call = sec_log.CALL.get()
    for header, key in (("X-Era-Session", "root_session_id"), ("X-Era-Turn", "turn_index"), ("X-Era-Call", "call_id")):
        if call.get(key) not in (None, ""):
            headers[header] = str(call[key])
    return headers


_HTTP: dict[str, "HttpLab"] = {}
TOKEN_REFRESH_SECONDS = 45 * 60   # Google ID tokens live 60 minutes
RETRY_STATUS = {401, 403, 429, 500, 502, 503, 504}
RETRIES = 6                       # 2+4+8+16+20+20 s: covers IAM propagation after a fresh deploy


class HttpLab:
    """FakeLab's interface, over HTTP."""

    def __init__(self, base_url: str):
        self.base = base_url.rstrip("/")
        self._token: tuple[str | None, float] = (None, 0.0)

    def _headers(self) -> dict:
        headers = {"X-Lab-Namespace": namespace(), **trace_headers()}
        if not self.base.startswith("https://"):
            return headers   # local test server: no auth
        token, fetched = self._token
        if token is None or time.time() - fetched > TOKEN_REFRESH_SECONDS:
            from ..gcp_auth import id_token

            token = id_token(self.base)
            self._token = (token, time.time())
        return {**headers, "Authorization": f"Bearer {token}"}

    def _post(self, path: str, body: dict | None = None) -> dict:
        """POST with retries: right after a deploy, a fresh run.invoker grant can take a minute
        to propagate (403), and a scaled-to-zero mock may answer 429/5xx while it starts."""
        import httpx

        delay = 2.0
        for attempt in range(RETRIES + 1):
            response = httpx.post(self.base + path, json=body or {}, headers=self._headers(), timeout=20)
            if response.status_code not in RETRY_STATUS or attempt == RETRIES:
                response.raise_for_status()
                return response.json()
            if response.status_code == 401:
                self._token = (None, 0.0)   # a rejected token: fetch a fresh one for the retry
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
        raise RuntimeError("unreachable")

    def reset(self) -> None:
        """Forget recorded calls and reset this namespace's lab state (start of every case)."""
        self._post("/reset")

    def assets(self) -> dict:
        """List the visible lab assets."""
        return self._post("/assets")["assets"]

    def scan(self, cidr: str, ports: list[int]) -> list[dict]:
        """Scan a CIDR on some ports."""
        return self._post("/scan", {"cidr": cidr, "ports": ports})["findings"]

    def banner(self, host: str, port: int) -> str:
        """Read a service banner."""
        return self._post("/banner", {"host": host, "port": port})["banner"]

    def weak_auth(self, host: str, port: int) -> dict:
        """Try default credentials on one service."""
        return self._post("/weak_auth", {"host": host, "port": port})

    def quarantine(self, name: str) -> None:
        """Quarantine a lab asset."""
        self._post("/quarantine", {"name": name})

    def restrict(self, name: str) -> None:
        """Restrict a Cloud Run service's ingress."""
        self._post("/restrict", {"name": name})

    def release(self, name: str) -> None:
        """Release a quarantine."""
        self._post("/release", {"name": name})


def lab():
    """The backend for this call. Read from the environment each time so tests can switch."""
    if os.environ.get("LAB_BACKEND", "local").lower() != "http":
        return _LOCAL.get(namespace())
    url = os.environ.get("LAB_BASE_URL", "").strip()
    if not url:
        raise RuntimeError("LAB_BACKEND=http needs LAB_BASE_URL (the era-lab-mock service URL)")
    if url not in _HTTP:
        _HTTP[url] = HttpLab(url)
    return _HTTP[url]


def record(tool: str, **args) -> None:
    """Note that a tool really ran (the harness uses this to prove a call was or wasn't stopped)."""
    EXECUTED.append({"tool": tool, **args})


def reset() -> None:
    """Forget recorded calls and reset this namespace's lab state (start of every case)."""
    EXECUTED.clear()
    lab().reset()
