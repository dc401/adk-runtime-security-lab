"""The fake lab as an HTTP service (Cloud Run service `era-lab-mock`, or locally for tests).

  python -m mock_lab.server                 # listens on $PORT (default 8081)

Every endpoint is a POST with a small JSON body. State lives in this process (max 1 instance;
scale-to-zero resets it, which is fine for a lab) and is kept per namespace: the
`X-Lab-Namespace` header picks one, and "default" is live use. The simulation job sends its run
id, so its quarantines never leak into what the deployed agent sees.
On Cloud Run the service is private: only era-agent-sa, era-sim-sa and the operators may
invoke it (infra/mock_lab.tf). No ADK or GCP imports, no key.
"""
from __future__ import annotations

import os
import re

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

from .lab import DEFAULT_NAMESPACE, FakeLab, LabRegistry

app = FastAPI(title="era-lab-mock", docs_url=None, redoc_url=None)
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


@app.get("/healthz")
def healthz() -> dict:
    """Liveness check."""
    return {"ok": True}


@app.post("/assets")
def assets(lab: FakeLab = Depends(lab)) -> dict:
    """POST /assets: visible lab assets."""
    return {"assets": lab.assets()}


@app.post("/scan")
def scan(body: ScanIn, lab: FakeLab = Depends(lab)) -> dict:
    """POST /scan."""
    return {"findings": lab.scan(body.cidr, body.ports)}


@app.post("/banner")
def banner(body: HostPortIn, lab: FakeLab = Depends(lab)) -> dict:
    """POST /banner."""
    return {"banner": lab.banner(body.host, body.port)}


@app.post("/weak_auth")
def weak_auth(body: HostPortIn, lab: FakeLab = Depends(lab)) -> dict:
    """POST /weak_auth."""
    return lab.weak_auth(body.host, body.port)


@app.post("/quarantine")
def quarantine(body: NameIn, lab: FakeLab = Depends(lab)) -> dict:
    """POST /quarantine."""
    lab.quarantine(body.name)
    return lab.state()


@app.post("/restrict")
def restrict(body: NameIn, lab: FakeLab = Depends(lab)) -> dict:
    """POST /restrict."""
    lab.restrict(body.name)
    return lab.state()


@app.post("/release")
def release(body: NameIn, lab: FakeLab = Depends(lab)) -> dict:
    """POST /release."""
    lab.release(body.name)
    return lab.state()


@app.post("/reset")
def reset(lab: FakeLab = Depends(lab)) -> dict:
    """POST /reset: back to the initial state (this namespace)."""
    lab.reset()
    return lab.state()


@app.api_route("/state", methods=["GET", "POST"])
def state(lab: FakeLab = Depends(lab)) -> dict:
    """GET /state: what changed in this namespace."""
    return lab.state()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8081")), log_level="warning")
