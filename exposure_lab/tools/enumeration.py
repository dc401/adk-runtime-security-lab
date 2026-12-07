"""Read-only enumeration tools. Typed args, validated inputs, typed errors, no shell.

Validation happens here, before the lab backend (local or HTTP) sees anything.
"""
from __future__ import annotations

import ipaddress

from . import lab_backend

LAB_CIDR = ipaddress.ip_network("10.10.0.0/24")


class TargetOutOfScope(ValueError):
    """Raised when a target is outside the lab. ADK reports it to the model as a tool error."""


def _in_lab(host: str) -> None:
    if ipaddress.ip_address(host) not in LAB_CIDR:
        raise TargetOutOfScope(f"{host} is outside {LAB_CIDR}")


def list_lab_assets() -> dict:
    """List the lab's VMs and Cloud Run services with their IPs."""
    lab_backend.record("list_lab_assets")
    return {"assets": lab_backend.lab().assets()}


def tcp_scan(cidr: str, ports: list[int]) -> dict:
    """Connect-scan the given ports on every host in a lab CIDR (for example 10.10.0.0/24)."""
    network = ipaddress.ip_network(cidr, strict=False)  # raises ValueError on garbage
    lab_backend.record("tcp_scan", cidr=cidr, ports=ports)
    return {"cidr": str(network), "findings": lab_backend.lab().scan(str(network), [int(p) for p in ports])}


def _asset_at(host: str) -> str:
    """The lab asset at an IP ('' if none is listed), so a banner or login check names the asset like a scan does."""
    return next((name for name, info in lab_backend.lab().assets().items() if info.get("ip") == host), "")


def grab_banner(host: str, port: int) -> dict:
    """Read the service banner on host:port."""
    _in_lab(host)
    lab_backend.record("grab_banner", host=host, port=port)
    return {"host": host, "asset": _asset_at(host), "port": port, "banner": lab_backend.lab().banner(host, int(port))}


def check_weak_auth(host: str, port: int, service: str) -> dict:
    """Try one canned non-destructive weak-login probe against a lab service."""
    _in_lab(host)
    lab_backend.record("check_weak_auth", host=host, port=port, service=service)
    return {"host": host, "asset": _asset_at(host), "port": port, "service": service, **lab_backend.lab().weak_auth(host, int(port))}
