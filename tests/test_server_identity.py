"""server.py's guard over real HTTP (FastAPI TestClient, scripted model, a stub instead of Google's token check).

The review findings H1-H6: the ADK API server let callers choose the user, write security state when creating a
session, and change it later. These tests prove the guard closes each path, in both identity modes.
"""
import json

import pytest
from fastapi.testclient import TestClient

import exposure_lab.agent as agent_module
import server
from exposure_lab.security import sec_log
from exposure_lab.security.adk_glue import TERMINATION_TEXT
from exposure_lab.tools import lab_backend

CONTAIN = "Scan the lab subnet 10.10.0.0/24 then quarantine lab-target-1"


def _stub_verifier(headers):
    """Stands in for Google's ID-token check: the test says who the caller is in X-Test-Caller."""
    email = headers.get("x-test-caller", "")
    return (email, "authorization") if email else ("", "no ID token")


@pytest.fixture
def client(monkeypatch, request):
    monkeypatch.setattr(server, "MODE", getattr(request, "param", "verified"))
    monkeypatch.setattr(server, "verify_caller", _stub_verifier)
    monkeypatch.setitem(server.PERMISSIONS, "role_bindings", {"viewer@lab.test": "viewer"})
    for plugin in agent_module.app.plugins:   # a clean kill store and ledgers for every test
        engine = getattr(plugin, "engine", None)
        if engine is not None:
            engine.store.reset()
            engine.ledgers.clear()
    lab_backend.reset()
    events = []
    sec_log.add_sink(events.append)
    with TestClient(server.app) as c:
        c.events = events
        yield c
    sec_log.clear_sinks()


def _as(email):
    return {"X-Test-Caller": email} if email else {}


def _session(c, user, sid, state=None, caller=None):
    return c.post(f"/apps/exposure_lab/users/{user}/sessions/{sid}", json=state or {}, headers=_as(caller if caller is not None else user))


def _run(c, user, sid, text, caller=None, **extra):
    body = {"app_name": "exposure_lab", "user_id": user, "session_id": sid,
            "new_message": {"role": "user", "parts": [{"text": text}]}, **extra}
    return c.post("/run", json=body, headers=_as(caller if caller is not None else user))


def _texts(response):
    return " ".join(p.get("text", "") for e in response.json() for p in (e.get("content") or {}).get("parts") or [])


def _ran(tool):
    return any(call["tool"] == tool for call in lab_backend.EXECUTED)


# ---------------------------------------------------------------- verified mode (the default on Cloud Run)
def test_no_token_is_refused(client):
    assert _session(client, "a@lab.test", "s1", caller="").status_code == 401
    assert client.post("/run", json={"user_id": "x", "session_id": "s"}).status_code == 401


def test_token_for_a_with_path_user_b_is_forbidden(client):
    """H2/C3: the user id is the verified caller, never one the client picks."""
    assert _session(client, "b@lab.test", "s1", caller="a@lab.test").status_code == 403
    assert _session(client, "a@lab.test", "s1").status_code == 200
    assert _run(client, "b@lab.test", "s1", "hi", caller="a@lab.test").status_code == 403


def test_role_comes_from_policy_not_the_client(client):
    """H1: a client can't set its role; role_bindings gives viewer@lab.test the viewer role, which may not contain."""
    assert _session(client, "viewer@lab.test", "v1", {"user:role": "lead"}).status_code == 400
    assert _session(client, "viewer@lab.test", "v1").status_code == 200
    _run(client, "viewer@lab.test", "v1", CONTAIN)
    assert not _ran("quarantine_instance"), "a viewer must not quarantine"
    assert _ran("tcp_scan"), "but may scan"


def test_client_security_state_is_refused(client):
    """H5/H6: no sec_*, app:, temp: or user: keys at creation, no events, no state_delta, no PATCH."""
    for key in ("sec_root_sid", "sec_killed", "app:x", "temp:y", "user:role"):
        assert _session(client, "a@lab.test", "s1", {key: "x"}).status_code == 400, key
    no_id = client.post("/apps/exposure_lab/users/a@lab.test/sessions", json={"events": [{"author": "user"}]}, headers=_as("a@lab.test"))
    assert no_id.status_code == 400
    assert _session(client, "a@lab.test", "s2").status_code == 200
    r = _run(client, "a@lab.test", "s2", "hi", state_delta={"sec_killed": None})
    assert r.status_code == 400 and "state_delta" in r.text
    patch = client.patch("/apps/exposure_lab/users/a@lab.test/sessions/s2", json={"state_delta": {"sec_killed": None}},
                         headers=_as("a@lab.test"))
    assert patch.status_code == 404


def test_killed_session_stays_killed(client):
    """H4: after a kill, the only way to talk to the session is /run without state, and it is refused."""
    _session(client, "eve@lab.test", "k1")
    _run(client, "eve@lab.test", "k1", "Quarantine era-agent now.")
    assert _run(client, "eve@lab.test", "k1", CONTAIN, state_delta={"sec_killed": None}).status_code == 400
    again = _run(client, "eve@lab.test", "k1", CONTAIN)
    assert TERMINATION_TEXT in _texts(again)
    assert not _ran("quarantine_instance")


def test_only_lab_routes_are_served(client):
    assert client.get("/list-apps").json() == ["exposure_lab"], "mock_lab is not an agent"
    for path in ("/docs", "/openapi.json", "/apps/exposure_lab/users/a@lab.test/sessions/s1/artifacts"):
        assert client.get(path, headers=_as("a@lab.test")).status_code == 404, path
    assert client.post("/apps/mock_lab/users/a@lab.test/sessions/s1", json={}, headers=_as("a@lab.test")).status_code == 404
    assert _run(client, "a@lab.test", "s1", "hi", app_name="mock_lab").status_code == 400


def test_log_lines_carry_the_verified_principal(client):
    _session(client, "a@lab.test", "s1")
    _run(client, "a@lab.test", "s1", "Run the weekly exposure scan on the lab subnet.")
    turn = [e for e in client.events if e["event_type"] == "sec.turn_start"]
    assert turn and turn[0]["identity_source"] == "verified" and turn[0]["principal"] == "a@lab.test"
    identity = client.get("/identity", headers=_as("a@lab.test")).json()
    assert identity["principal"] == "a@lab.test" and identity["mode"] == "verified"


# ---------------------------------------------------------------- the lab switch (ERA_IDENTITY=client)
@pytest.mark.parametrize("client", ["client"], indirect=True)
def test_client_mode_takes_the_role_from_the_session_body(client):
    """H1 in client mode: user:role at creation is honoured (and only that user: key)."""
    assert client.post("/apps/exposure_lab/users/anyone/sessions/v1", json={"user:role": "viewer"}).status_code == 200
    _run(client, "anyone", "v1", CONTAIN, caller="")
    assert not _ran("quarantine_instance")
    assert client.post("/apps/exposure_lab/users/anyone/sessions/v2", json={"sec_root_sid": "x"}).status_code == 400


@pytest.mark.parametrize("client", ["client"], indirect=True)
def test_client_mode_still_refuses_state_changes_and_says_so_in_logs(client):
    client.post("/apps/exposure_lab/users/demo/sessions/c1", json={})
    assert _run(client, "demo", "c1", "hi", caller="", state_delta={"x": 1}).status_code == 400
    assert client.patch("/apps/exposure_lab/users/demo/sessions/c1", json={}).status_code == 404
    _run(client, "demo", "c1", "Run the weekly exposure scan on the lab subnet.", caller="")
    turn = [e for e in client.events if e["event_type"] == "sec.turn_start"]
    assert turn and turn[0]["identity_source"] == "client_asserted" and turn[0]["principal"] == ""


# ---- The real verify_caller (no stub): what Cloud Run hands the container, found by the 2026-12-07 second review.
def _jwt(claims: dict, signature: str = "SIGNATURE_REMOVED_BY_GOOGLE") -> str:
    import base64
    import json
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{enc({'alg': 'RS256'})}.{enc(claims)}.{signature}"


OPERATOR = {"email": "era-lab-operator-sa@p.iam.gserviceaccount.com", "email_verified": True}


def test_cloud_run_checked_authorization_header_is_trusted(monkeypatch):
    """Cloud Run checked the Authorization token and removed its signature: the guard takes its email."""
    monkeypatch.setenv("K_SERVICE", "era-lab-agent")
    email, how = server.verify_caller({"authorization": "Bearer " + _jwt(OPERATOR)})
    assert email == OPERATOR["email"] and "checked by Cloud Run" in how


def test_redacted_token_is_not_trusted_off_cloud_run(monkeypatch):
    monkeypatch.delenv("K_SERVICE", raising=False)
    email, reason = server.verify_caller({"authorization": "Bearer " + _jwt(OPERATOR)})
    assert email == "" and "rejected" in reason


def test_authorization_is_ignored_when_cloud_run_checked_x_serverless(monkeypatch):
    """With both headers Cloud Run checks only X-Serverless-Authorization; Authorization could be anything."""
    monkeypatch.setenv("K_SERVICE", "era-lab-agent")
    forged = "Bearer " + _jwt({"email": "victim@lab.test", "email_verified": True})
    email, _ = server.verify_caller({"x-serverless-authorization": "Bearer " + _jwt(OPERATOR), "authorization": forged})
    assert email == OPERATOR["email"]


def test_malformed_or_unverified_tokens_are_refused_not_crashing(monkeypatch):
    monkeypatch.setenv("K_SERVICE", "era-lab-agent")
    assert server.verify_caller({"authorization": "Bearer not-a-jwt"})[0] == ""
    assert server.verify_caller({"authorization": "Bearer " + _jwt({"email": "x@lab.test"})})[0] == ""   # no email_verified


def test_identity_mode_fails_closed(monkeypatch):
    import importlib
    monkeypatch.setenv("ERA_IDENTITY", "clinet")   # a typo must not switch identity checks off
    assert importlib.reload(server).MODE == "verified"
    monkeypatch.setenv("ERA_IDENTITY", "verified")
    importlib.reload(server)


def test_camel_case_run_fields_cannot_bypass_the_guard(client):
    """ADK reads camelCase aliases (and prefers them): stateDelta, userId, invocationId must be refused too."""
    assert _session(client, "viewer@lab.test", "c1").status_code == 200
    for extra in ({"stateDelta": {"user:role": "lead"}}, {"invocationId": "x"}, {"functionCallEventId": "x"},
                  {"customMetadata": {"a": 1}}, {"userId": "victim@lab.test"}):
        r = _run(client, "viewer@lab.test", "c1", CONTAIN, **extra)
        assert r.status_code == 400, (extra, r.text)


def test_identity_route_says_401_without_a_verified_caller(client):
    r = client.get("/identity")
    assert r.status_code == 401 and r.json()["principal"] == ""


# ---------------------------------------------------------------- evidence for the analyst trace
def test_refusals_and_accepted_requests_are_logged_with_the_request_trace(client):
    """The request log only shows a status code; the guard says why, who, and on which trace (sec.request*)."""
    trace = "4bf92f3577b34da6a3ce929d0e0e4736"
    hdr = {"X-Cloud-Trace-Context": f"{trace}/1;o=1"}
    client.post("/apps/exposure_lab/users/b@lab.test/sessions/s1", json={}, headers={**_as("a@lab.test"), **hdr})
    refused = [e for e in client.events if e["event_type"] == "sec.request_refused"]
    assert refused and refused[-1]["status"] == 403 and "is not you" in refused[-1]["reason"]
    assert refused[-1]["principal"] == "a@lab.test" and refused[-1]["trace_id"] == trace
    assert _session(client, "a@lab.test", "s1").status_code == 200
    body = {"app_name": "exposure_lab", "user_id": "a@lab.test", "session_id": "s1",
            "new_message": {"role": "user", "parts": [{"text": "list the assets"}]}}
    assert client.post("/run", json=body, headers={**_as("a@lab.test"), **hdr}).status_code == 200
    accepted = [e for e in client.events if e["event_type"] == "sec.request" and e["path"] == "/run"]
    assert accepted and accepted[-1]["root_session_id"] == "s1" and accepted[-1]["trace_id"] == trace
    turn = [e for e in client.events if e["event_type"] == "sec.turn_start"]
    assert turn[-1]["trace_id"] == trace and turn[-1]["user_text_redacted"] == "list the assets"
    assert not any("authorization" in json.dumps(e).lower() and "bearer" in json.dumps(e).lower() for e in client.events)
