"""Cloud Run entry point: the ADK API server with our App (plugins included), behind one small guard.

The ADK API server lets the caller choose the user id (URL path), write any session state when it creates a session
(the body IS the state), and change state later (`state_delta` on /run, PATCH on a session). The security plugins
trust that state, so this server owns it instead. guard() runs before every ADK route and:

  1. allows only the routes the lab uses (everything else is 404: PATCH, /rewind, /run_live, artifacts, memory, docs)
  2. refuses client-written state: any key in a create-session body (sec_*, app:, temp:, user: included; the lab
     switch allows user:role only), and state_delta / events / resume ids on /run (HTTP 400, with the reason)
  3. decides who is calling:
       ERA_IDENTITY=verified (default)  the caller is the Google identity in the request's ID token; the URL user must
                                        be that email (else 403) and the role comes from policy/permissions.yaml
                                        role_bindings, written into the session by this server
       ERA_IDENTITY=client              the lab switch for classroom demos: the URL user is believed and the role may
                                        come from the create-session body key user:role. Every log line says so.
  Every security log line carries identity_source (verified | client_asserted) and principal (the verified email).

Local test:  ERA_IDENTITY=client python server.py   then POST http://127.0.0.1:8080/run
"""
import base64
import json
import os
import re
from pathlib import Path

import uvicorn
import yaml
from google.adk.cli.fast_api import get_fast_api_app

from exposure_lab.security import sec_log

APP_NAME = "exposure_lab"
MODE = os.environ.get("ERA_IDENTITY", "verified").lower()
PERMISSIONS = yaml.safe_load((Path(__file__).resolve().parent / "policy" / "permissions.yaml").read_text(encoding="utf-8"))
RUN_FIELDS_REFUSED = ("state_delta", "invocation_id", "function_call_event_id")
USER = r"(?P<user>[^/]+)"
ROUTES = [  # (method, path pattern): the only routes the lab uses
    ("GET", r"/health"), ("GET", r"/list-apps"), ("GET", r"/identity"),
    ("POST", rf"/apps/{APP_NAME}/users/{USER}/sessions(?P<sid>/[^/]+)?"),
    ("GET", rf"/apps/{APP_NAME}/users/{USER}/sessions/[^/]+"),
    ("POST", r"/run"), ("POST", r"/run_sse"),
]

adk_app = get_fast_api_app(
    agents_dir=os.path.dirname(os.path.abspath(__file__)),
    web=False,   # the dev UI needs routes the guard refuses; use `adk web` locally instead
    host="0.0.0.0",
    port=int(os.environ.get("PORT", "8080")),
    use_local_storage=False,
)


def _claims(token: str) -> dict:
    """The payload of a JWT, without checking the signature (only for a header Cloud Run already verified)."""
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def verify_caller(headers: dict) -> tuple[str, str]:
    """(verified email, header it came from), or ('', reason). Tests replace this function.

    X-Serverless-Authorization: Cloud Run checked the token and removed its signature before the request reached
    us, so its claims are trusted as they are (only when running on Cloud Run). Authorization: Cloud Run passes the
    token through with its signature, and we verify it with Google's public keys."""
    serverless = headers.get("x-serverless-authorization", "")
    if serverless.lower().startswith("bearer ") and os.environ.get("K_SERVICE"):
        email = _claims(serverless[7:]).get("email", "")
        return (email, "x-serverless-authorization") if email else ("", "token has no email claim")
    bearer = headers.get("authorization", "")
    if not bearer.lower().startswith("bearer "):
        return "", "no ID token (send Authorization: Bearer <token>; for local runs set ERA_IDENTITY=client)"
    from google.auth.transport import requests as google_requests
    from google.oauth2 import id_token
    try:
        claims = id_token.verify_oauth2_token(bearer[7:], google_requests.Request(), audience=os.environ.get("ERA_AUDIENCE") or None)
    except Exception as error:  # noqa: BLE001  bad signature, expired, wrong issuer
        return "", f"ID token rejected: {error}"
    email = claims.get("email", "") if claims.get("email_verified", True) else ""
    return (email, "authorization") if email else ("", "token has no verified email claim")


def role_for(principal: str) -> str:
    """policy/permissions.yaml role_bindings: principal -> role; everyone else gets default_role."""
    return (PERMISSIONS.get("role_bindings") or {}).get(principal, PERMISSIONS["default_role"])


def _bad_state_keys(state: dict) -> list[str]:
    """The lab's sessions start empty: the server writes the role. Only the lab switch lets the client send user:role.
    (A body like {"state": {...}} is refused too: for /sessions/{id} the body IS the state.)"""
    allowed = {"user:role"} if MODE == "client" else set()
    return sorted(str(k) for k in state if k not in allowed)


async def guard(scope, receive, send):
    """ASGI middleware in front of every ADK route (see the module docstring)."""
    if scope["type"] == "lifespan":
        return await adk_app(scope, receive, send)
    if scope["type"] != "http":   # /run_live (WebSocket) is not used by the lab
        return await send({"type": "websocket.close", "code": 1008})
    method, path = scope["method"], scope["path"]
    match = next((m for verb, pattern in ROUTES if verb == method and (m := re.fullmatch(pattern, path))), None)
    if match is None:
        return await _reply(send, 404, {"detail": f"{method} {path} is not served by the lab agent"})
    headers = {k.decode().lower(): v.decode() for k, v in scope["headers"]}
    principal, how = verify_caller(headers) if MODE == "verified" else ("", "client mode")
    identity = {"identity_source": "verified" if MODE == "verified" else "client_asserted", "principal": principal}
    answer = _local_answer(path, identity, how, headers) or _who_may(path, match.groupdict().get("user"), principal, how)
    if answer:
        return await _reply(send, *answer)
    body = b""
    if method == "POST":
        status, body = _checked_body(await _read_body(receive), path, match, principal)
        if status:
            return await _reply(send, status, {"detail": body})
        scope = {**scope, "headers": [(k, v) for k, v in scope["headers"] if k.lower() != b"content-length"]
                 + [(b"content-length", str(len(body)).encode())]}
    token = sec_log.IDENTITY.set(identity)
    try:
        await adk_app(scope, _replay(body, receive) if method == "POST" else receive, send)
    finally:
        sec_log.IDENTITY.reset(token)


def _local_answer(path: str, identity: dict, how: str, headers: dict):
    """Routes the guard answers itself: /identity (who the server thinks you are) and /list-apps (only this app)."""
    if path == "/identity":
        principal = identity["principal"]
        return 200, {"mode": MODE, **identity, "role": role_for(principal) if principal else None, "header": how,
                     "headers_present": sorted(h for h in headers if "authorization" in h)}
    if path == "/list-apps":
        return 200, [APP_NAME]
    return None


def _who_may(path: str, url_user: str | None, principal: str, how: str):
    """Verified mode: a caller without a verified identity gets 401; another user's URL gets 403."""
    if MODE != "verified" or path == "/health":
        return None
    if not principal:
        return 401, {"detail": how}
    if url_user and url_user != principal:
        return 403, {"detail": f"user '{url_user}' is not you; use your verified identity '{principal}'"}
    return None


def _checked_body(body: bytes, path: str, match, principal: str) -> tuple[int, bytes | str]:
    """(0, the body to pass on) or (HTTP status, the reason)."""
    try:
        data = json.loads(body or b"null")
    except json.JSONDecodeError:
        return 400, "body is not JSON"
    if path.startswith("/apps/"):
        data, error = _session_body(data, has_id=bool(match.groupdict().get("sid")), principal=principal)
    else:
        error = _run_body(data, principal)
    if error:
        return (403 if error.startswith("403 ") else 400), error.removeprefix("403 ")
    return 0, json.dumps(data).encode()


def _session_body(data, has_id: bool, principal: str):
    """Create-session body: /sessions/{id} takes the state dict itself, /sessions takes {session_id, state, events}."""
    data = data or {}
    if not isinstance(data, dict):
        return data, "the session body must be a JSON object"
    if not has_id and data.get("events"):
        return data, "events are not accepted when creating a session (they could carry state changes)"
    state = (data if has_id else data.get("state")) or {}
    if not isinstance(state, dict):
        return data, "the session state must be a JSON object"
    bad = _bad_state_keys(state)
    if bad:
        return data, (f"session state is set by the server; remove {bad}"
                      + (" (send the role as the body itself: {\"user:role\": \"viewer\"})" if MODE == "client" else ""))
    if MODE == "verified":
        state["user:role"] = role_for(principal)
    if has_id:
        return state, ""
    return {**data, "state": state}, ""


def _run_body(data, principal: str) -> str:
    """'' if the /run body is acceptable, else the reason (a leading '403 ' means forbidden, not malformed)."""
    if not isinstance(data, dict):
        return "the /run body must be a JSON object"
    sent = [f for f in RUN_FIELDS_REFUSED if data.get(f)]
    if sent:
        return f"{sent} not accepted: only the server changes session state"
    if (data.get("app_name") or APP_NAME) != APP_NAME:
        return f"unknown app '{data.get('app_name')}'"
    if MODE == "verified" and data.get("user_id") != principal:
        return f"403 user '{data.get('user_id')}' is not you; use your verified identity '{principal}'"
    return ""


async def _read_body(receive) -> bytes:
    chunks, more = [], True
    while more:
        message = await receive()
        chunks.append(message.get("body", b""))
        more = message.get("more_body", False)
    return b"".join(chunks)


def _replay(body: bytes, receive):
    """A receive() that hands ADK the (checked, possibly rewritten) body once, then waits on the real one
    (so a streaming /run_sse still notices when the client goes away)."""
    sent = False

    async def replay():
        nonlocal sent
        if sent:
            return await receive()
        sent = True
        return {"type": "http.request", "body": body, "more_body": False}
    return replay


async def _reply(send, status: int, payload) -> None:
    raw = json.dumps(payload).encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(raw)).encode())]})
    await send({"type": "http.response.body", "body": raw})


app = guard

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8080")))
