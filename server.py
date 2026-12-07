"""Cloud Run entry point: the ADK API server with our App (plugins included), behind one small guard.

The ADK API server lets the caller choose the user id (URL path), write any session state when it creates a session
(the body IS the state), and change state later (`state_delta` on /run, PATCH on a session). The security plugins
trust that state, so this server owns it instead. guard() runs before every ADK route and:

  1. allows only the routes the lab uses (everything else is 404: PATCH, /rewind, /run_live, artifacts, memory, docs)
  2. refuses client-written state: any key in a create-session body (sec_*, app:, temp:, user: included; the lab
     switch allows user:role only), events on a new session, and on /run anything but app_name, user_id, session_id,
     new_message and streaming, in snake_case or camelCase (HTTP 400, with the reason)
  3. decides who is calling:
       ERA_IDENTITY=verified (default)  the caller is the Google identity in the request's ID token; the URL user must
                                        be that email (else 403) and the role comes from policy/permissions.yaml
                                        role_bindings, written into the session by this server
       ERA_IDENTITY=client              the lab switch for classroom demos: the URL user is believed and the role may
                                        come from the create-session body key user:role. Every log line says so.
  Every security log line carries identity_source (verified | client_asserted) and principal (the verified email),
  and the request's trace. The guard logs each POST it lets through (sec.request: path, session, caller) and every
  request it refuses (sec.request_refused: status and reason), so an analyst can follow a request end to end.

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
MODE = "client" if os.environ.get("ERA_IDENTITY", "").strip().lower() == "client" else "verified"   # fail closed
REDACTED = "SIGNATURE_REMOVED_BY_GOOGLE"   # what Cloud Run puts in place of the signature of a token it checked
PERMISSIONS = yaml.safe_load((Path(__file__).resolve().parent / "policy" / "permissions.yaml").read_text(encoding="utf-8"))
RUN_FIELDS = {"app_name", "user_id", "session_id", "new_message", "streaming"}   # all /run accepts; ADK also reads
# state_delta, invocation_id, function_call_event_id, custom_metadata, service_tier, each under its camelCase alias too
NO_SESSION = "no-session"   # how requests without a session id are filed in the logs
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
    """The payload of a JWT, without checking the signature (only for a token Cloud Run already verified)."""
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def verify_caller(headers: dict) -> tuple[str, str]:
    """(verified email, header it came from), or ('', reason). Tests replace this function.

    Cloud Run checks the ID token in X-Serverless-Authorization if the request has one (and then passes Authorization
    through untouched, so it proves nothing), otherwise the one in Authorization. It lets the request through only if
    that token is valid for a principal with run.invoker, and it replaces the token's signature with
    SIGNATURE_REMOVED_BY_GOOGLE. So on Cloud Run (K_SERVICE set) a token with that marker in the checked header is
    trusted as it is; any other token (and every token off Cloud Run) is verified with Google's public keys."""
    name = "x-serverless-authorization" if headers.get("x-serverless-authorization") else "authorization"
    value = headers.get(name, "")
    if not value.lower().startswith("bearer "):
        return "", "no ID token (send Authorization: Bearer <token>; for local runs set ERA_IDENTITY=client)"
    token = value[7:].strip()
    try:
        parts = token.split(".")
        if len(parts) != 3:
            raise ValueError("not a JWT")
        if parts[2] == REDACTED and os.environ.get("K_SERVICE"):
            claims, how = _claims(token), f"{name} (checked by Cloud Run)"
        else:
            from google.auth.transport import requests as google_requests
            from google.oauth2 import id_token
            claims = id_token.verify_oauth2_token(token, google_requests.Request(), audience=os.environ.get("ERA_AUDIENCE") or None)
            how = f"{name} (signature verified here)"
    except Exception as error:  # noqa: BLE001  malformed, bad signature, expired, wrong issuer
        return "", f"ID token rejected: {error}"
    email = claims.get("email", "") if claims.get("email_verified") in (True, "true") else ""
    return (email, how) if email else ("", "token has no verified email claim")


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
    headers = {k.decode().lower(): v.decode() for k, v in scope["headers"]}
    trace = sec_log.TRACE.set(sec_log.trace_from_headers(headers))   # Cloud Run's trace for this request
    try:
        await _guarded(scope, receive, send, headers)
    finally:
        sec_log.TRACE.reset(trace)


async def _guarded(scope, receive, send, headers: dict) -> None:
    method, path = scope["method"], scope["path"]
    seen = {"method": method, "path": path, "user_agent": headers.get("user-agent", "")[:200]}
    match = next((m for verb, pattern in ROUTES if verb == method and (m := re.fullmatch(pattern, path))), None)
    if match is None:
        return await _refuse(send, 404, f"{method} {path} is not served by the lab agent", seen, {})
    principal, how = verify_caller(headers) if MODE == "verified" else ("", "client mode")
    identity = {"identity_source": "verified" if MODE == "verified" else "client_asserted", "principal": principal}
    seen.update(identity_header=how, url_user=match.groupdict().get("user") or "",
                session_id=(match.groupdict().get("sid") or "").lstrip("/"))
    answer = _local_answer(path, identity, how, headers) or _who_may(path, match.groupdict().get("user"), principal, how)
    if answer:
        status, payload = answer
        if status >= 400:
            return await _refuse(send, status, payload.get("detail") or how, seen, identity, payload)
        return await _reply(send, status, payload)
    body = b""
    if method == "POST":
        status, body = _checked_body(await _read_body(receive), path, match, principal)
        if status:
            return await _refuse(send, status, body, seen, identity)
        sent = json.loads(body) if path in ("/run", "/run_sse") else {}
        seen["session_id"] = seen["session_id"] or str(sent.get("session_id") or "")
        scope = {**scope, "headers": [(k, v) for k, v in scope["headers"] if k.lower() not in (b"content-length", b"content-type")]
                 + [(b"content-length", str(len(body)).encode()), (b"content-type", b"application/json")]}
    token = sec_log.IDENTITY.set(identity)
    try:
        if method == "POST":   # the request that started this work, for the analyst trace (docs/LOGGING_AND_STATE.md)
            sid = seen["session_id"] or NO_SESSION   # creating a session without an id: ADK picks it later
            sec_log.emit("sec.request", "NOTICE", f"{method} {path} accepted", root_session_id=sid,
                         user_id=seen["url_user"] or principal or None, **seen)
            if sid == NO_SESSION:
                sec_log.flush(NO_SESSION)
        await adk_app(scope, _replay(body, receive) if method == "POST" else receive, send)
    finally:
        sec_log.IDENTITY.reset(token)


async def _refuse(send, status: int, reason: str, seen: dict, identity: dict, payload: dict | None = None) -> None:
    """Answer with the error, and log why (sec.request_refused): the request log alone shows only the status."""
    token = sec_log.IDENTITY.set(identity) if identity else None
    try:
        sid = seen.get("session_id") or NO_SESSION
        sec_log.emit("sec.request_refused", "WARNING", f"{seen['method']} {seen['path']} refused ({status}): {reason}"[:300],
                     status=status, reason=str(reason)[:300], root_session_id=sid, **seen)
        sec_log.flush(sid)   # no turn follows a refusal: write it now
    finally:
        if token:
            sec_log.IDENTITY.reset(token)
    await _reply(send, status, payload if payload is not None else {"detail": reason})


def _local_answer(path: str, identity: dict, how: str, headers: dict):
    """Routes the guard answers itself: /identity (who the server thinks you are) and /list-apps (only this app)."""
    if path == "/identity":   # also answers an unverified caller (401), with the reason: that's what it is for
        principal = identity["principal"]
        status = 401 if MODE == "verified" and not principal else 200
        return status, {"mode": MODE, **identity, "role": role_for(principal) if principal else None, "header": how,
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
        data, error = _run_body(data, principal)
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


def _snake(key: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", str(key)).lower()   # ADK reads camelCase aliases too: stateDelta = state_delta


def _run_body(data, principal: str):
    """(the body to pass on, '') or (data, the reason). A leading '403 ' in the reason means forbidden, not malformed.
    Keys are normalized to snake_case and only RUN_FIELDS pass: ADK accepts camelCase aliases (and prefers them), so a
    check on snake_case names alone could be bypassed with stateDelta or userId."""
    if not isinstance(data, dict):
        return data, "the /run body must be a JSON object"
    norm: dict = {}
    for key, value in data.items():
        k = _snake(key)
        if k in norm:
            return data, f"'{k}' sent twice (snake_case and camelCase)"
        norm[k] = value
    extra = sorted(k for k in norm if k not in RUN_FIELDS)
    if extra:
        return data, f"{extra} not accepted: only the server changes session state (send app_name, user_id, session_id, new_message)"
    if (norm.get("app_name") or APP_NAME) != APP_NAME:
        return data, f"unknown app '{norm.get('app_name')}'"
    if MODE == "verified" and norm.get("user_id") != principal:
        return data, f"403 user '{norm.get('user_id')}' is not you; use your verified identity '{principal}'"
    return norm, ""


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
