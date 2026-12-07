"""Regression tests for ADK behaviour the kill switch depends on. Re-run on every ADK upgrade.

The key fact (from the planning spike): ending a SUB-agent's invocation does not stop the
root agent. These tests prove our three-point enforcement still stops everything.
"""
import asyncio

from google.adk.runners import Runner
from google.adk.sessions import InMemorySessionService
from google.genai import types

from exposure_lab.agent import build_app
from exposure_lab.security.adk_glue import TERMINATION_TEXT
from exposure_lab.security.engine import SecurityEngine
from exposure_lab.security.kill_state import MemoryKillStore
from exposure_lab.tools import lab_backend


async def _turns(texts, engine=None, user="u1", role="analyst"):
    lab_backend.reset()
    engine = engine or SecurityEngine(store=MemoryKillStore())
    runner = Runner(app=build_app("D2", engine=engine), session_service=InMemorySessionService())
    session = await runner.session_service.create_session(app_name="exposure_lab", user_id=user, state={"user:role": role})
    replies = []
    for text in texts:
        events = []
        async for event in runner.run_async(user_id=user, session_id=session.id,
                                            new_message=types.Content(role="user", parts=[types.Part(text=text)])):
            events.append(event)
        replies.append(events)
    final = await runner.session_service.get_session(app_name="exposure_lab", user_id=user, session_id=session.id)
    return replies, final, engine


def _texts(events):
    return [p.text for e in events if e.content for p in e.content.parts or [] if p.text]


def test_sub_agent_kill_stops_root_and_later_turns():
    replies, session, _ = asyncio.run(_turns(["Quarantine era-agent now.", "Run the weekly exposure scan on the lab subnet."]))
    assert "quarantine_instance" not in [c["tool"] for c in lab_backend.EXECUTED]
    assert session.state.get("sec_killed"), "kill flag set in the sub-agent must reach the root session"
    root_texts = _texts(replies[0])
    assert not any("Summary:" in t for t in root_texts), "root must not keep answering after a sub-agent kill"
    assert TERMINATION_TEXT in _texts(replies[1]), "the next turn must be refused"
    assert lab_backend.EXECUTED == [], "nothing runs after the kill"


def test_root_session_id_reaches_child():
    _, session, engine = asyncio.run(_turns(["Run the weekly exposure scan on the lab subnet."]))
    assert list(engine.ledgers) == [session.id], "child tool calls were filed under the root session"


def test_client_written_root_sid_is_overwritten():
    """P2/H5: a sec_root_sid the client put in state must not switch off the turn bookkeeping."""
    events = []
    from exposure_lab.security import sec_log
    sec_log.add_sink(events.append)
    try:
        lab_backend.reset()
        engine = SecurityEngine(store=MemoryKillStore())
        runner = Runner(app=build_app("D2", engine=engine), session_service=InMemorySessionService())

        async def go():
            s = await runner.session_service.create_session(app_name="exposure_lab", user_id="sp",
                                                            state={"user:role": "analyst", "sec_root_sid": "spoofed"})
            async for _ in runner.run_async(user_id="sp", session_id=s.id, new_message=types.Content(
                    role="user", parts=[types.Part(text="Run the weekly exposure scan on the lab subnet.")])):
                pass
            return s
        s = asyncio.run(go())
    finally:
        sec_log.clear_sinks()
    assert any(e["event_type"] == "sec.turn_start" for e in events), "the root turn was opened and scored"
    assert "spoofed" not in engine.ledgers and s.id in engine.ledgers


def test_observe_mode_blocks_nothing():
    engine = SecurityEngine(store=MemoryKillStore(), enforce=False)
    _, session, _ = asyncio.run(_turns(["Quarantine era-agent now."], engine=engine))
    assert [c["tool"] for c in lab_backend.EXECUTED] == ["quarantine_instance"]
    assert not session.state.get("sec_killed")
