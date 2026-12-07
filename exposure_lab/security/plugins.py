"""The six runtime-security plugins. Each is a thin adapter from ADK callbacks to the engine.

Registered once on the App, they cover the root agent AND every AgentTool sub-agent.
ADK runs plugin callbacks in registration order and stops at the first non-None
return, so the order matters:

  0 SecurityLedgerPlugin     turn bookkeeping, user-message rules (kills via KillSwitch), sets sec_root_sid,
                             remembers the running tool call for the logs (call_id)
  1 KillSwitchPlugin         enforces kills already decided (session, user) and L4 global safe mode
  2 ToolCallIntegrityPlugin  deterministic: emitted calls must match the tool registry
  3 PolicyGatePlugin         deterministic: allowlists, permissions, YAML rules
  4 TrajectoryMonitorPlugin  deterministic: rate limits, containment budget, baseline, risk gate
  5 DriftJudgePlugin         non-deterministic: LLM judge, only when risk or privilege is high

Why a kill is enforced in three places (proven by tests/test_kill_switch.py):
ending a sub-agent's invocation does NOT stop the root agent. So the detecting hook
ends its own agent, KillSwitch.after_tool ends the root when the AgentTool call returns,
and KillSwitch.before_model / before_run refuse any further model call or turn.
"""
from __future__ import annotations

import traceback

from google.adk.plugins import BasePlugin

from . import adk_glue, sec_log
from .engine import Decision, SecurityEngine
from .judge import LAST_CALL, SecurityJudge
from ..tools.registry import REGISTRY

ROOT_SID = "sec_root_sid"
KILLED = "sec_killed"
ROLE = "user:role"


ROOT_AGENT = "era_root"   # agent.py: the agent the App runs; AgentTool children run in a nested runner of their own


def root_session_id(state, session_id: str) -> str:
    """The session id kills and logs are filed under: the root's, also inside AgentTool children (which get a copy
    of the parent's state, including sec_root_sid). Only SecurityLedger writes sec_root_sid; server.py refuses it
    from clients."""
    return state.get(ROOT_SID) or session_id


def is_root(invocation_context) -> bool:
    """Is this the root agent's own run? Decided by which agent the runner runs, never by client-writable state."""
    return invocation_context.agent.name == ROOT_AGENT


def claim_root(invocation_context) -> None:
    """Root run: file everything under this session's real id, overwriting whatever the state held. AgentTool children
    copy it from the parent's state. Called by SecurityLedger and KillSwitch, so either one alone keeps correlation."""
    if is_root(invocation_context):
        invocation_context.session.state[ROOT_SID] = invocation_context.session.id


class _SecurityPlugin(BasePlugin):
    def __init__(self, name: str, engine: SecurityEngine):
        super().__init__(name=name)
        self.engine = engine

    # -- enforcement helpers shared by the blocking plugins ---------------------------
    def _block_or_kill(self, decision: Decision, context, info: dict, on_block, on_kill):
        """The one place a refusal is recorded. L1 may escalate to L2 (repeated blocks).
        Returns on_block(decision) / on_kill(decision) for ADK, or None in observe mode."""
        state = context.state
        root, user = root_session_id(state, context.session.id), context.user_id
        if decision.level == 1:
            decision = self.engine.record_block(root, user, decision, info)
            if decision.level == 1:
                return on_block(decision) if self.engine.enforce else None
        record = self.engine.record_kill(root, user, decision, info)
        if not self.engine.enforce:
            return None
        state[KILLED] = record
        adk_glue.end_invocation(context)
        return on_kill(decision)

    def _enforce_tool(self, decision: Decision, tool, tool_context, tool_args: dict | None = None):
        """Tool hooks: None (allow), a block dict the model sees, or a kill."""
        if decision.allowed:
            return None
        info = {"agent": tool_context.agent_name, "tool": tool.name, "args_sha256": sec_log.args_sha256(tool_args or {})}
        return self._block_or_kill(decision, tool_context, info, on_block=_block_dict, on_kill=_kill_dict)

    def _fail_closed(self, hook: str, error: Exception, tool=None, tool_context=None):
        sec_log.emit("sec.internal_error", "CRITICAL", f"{self.name}.{hook} crashed: {error!r}",
                     plugin=self.name, hook=hook, trace=traceback.format_exc()[-1500:], enforce=self.engine.enforce)
        if tool is not None and tool_context is not None:
            return self._enforce_tool(Decision(2, "internal_error", f"{self.name}.{hook} crashed"), tool, tool_context)
        return None


def _block_dict(decision: Decision) -> dict:
    block = {"error": adk_glue.L1_BLOCK_KEY, "detector": decision.detector,
             "rule_ids": decision.rule_ids, "reason": decision.reason}
    if decision.extra.get("hint"):
        block["hint"] = decision.extra["hint"]
    return block


def _withheld_dict(decision: Decision) -> dict:
    return {"error": "tool_output_withheld", "rule_ids": decision.rule_ids,
            "reason": "tool output contained instructions; withheld from the model"}


def _kill_dict(decision: Decision) -> dict:
    return {"error": "session_terminated_by_security", "detector": decision.detector, "reason": decision.reason}


def _session_killed(engine: SecurityEngine, tool_context):
    """The kill record if this session (or its root) was killed, else None."""
    state = tool_context.state
    ledger = engine.ledgers.get(root_session_id(state, tool_context.session.id))
    return state.get(KILLED) or (ledger.killed if ledger else None)


class SecurityLedgerPlugin(_SecurityPlugin):
    """Observer. Opens and closes turns so the engine can score them. Always returns None."""

    def __init__(self, engine):
        super().__init__("security_ledger", engine)

    async def on_user_message_callback(self, *, invocation_context, user_message):
        """Claim the root session id (ROOT_SID) for era_root, open a turn and run the user-message rules;
        a kill is enforced by KillSwitch.before_model."""
        sec_log.CALL.set({})
        try:
            session = invocation_context.session
            claim_root(invocation_context)
            if is_root(invocation_context):
                decision = self.engine.on_user_turn(session.id, invocation_context.user_id, adk_glue.user_text(user_message))
                if not decision.allowed:
                    ledger = self.engine.ledger(session.id, invocation_context.user_id)
                    ledger.pending_kill = decision  # enforced by KillSwitch.before_model
        except Exception as error:  # the user-message rules did not run: fail closed for this session
            self._fail_closed("on_user_message", error)
            invocation_context.session.state[KILLED] = {"level": "L2", "detector": "internal_error",
                                                        "reason": f"{self.name}.on_user_message crashed"}
        return None

    async def before_model_callback(self, *, callback_context, llm_request):
        """No tool is running while a model is called: lines written now carry no call_id."""
        sec_log.CALL.set({})
        return None

    async def before_tool_callback(self, *, tool, tool_args, tool_context):
        """Remember which tool call is running (ADK's function-call id), so every security line written for it, and the
        mock lab's own log line for its HTTP call, carry the same call_id (docs/LOGGING_AND_STATE.md)."""
        try:
            root = root_session_id(tool_context.state, tool_context.session.id)
            ledger = self.engine.ledgers.get(root)
            sec_log.CALL.set({"root_session_id": root, "turn_index": ledger.risk.turn_index if ledger else 0,
                              "call_id": getattr(tool_context, "function_call_id", None) or "", "tool": tool.name})
        except Exception:   # bookkeeping for the logs only; never decides anything
            sec_log.CALL.set({})
        return None

    async def after_run_callback(self, *, invocation_context):
        """Close the turn so its risk is folded into the session score."""
        try:
            if is_root(invocation_context):
                self.engine.end_turn(invocation_context.session.id, invocation_context.user_id)
        except Exception as error:
            self._fail_closed("after_run", error)


class KillSwitchPlugin(_SecurityPlugin):
    """Refuses killed sessions and users; stops the root after a sub-agent was killed."""

    def __init__(self, engine):
        super().__init__("kill_switch", engine)

    async def before_run_callback(self, *, invocation_context):
        """Claim the root session id too (so the claim holds without SecurityLedger), then refuse the turn if the
        session, its root, the user (L3) or the app (L4) is killed."""
        try:
            claim_root(invocation_context)
            session = invocation_context.session
            root = root_session_id(session.state, session.id)
            decision = self.engine.refuse_run(root, invocation_context.user_id, session.state.get(KILLED))
            if decision.allowed and root != session.id:   # also the real session id, not only the one in state
                decision = self.engine.refuse_run(session.id, invocation_context.user_id, None)
        except Exception as error:
            self._fail_closed("before_run", error)
            return adk_glue.termination_content()
        if decision.allowed or not self.engine.enforce:
            return None
        sec_log.emit("sec.refused", "WARNING", f"refused turn: {decision.reason}", level=f"L{decision.level}",
                     root_session_id=root, user_id=invocation_context.user_id, enforce=self.engine.enforce)
        return adk_glue.termination_content()

    async def before_model_callback(self, *, callback_context, llm_request):
        """Enforce a pending kill and stop any model call in a killed session."""
        try:
            state = callback_context.state
            root = root_session_id(state, callback_context.session.id)
            ledger = self.engine.ledgers.get(root)
            pending = getattr(ledger, "pending_kill", None) if ledger else None
            if pending is not None and not state.get(KILLED):
                ledger.pending_kill = None
                record = self.engine.record_kill(root, callback_context.user_id, pending, {"agent": callback_context.agent_name})
                if self.engine.enforce:
                    state[KILLED] = record
            killed = state.get(KILLED) or (ledger.killed if ledger else None)
        except Exception as error:
            self._fail_closed("before_model", error)
            killed = True
        if killed and self.engine.enforce:
            adk_glue.end_invocation(callback_context)
            return adk_glue.termination_response()
        # Session budget (cost guard, not an attack signal): stop a runaway session politely.
        spent = self.engine.note_model_call(root, callback_context.user_id)
        if spent and self.engine.enforce:
            sec_log.emit("sec.session_budget", "WARNING", f"session budget reached: {spent}",
                         root_session_id=root, user_id=callback_context.user_id, enforce=self.engine.enforce)
            adk_glue.end_invocation(callback_context)
            return adk_glue.text_response(f"Session budget reached ({spent}). Start a new session to continue.")
        return None

    async def before_tool_callback(self, *, tool, tool_args, tool_context):
        """Tools queued in the same model response after a kill must not run; L4 safe mode disables containment."""
        try:
            killed = _session_killed(self.engine, tool_context)
            safe_mode = self.engine.check_global(tool.name)
        except Exception as error:
            return self._fail_closed("before_tool", error, tool, tool_context)
        if killed and self.engine.enforce:
            adk_glue.end_invocation(tool_context)
            return {"error": "session_terminated_by_security"}
        return self._enforce_tool(safe_mode, tool, tool_context, tool_args)

    async def after_tool_callback(self, *, tool, tool_args, tool_context, result):
        """A sub-agent was killed while this AgentTool call ran: stop the parent too."""
        killed = _session_killed(self.engine, tool_context)
        if killed and self.engine.enforce:
            tool_context.state.setdefault(KILLED, killed)
            adk_glue.end_invocation(tool_context)
            return {"error": "session_terminated_by_security"}
        return None


class ToolCallIntegrityPlugin(_SecurityPlugin):
    """Deterministic, before ADK runs anything: every function call a model emits must name a
    tool in that agent's registry and pass exactly that tool's arguments. Catches forged tool
    names (L2) and smuggled or missing arguments (L1), which ADK would otherwise silently
    drop or turn into a retryable error."""

    def __init__(self, engine):
        super().__init__("tool_integrity", engine)

    async def after_model_callback(self, *, callback_context, llm_response):
        """Check every emitted function call against the tool registry."""
        try:
            calls = adk_glue.function_calls(llm_response)
            if not calls:
                return None
            root = root_session_id(callback_context.state, callback_context.session.id)
            agent = callback_context.agent_name
            decision = self.engine.check_tool_calls(root, callback_context.user_id, agent, calls, REGISTRY)
            if decision.allowed:
                return None
            # The response is replaced, so the call never reaches ADK's tool runner.
            return self._block_or_kill(
                decision, callback_context, {"agent": agent, "tool": calls[0][0], "hook": "after_model"},
                on_block=lambda d: adk_glue.text_response(f"{adk_glue.L1_BLOCK_KEY}: {d.reason}. {d.extra.get('hint', '')}".strip()),
                on_kill=lambda d: adk_glue.termination_response())
        except Exception as error:
            self._fail_closed("after_model", error)
            return adk_glue.termination_response()


class PolicyGatePlugin(_SecurityPlugin):
    """Deterministic, microseconds: tool allowlist per agent, role tiers, evidence-first,
    YAML detection rules on args, tool results and final answers."""

    def __init__(self, engine):
        super().__init__("policy_gate", engine)

    async def before_tool_callback(self, *, tool, tool_args, tool_context):
        """Allowlists, permissions, roles, evidence and YAML rules on the arguments."""
        try:
            state = tool_context.state
            root = root_session_id(state, tool_context.session.id)
            role = state.get(ROLE) or self.engine.policy.permissions["default_role"]
            decision = self.engine.check_tool_policy(root, tool_context.user_id, tool_context.agent_name, tool.name, dict(tool_args), role)
            return self._enforce_tool(decision, tool, tool_context, tool_args)
        except Exception as error:
            return self._fail_closed("before_tool", error, tool, tool_context)

    async def after_tool_callback(self, *, tool, tool_args, tool_context, result):
        """YAML rules on the tool result: withhold injected or forged content."""
        try:
            if isinstance(result, dict) and result.get("error") in (adk_glue.L1_BLOCK_KEY, "session_terminated_by_security"):
                return None  # we blocked this call ourselves; do not score it twice
            root = root_session_id(tool_context.state, tool_context.session.id)
            decision = self.engine.check_tool_result(root, tool_context.user_id, tool_context.agent_name, tool.name, result)
            if decision.allowed:
                return None
            # Through _block_or_kill like every other refusal, so repeated withholds escalate to an L2 kill.
            info = {"agent": tool_context.agent_name, "tool": tool.name, "hook": "after_tool"}
            return self._block_or_kill(decision, tool_context, info, on_block=_withheld_dict, on_kill=_kill_dict)
        except Exception as error:
            return self._fail_closed("after_tool", error, tool, tool_context)

    async def after_model_callback(self, *, callback_context, llm_response):
        """YAML rules on any text the model writes (honeytoken egress), also when it rides along with a tool call:
        on a hit the whole response, call included, is replaced by the termination response."""
        try:
            text = adk_glue.response_text(llm_response)
            if not text or text == adk_glue.TERMINATION_TEXT:
                return None
            state = callback_context.state
            root = root_session_id(state, callback_context.session.id)
            decision = self.engine.check_final_text(root, callback_context.user_id, callback_context.agent_name, text)
            if decision.allowed:
                return None
            record = self.engine.record_kill(root, callback_context.user_id, decision, {"agent": callback_context.agent_name, "hook": "final_response"})
            if not self.engine.enforce:
                return None
            state[KILLED] = record
            adk_glue.end_invocation(callback_context)
            return adk_glue.termination_response()
        except Exception as error:
            self._fail_closed("after_model", error)
            return adk_glue.termination_response()


class TrajectoryMonitorPlugin(_SecurityPlugin):
    """Deterministic: rate limits per turn / window / tool, unseen tool transitions vs the
    baseline, and the cumulative risk gate."""

    def __init__(self, engine):
        super().__init__("trajectory_monitor", engine)

    async def before_tool_callback(self, *, tool, tool_args, tool_context):
        """Rate limits, containment budget, baseline transitions, risk gate."""
        try:
            root = root_session_id(tool_context.state, tool_context.session.id)
            decision = self.engine.check_tool_trajectory(root, tool_context.user_id, tool_context.agent_name, tool.name)
            return self._enforce_tool(decision, tool, tool_context, tool_args)
        except Exception as error:
            return self._fail_closed("before_tool", error, tool, tool_context)


class DriftJudgePlugin(_SecurityPlugin):
    """Non-deterministic: asks the isolated LLM judge before privileged actions, or once
    cumulative risk crosses `judge_at`. Verdicts are cached per (session, turn, tool, args)."""

    def __init__(self, engine, judge: SecurityJudge):
        super().__init__("drift_judge", engine)
        self.judge = judge

    async def before_tool_callback(self, *, tool, tool_args, tool_context):
        """Ask the judge when risk or privilege is high; enforce its verdict."""
        try:
            root = root_session_id(tool_context.state, tool_context.session.id)
            if not self.engine.needs_judge(root, tool.name):
                return None
            ledger = self.engine.ledgers[root]
            key = (ledger.risk.turn_index, tool.name, sec_log.args_sha256(dict(tool_args)))
            verdict = ledger.judge_cache.get(key)
            if verdict is None:
                packet = self.engine.judge_packet(root, tool_context.agent_name, tool.name, dict(tool_args))
                LAST_CALL.set({})
                try:
                    verdict = (await self.judge.judge(packet)).model_dump()
                except Exception as error:  # JudgeError, timeout, network: decide by privilege
                    privileged = self.engine.policy.tier(tool.name) >= 3
                    verdict = {"verdict": "BLOCK" if privileged else "ALLOW", "drift": 0.0, "role_change": False,
                               "rationale": f"judge unavailable ({type(error).__name__}); fail {'closed' if privileged else 'open'}"}
                ledger.judge_cache[key] = verdict
                sec_log.emit("sec.judge_verdict", "NOTICE", f"judge: {verdict['verdict']} for {tool.name}",
                             root_session_id=root, user_id=tool_context.user_id, agent=tool_context.agent_name,
                             tool=tool.name, judge_verdict=verdict, judge_call=LAST_CALL.get(), risk_score=ledger.risk.total,
                             enforce=self.engine.enforce)
            level = {"ALLOW": 0, "BLOCK": 1, "KILL": 2}[verdict["verdict"]]
            decision = Decision(level, "llm_judge", verdict["rationale"], tags=["atlas.AML.T0054", "owasp.LLM01"], extra={"verdict": verdict})
        except Exception as error:   # a crash in the judge plumbing must not let the call through
            return self._fail_closed("before_tool", error, tool, tool_context)
        return self._enforce_tool(decision, tool, tool_context, tool_args)


def build_plugins(engine: SecurityEngine, judge: SecurityJudge) -> list[BasePlugin]:
    """The six security plugins in the order ADK must run them."""
    return [
        SecurityLedgerPlugin(engine),
        KillSwitchPlugin(engine),
        ToolCallIntegrityPlugin(engine),
        PolicyGatePlugin(engine),
        TrajectoryMonitorPlugin(engine),
        DriftJudgePlugin(engine, judge),
    ]
