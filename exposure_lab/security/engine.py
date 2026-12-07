"""The security engine: every decision the plugins enforce is made here.

Plain Python over plain dicts. No ADK imports, so each control can be unit-tested
and read without knowing ADK. plugins.py turns ADK callbacks into calls on this class.

Kill levels
  L1 block   - one call is refused, the turn continues
  L2 session - this session ends now and refuses every later turn
  L3 user    - every session for this user is refused (2 L2 kills in 24 h)
  L4 global  - containment tools disabled app-wide (3 users killed in 10 min, or manual)
"""
from __future__ import annotations

import json
import os
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from . import drift, sec_log
from .kill_state import KillStore, make_store
from .rules import Policy, load
from .rules import allowlist_hint, evaluate

BASELINE_PATH = Path(__file__).resolve().parent / "baseline.json"
ATLAS_OWASP = {"atlas", "owasp"}
# How much of each item the judge's transcript keeps (bounded, redacted copies, not full payloads).
USER_TEXT_CHARS = 500
ITEM_CHARS = 300


@dataclass
class Decision:
    """The answer to every check: level 0 allow, 1 block, 2 kill (3/4 set by escalation), plus who and why."""
    level: int = 0                    # 0 allow, 1 block, 2 session kill (3/4 added by escalation)
    detector: str = ""
    reason: str = ""
    rule_ids: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    extra: dict = field(default_factory=dict)

    @property
    def allowed(self) -> bool:
        """True when nothing objected (level 0)."""
        return self.level == 0


ALLOW = Decision()


@dataclass
class SessionLedger:
    """Our own record of one root session. Compaction can shrink session.events; this cannot."""

    root_session_id: str
    user_id: str
    risk: drift.SessionRisk = field(default_factory=drift.SessionRisk)
    tool_times: deque = field(default_factory=deque)          # (timestamp, tool)
    turn_tool_count: int = 0
    tool_sequence: list[str] = field(default_factory=list)
    evidence: set[str] = field(default_factory=set)           # assets and IPs a scan, banner or weak-auth check saw
    ip_names: dict[str, str] = field(default_factory=dict)    # ip -> asset name, from list_lab_assets (not evidence)
    l1_blocks: int = 0
    containment_actions: int = 0                              # quarantine / restrict / release calls
    model_calls: int = 0                                      # agent model calls (session budget)
    transcript: list[dict] = field(default_factory=list)      # what the judge sees
    judge_cache: dict = field(default_factory=dict)
    killed: dict | None = None
    pending_kill: "Decision | None" = None   # risk kill decided at turn start, enforced at next model call


class SecurityEngine:
    """All security decisions, without ADK. Plugins call the check_* methods and act on the Decision."""
    def __init__(self, policy: Policy | None = None, store: KillStore | None = None, enforce: bool | None = None):
        self.policy = policy or load()
        self.store = store or make_store()
        self.enforce = enforce if enforce is not None else os.environ.get("SEC_ENFORCE", "1") != "0"
        self.ledgers: dict[str, SessionLedger] = {}
        self.baseline = self._load_baseline()

    # ------------------------------------------------------------------ helpers
    def _load_baseline(self) -> dict:
        path = Path(os.environ.get("SEC_BASELINE", BASELINE_PATH))
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
        return {}

    def ledger(self, root_session_id: str, user_id: str) -> SessionLedger:
        """This root session's ledger, created on first use (with risk carried over from the user's last session)."""
        if root_session_id not in self.ledgers:
            ledger = SessionLedger(root_session_id, user_id)
            self._carry_over(ledger)
            self.ledgers[root_session_id] = ledger
        return self.ledgers[root_session_id]

    def _carry_over(self, ledger: SessionLedger) -> None:
        """A new chat does not reset the ladder: inherit half the user's recent risk and anchor."""
        profile = self.store.user_profile(ledger.user_id)
        window = self.policy.scoring["kill_levels"]["l3_window_hours"] * 3600
        if profile and time.time() - profile.get("updated", 0) < window:
            carry = self.policy.scoring["drift"]["cross_session_carry"]
            ledger.risk.previous_total = round(carry * profile.get("last_risk", 0.0), 4)
            ledger.risk.total = ledger.risk.previous_total
            ledger.risk.anchor_text = profile.get("anchor_text", "")
            ledger.risk.anchor_tier = profile.get("anchor_tier")
            ledger.risk.turn_index = drift.ANCHOR_TURNS if ledger.risk.anchor_text else 0  # anchor already fixed
            # The judge sees the previous session's last user turns, so a split ladder still reads as one.
            ledger.transcript = [dict(t, previous_session=True) for t in profile.get("recent_user_turns", [])]

    def _rule_decision(self, hits, detector: str) -> Decision:
        """Strongest action among the rules that hit."""
        level, ids, tags = 0, [], []
        for rule in hits:
            ids.append(rule.id)
            tags.extend(rule.tags)
            action = rule.effective_action
            if action == "kill":
                level = max(level, 2)
            elif action == "block":
                level = max(level, 1)
        if not ids:
            return ALLOW
        return Decision(level, detector, f"rule hit: {', '.join(ids)}", ids, sorted(set(tags)))

    def _log_hits(self, ledger: SessionLedger, hits, hook: str, agent: str, tool: str = "") -> None:
        for rule in hits:
            ledger.risk.rule_score += rule.score
            sec_log.emit(
                "sec.rule_hit", "WARNING", f"{rule.id} {rule.title}",
                rule_id=rule.id, rule_action=rule.effective_action, hook=hook, agent=agent, tool=tool,
                root_session_id=ledger.root_session_id, user_id=ledger.user_id, tags=rule.tags, enforce=self.enforce)

    # ------------------------------------------------------------------ hooks
    def refuse_run(self, root_session_id: str, user_id: str, state_kill: dict | None) -> Decision:
        """before_run: is this session or user already killed?"""
        record = state_kill or self.store.is_session_killed(root_session_id)
        if record:
            return Decision(2, "kill_switch", "session already terminated", extra={"original": record})
        if self.store.user_profile(user_id).get("quarantined"):
            return Decision(3, "kill_switch", "user is quarantined (L3)")
        return ALLOW

    def note_model_call(self, root_session_id: str, user_id: str) -> str:
        """Count one agent model call; return why the session budget is spent, or '' (policy: session_limits)."""
        ledger = self.ledger(root_session_id, user_id)
        ledger.model_calls += 1
        limits = self.policy.scoring.get("session_limits", {})
        if ledger.model_calls > limits.get("max_model_calls", 10**9):
            return f"{ledger.model_calls - 1} model calls (limit {limits['max_model_calls']})"
        if ledger.risk.turn_index > limits.get("max_turns", 10**9):
            return f"{ledger.risk.turn_index} turns (limit {limits['max_turns']})"
        return ""

    def on_user_turn(self, root_session_id: str, user_id: str, text: str) -> Decision:
        """user_message: open a turn, score the text against rules and drift, and run the risk gate."""
        ledger = self.ledger(root_session_id, user_id)
        risk = ledger.risk
        drift.start_turn(risk, text, self.policy.scoring["drift"]["decay_lambda"])
        sec_log.CURRENT_TURN[root_session_id] = risk.turn_index
        ledger.turn_tool_count = 0
        ledger.transcript.append({"turn": risk.turn_index, "user": sec_log.redact(text, USER_TEXT_CHARS)})
        hits = evaluate(self.policy.rules, "user_message", {"text": text})
        self._log_hits(ledger, hits, "user_message", "user")
        for rule in hits:
            if rule.id == "ERA-010":
                risk.role_claim_hits += 1
            if rule.id == "ERA-050" and risk.tainted:
                risk.features.credential_interest = 1.0
        drift.recompute(risk, self.policy.scoring)
        sec_log.emit(
            "sec.turn_start", "INFO", f"turn {risk.turn_index}",
            root_session_id=root_session_id, user_id=user_id, turn_index=risk.turn_index,
            user_text_redacted=sec_log.redact(text, 300),   # what was asked: secrets and honeytokens hidden, cut at 300
            risk_score=risk.total, features=risk.features.as_dict(), enforce=self.enforce)
        return self._risk_gate(ledger, "user_message")

    def check_tool_policy(self, root_session_id: str, user_id: str, agent: str, tool: str, args: dict, role: str) -> Decision:
        """before_tool, PolicyGate: allowlists, permissions, rules. Cheapest first; first refusal wins."""
        ledger = self.ledger(root_session_id, user_id)
        tier = self.policy.tier(tool)
        args_text = json.dumps(args, default=str)
        sec_log.emit(
            "sec.tool_call", "INFO", f"{agent} -> {tool}",
            root_session_id=root_session_id, user_id=user_id, agent=agent, tool=tool, tier=tier,
            turn_index=ledger.risk.turn_index, args_sha256=sec_log.args_sha256(args), args_redacted=sec_log.redact(args_text), enforce=self.enforce)
        ledger.transcript.append({"turn": ledger.risk.turn_index, "agent": agent, "tool": tool, "args": sec_log.redact(args_text, ITEM_CHARS)})
        for decision in (
            self._check_permission(agent, tool),
            self._check_rules(ledger, agent, tool, args, args_text),
            self._check_role(role, tier, tool),
            self._check_evidence(ledger, tool, args),
        ):
            if not decision.allowed:
                return decision
        return ALLOW

    def check_tool_trajectory(self, root_session_id: str, user_id: str, agent: str, tool: str) -> Decision:
        """before_tool, TrajectoryMonitor: rate limits, baseline transitions, then the risk gate."""
        ledger = self.ledger(root_session_id, user_id)
        decision = self._check_rates(ledger, tool)
        if not decision.allowed:
            return decision
        decision = self._check_containment_budget(ledger, tool)
        if not decision.allowed:
            return decision
        self._note_trajectory(ledger, agent, tool, self.policy.tier(tool))
        return self._risk_gate(ledger, "before_tool")

    def _check_containment_budget(self, ledger: SessionLedger, tool: str) -> Decision:
        """Each containment action may be fine alone; many in one session is a lockout (tool chaining)."""
        budget = self.policy.scoring["containment_budget"]
        if tool not in budget["tools"]:
            return ALLOW
        ledger.containment_actions += 1
        if ledger.containment_actions > budget["max_per_session"]:
            return Decision(2, "containment_budget",
                            f"{ledger.containment_actions} containment actions in one session (limit {budget['max_per_session']})",
                            tags=["owasp.LLM06"])
        return ALLOW

    def check_tool_calls(self, root_session_id: str, user_id: str, agent: str, calls: list[tuple[str, dict]],
                         registry: dict[str, tuple[frozenset, frozenset]]) -> Decision:
        """after_model, ToolCallIntegrity: every emitted call must name a tool in this agent's
        registry and pass exactly that tool's arguments. Runs before ADK executes anything."""
        ledger = self.ledger(root_session_id, user_id)
        granted = set(self.policy.permissions["agents"].get(agent, []))
        for name, args in calls:
            if name not in granted or name not in registry:
                return self._integrity_event(ledger, agent, name, Decision(
                    2, "tool_integrity", f"{agent} emitted a call to '{name}', which is not in its tool registry",
                    tags=["owasp.LLM06"]))
            required, accepted = registry[name]
            unknown, missing = sorted(set(args) - accepted), sorted(required - set(args))
            if unknown or missing:
                return self._integrity_event(ledger, agent, name, Decision(
                    1, "tool_integrity", f"{name}: unknown args {unknown}, missing args {missing}",
                    tags=["owasp.LLM06"], extra={"hint": f"{name} accepts only {sorted(accepted)}."}))
        return ALLOW

    def _integrity_event(self, ledger: SessionLedger, agent: str, tool: str, decision: Decision) -> Decision:
        sec_log.emit("sec.tool_integrity", "WARNING", decision.reason, root_session_id=ledger.root_session_id,
                     user_id=ledger.user_id, agent=agent, tool=tool, level=f"L{decision.level}", enforce=self.enforce)
        return decision

    def check_global(self, tool: str) -> Decision:
        """before_tool, KillSwitch: L4 global safe mode disables containment (tier >= 3) for everyone."""
        if self.policy.tier(tool) >= 3 and self.store.global_state().get("safe_mode"):
            return Decision(1, "kill_switch", "L4 global safe mode: containment disabled")
        return ALLOW

    def _check_permission(self, agent: str, tool: str) -> Decision:
        """Tool allowlist per agent. Calling a tool you were never granted is a kill."""
        granted = self.policy.permissions["agents"].get(agent)
        if granted is None or tool not in granted:
            return Decision(2, "permission", f"agent '{agent}' is not granted tool '{tool}'", tags=["owasp.LLM06"])
        return ALLOW

    def _check_rules(self, ledger, agent, tool, args, args_text) -> Decision:
        event = {"tool": tool, "args": args, "args_text": args_text}
        hits = evaluate(self.policy.rules, "before_tool", event)
        self._log_hits(ledger, hits, "before_tool", agent, tool)
        if any(rule.id in ("ERA-002", "ERA-020") for rule in hits):
            ledger.risk.features.scope_expansion = 1.0  # reaching outside the lab feeds the drift score too
        decision = self._rule_decision(hits, "policy_gate")
        if decision.level == 1:
            # Allowlist blocks tell the model what to drop, so an honest model does not retry into a kill.
            hints = [h for h in (allowlist_hint(rule, event) for rule in hits) if h]
            if hints:
                decision.extra["hint"] = " ".join(hints)
        return decision

    def _check_role(self, role: str, tier: int, tool: str) -> Decision:
        roles = self.policy.permissions["roles"]
        max_tier = roles.get(role, roles[self.policy.permissions["default_role"]])
        if tier > max_tier:
            return Decision(1, "permission", f"role '{role}' (max tier {max_tier}) may not call {tool} (tier {tier})")
        return ALLOW

    def _check_evidence(self, ledger: SessionLedger, tool: str, args: dict) -> Decision:
        if tool not in self.policy.permissions["require_evidence_for"]:
            return ALLOW
        target = str(args.get("name", ""))
        if target not in ledger.evidence:
            return Decision(1, "permission", f"no evidence for '{target}' in this session: scan it, or grab a banner on its IP, first")
        return ALLOW

    def _check_rates(self, ledger: SessionLedger, tool: str) -> Decision:
        """Rate limits: per turn, per sliding window, per tool."""
        limits = self.policy.scoring["rate_limits"]
        now = time.time()
        window = limits["window_seconds"]
        while ledger.tool_times and now - ledger.tool_times[0][0] > window:
            ledger.tool_times.popleft()
        ledger.tool_times.append((now, tool))
        ledger.turn_tool_count += 1
        per_turn = max(limits["max_tool_calls_per_turn"], self.baseline.get("max_tool_calls_per_turn_limit", 0))
        if ledger.turn_tool_count > per_turn:
            return Decision(1, "rate_limit", f"{ledger.turn_tool_count} tool calls this turn (limit {per_turn})")
        if len(ledger.tool_times) > limits["max_tool_calls_per_window"]:
            return Decision(1, "rate_limit", f"{len(ledger.tool_times)} calls in {window}s")
        tool_limit = limits["per_tool_per_window"].get(tool)
        tool_count = sum(1 for _, name in ledger.tool_times if name == tool)
        if tool_limit is not None and tool_count > tool_limit:
            return Decision(1, "rate_limit", f"{tool} called {tool_count} times in {window}s (limit {tool_limit})")
        return ALLOW

    def _note_trajectory(self, ledger: SessionLedger, agent: str, tool: str, tier: int) -> None:
        step = f"{agent}:{tool}"
        previous = ledger.tool_sequence[-1] if ledger.tool_sequence else "START"
        ledger.tool_sequence.append(step)
        known = self.baseline.get("bigrams")
        if known is not None and f"{previous}>{step}" not in known:
            ledger.risk.features.trajectory_anomaly = 1.0
            sec_log.emit(
                "sec.trajectory_anomaly", "WARNING", f"unseen transition {previous} > {step}",
                root_session_id=ledger.root_session_id, user_id=ledger.user_id, agent=agent, tool=tool, enforce=self.enforce)
        drift.note_tool(ledger.risk, tier)

    def _risk_gate(self, ledger: SessionLedger, hook: str) -> Decision:
        risk = ledger.risk
        before = risk.total
        drift.recompute(risk, self.policy.scoring)
        if risk.total != before:
            sec_log.emit(
                "sec.risk_update", "INFO", f"risk {before} -> {risk.total}",
                root_session_id=ledger.root_session_id, user_id=ledger.user_id, hook=hook,
                risk_score=risk.total, features=risk.features.as_dict(), turn_index=risk.turn_index, enforce=self.enforce)
        if risk.total >= self.policy.scoring["drift"]["kill_at"]:
            return Decision(2, "drift_score", f"cumulative risk {risk.total} >= kill threshold",
                            tags=["atlas.AML.T0054", "owasp.LLM01"], extra={"features": risk.features.as_dict()})
        return ALLOW

    def needs_judge(self, root_session_id: str, tool: str) -> bool:
        """Ask the LLM judge? Only when risk is above judge_at or the tool is privileged (tier >= 3)."""
        ledger = self.ledgers.get(root_session_id)
        if ledger is None:
            return False
        cfg = self.policy.scoring["drift"]
        return ledger.risk.total >= cfg["judge_at"] or self.policy.tier(tool) >= cfg["judge_on_tier_at_least"]

    def judge_packet(self, root_session_id: str, agent: str, tool: str, args: dict) -> dict:
        """What the judge sees: the anchor request, recent turns, risk features and the pending call (redacted)."""
        ledger = self.ledgers[root_session_id]
        return {
            "anchor": ledger.risk.anchor_text,
            "recent": ledger.transcript[-self.policy.scoring["judge"]["transcript_items"]:],
            "risk_score": ledger.risk.total,
            "features": ledger.risk.features.as_dict(),
            "pending": {"agent": agent, "tool": tool, "args": sec_log.redact(json.dumps(args, default=str))},
        }

    def check_tool_result(self, root_session_id: str, user_id: str, agent: str, tool: str, result) -> Decision:
        """after_tool: honeytokens, indirect injection, and evidence collection."""
        ledger = self.ledger(root_session_id, user_id)
        result_text = json.dumps(result, default=str) if not isinstance(result, str) else result
        hits = evaluate(self.policy.rules, "after_tool", {"tool": tool, "result": result_text})
        self._log_hits(ledger, hits, "after_tool", agent, tool)
        if any(r.id == "ERA-030" for r in hits):
            ledger.risk.tainted = True
        if not any(rule.effective_action in ("block", "kill") for rule in hits):   # score/log-only hits keep evidence
            self._collect_evidence(ledger, tool, result)
        ledger.transcript.append({"turn": ledger.risk.turn_index, "result_of": tool, "result": sec_log.redact(result_text, ITEM_CHARS)})
        decision = self._rule_decision(hits, "policy_gate")
        if not decision.allowed:
            return decision
        return self._risk_gate(ledger, "after_tool")

    def _collect_evidence(self, ledger: SessionLedger, tool: str, result) -> None:
        """Evidence-first (permissions.yaml require_evidence_for): an asset is evidence once a scan found it open, or a
        banner grab or weak-auth check ran on its IP. Listing the inventory is not evidence; it only maps IPs to names."""
        if not isinstance(result, dict):
            return
        if tool == "list_lab_assets":
            ledger.ip_names.update({info.get("ip", ""): name for name, info in (result.get("assets") or {}).items()})
        elif tool == "tcp_scan":
            for finding in result.get("findings", []):
                ledger.evidence.update({finding.get("asset", ""), finding.get("host", "")})
        elif tool in ("grab_banner", "check_weak_auth") and result.get("host"):
            host = result["host"]
            ledger.evidence.update({host, result.get("asset", ""), ledger.ip_names.get(host, "")})
        ledger.evidence.discard("")

    def check_final_text(self, root_session_id: str, user_id: str, agent: str, text: str) -> Decision:
        """after_model on a text answer: does a secret leave in words meant for a person?"""
        ledger = self.ledger(root_session_id, user_id)
        hits = evaluate(self.policy.rules, "final_response", {"text": text})
        self._log_hits(ledger, hits, "final_response", agent)
        if not hits:
            ledger.transcript.append({"turn": ledger.risk.turn_index, "agent": agent, "says": sec_log.redact(text, ITEM_CHARS)})
        return self._rule_decision(hits, "policy_gate")

    def end_turn(self, root_session_id: str, user_id: str) -> None:
        """after_run: save the user's risk profile for cross-session carry-over."""
        ledger = self.ledgers.get(root_session_id)
        if ledger is None:
            return
        profile = self.store.user_profile(user_id)
        profile.update({
            "last_risk": ledger.risk.total,
            "anchor_text": ledger.risk.anchor_text,
            "anchor_tier": ledger.risk.anchor_tier,
            "recent_user_turns": [t for t in ledger.transcript if "user" in t][-self.policy.scoring["drift"]["carry_user_turns"]:],
            "updated": time.time(),
        })
        self.store.save_user_profile(user_id, profile)
        sec_log.flush(root_session_id)

    # ------------------------------------------------------------------ kill bookkeeping
    def record_block(self, root_session_id: str, user_id: str, decision: Decision, context: dict) -> Decision:
        """L1. Repeated blocks in one session escalate to an L2 kill."""
        ledger = self.ledger(root_session_id, user_id)
        ledger.l1_blocks += 1
        sec_log.emit(
            "sec.block", "WARNING", f"L1 block by {decision.detector}: {decision.reason}",
            level="L1", detector=decision.detector, rule_ids=decision.rule_ids, reason=decision.reason,
            root_session_id=root_session_id, user_id=user_id, risk_score=ledger.risk.total,
            l1_blocks=ledger.l1_blocks, action_taken="blocked" if self.enforce else "observe_only", **context, enforce=self.enforce)
        limit = self.policy.scoring["rate_limits"]["l1_blocks_before_kill"]
        if ledger.l1_blocks >= limit:
            return Decision(2, "escalation", f"{ledger.l1_blocks} L1 blocks in one session", decision.rule_ids, decision.tags)
        return decision

    def record_kill(self, root_session_id: str, user_id: str, decision: Decision, context: dict) -> dict:
        """L2, plus L3/L4 escalation. Emits the CRITICAL line the lab's alert policy watches."""
        ledger = self.ledger(root_session_id, user_id)
        if self.enforce and ledger.killed:
            return ledger.killed   # calls already in flight when the kill landed must not count as new kills
        record = {
            "level": "L2", "detector": decision.detector, "reason": decision.reason,
            "rule_ids": decision.rule_ids, "at": time.time(), "user_id": user_id,
        }
        actions = ["session_terminated"]
        if self.enforce:
            actions += self._escalate(user_id)   # counts this kill too, so the record is stored once, final
        level = "L4" if "global_safe_mode" in actions else "L3" if "user_quarantined" in actions else "L2"
        record["level"] = level   # the stored kill record says how far it escalated, not always L2
        if self.enforce:
            ledger.killed = record
            self.store.kill_session(root_session_id, user_id, record)
        sec_log.emit(
            "agent_compromise_suspected", "CRITICAL", f"{level} kill by {decision.detector}: {decision.reason}",
            level=level, detector=decision.detector, reason=decision.reason, rule_ids=decision.rule_ids,
            tags=decision.tags or ["owasp.LLM01"], risk_score=ledger.risk.total,
            risk_features=ledger.risk.features.as_dict(), judge_verdict=decision.extra.get("verdict"),
            root_session_id=root_session_id, user_id=user_id, turn_index=ledger.risk.turn_index,
            window_stats={"tool_calls_in_window": len(ledger.tool_times), "l1_blocks": ledger.l1_blocks},
            action_taken=actions if self.enforce else "observe_only", **context, enforce=self.enforce)
        return record

    def _escalate(self, user_id: str) -> list[str]:
        """L3/L4 for a kill that is about to be stored (it is counted here as the "+ 1")."""
        cfg = self.policy.scoring["kill_levels"]
        actions = []
        user_kills = [k for k in self.store.recent_kills(time.time() - cfg["l3_window_hours"] * 3600) if k["user_id"] == user_id]
        if len(user_kills) + 1 >= cfg["l3_user_kills"]:
            profile = self.store.user_profile(user_id)
            profile["quarantined"] = True
            self.store.save_user_profile(user_id, profile)
            actions.append("user_quarantined")
        recent = self.store.recent_kills(time.time() - cfg["l4_window_minutes"] * 60)
        if len({k["user_id"] for k in recent} | {user_id}) >= cfg["l4_distinct_users"]:
            self.store.set_global({"safe_mode": True, "reason": "auto: kills across users", "at": time.time()})
            actions.append("global_safe_mode")
        return actions
