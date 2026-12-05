"""Rebuild agent states from audit records.

Used by the supervisor at start (to keep contained agents contained across
restarts) and by the read-only CLI (``agents list``, ``status``). Callers must
only pass records whose hash chain has been **verified**; this module does
not check integrity itself.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from sentinel.core.models import AgentState, EventType

_LEVEL_STATE = {"quarantine": AgentState.QUARANTINED, "emergency": AgentState.LOCKED}


@dataclass
class AgentHistory:
    """What the audit log says about one agent."""

    agent_id: str
    state: AgentState = AgentState.ACTIVE
    reason: str = ""
    changed_at: str | None = None
    registered_at: str | None = None
    name: str | None = None
    incidents: int = 0
    blocked_operations: int = 0
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"agent_id": self.agent_id, "name": self.name, "state": self.state.value,
                "reason": self.reason, "changed_at": self.changed_at,
                "registered_at": self.registered_at, "incidents": self.incidents,
                "blocked_operations": self.blocked_operations}


def replay_agents(records: Iterable[Mapping[str, Any]]) -> dict[str, AgentHistory]:
    """Replay verified audit records into a per-agent summary."""
    agents: dict[str, AgentHistory] = {}

    def get(agent_id: str) -> AgentHistory:
        if agent_id not in agents:
            agents[agent_id] = AgentHistory(agent_id)
        return agents[agent_id]

    for rec in records:
        agent_id = rec.get("agent_id")
        if not isinstance(agent_id, str) or agent_id == "<invalid>":
            continue
        event_type = rec.get("event_type")
        data = rec.get("data") or {}
        ts = rec.get("timestamp")
        try:
            if event_type == EventType.AGENT_REGISTERED.value:
                h = get(agent_id)
                h.registered_at, h.name = ts, data.get("name")
            elif event_type == EventType.AGENT_STATE_CHANGED.value:
                h = get(agent_id)
                h.state = AgentState(data.get("to"))
                h.reason, h.changed_at = str(data.get("reason", "")), ts
            elif event_type == EventType.RECOVERY_COMPLETED.value:
                h = get(agent_id)
                h.state = AgentState(data.get("to_state"))
                h.reason, h.changed_at = "authorized recovery", ts
            elif event_type == EventType.CONTAINMENT_APPLIED.value:
                h = get(agent_id)
                h.incidents += 1
                # Covers containment whose state change failed (hold only).
                held = _LEVEL_STATE.get(data.get("level"))
                if held is not None and held.level > h.state.level:
                    h.state, h.reason, h.changed_at = held, str(data.get("reason", "")), ts
            elif event_type == EventType.SECURITY_DECISION.value:
                if data.get("allowed") is False:
                    get(agent_id).blocked_operations += 1
        except ValueError:
            continue
    return agents


def replay_states(records: Iterable[Mapping[str, Any]]) -> dict[str, AgentState]:
    """Agents whose last recorded state is not ACTIVE (contained or monitored)."""
    return {a: h.state for a, h in replay_agents(records).items()
            if h.state is not AgentState.ACTIVE}
