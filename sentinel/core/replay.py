"""Rebuild agent states from audit records.

Used by the supervisor at start (to keep contained agents contained across
restarts) and by the read-only CLI (``agents list``, ``status``). Callers must
only pass records whose hash chain has been **verified**; this module does
not check integrity itself.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Iterable, Mapping

from sentinel.core.models import AgentState, EventType

_LEVEL_STATE = {"quarantine": AgentState.QUARANTINED, "emergency": AgentState.LOCKED}


def _parse_time(value: Any) -> datetime | None:
    """An aware ISO-8601 time, or None if missing or unparseable."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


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
    #: The latest containment incident (Phase 7): state change to a contained
    #: state, repeat containment, ``containment.applied`` (its ``incident_at``)
    #: or ``containment.fallback_hold``.
    contained_at: datetime | None = None
    #: True if some containment record's time could not be read.
    contained_at_unknown: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {"agent_id": self.agent_id, "name": self.name, "state": self.state.value,
                "reason": self.reason, "changed_at": self.changed_at,
                "registered_at": self.registered_at, "incidents": self.incidents,
                "blocked_operations": self.blocked_operations}

    def _note_incident(self, *times: Any) -> None:
        """Record a containment incident at the first readable time given."""
        for value in times:
            parsed = _parse_time(value)
            if parsed is not None:
                if self.contained_at is None or parsed > self.contained_at:
                    self.contained_at = parsed
                return
        self.contained_at_unknown = True

    def restore_time(self) -> datetime | None:
        """The time a restored state must keep: the later of the last state
        change and the latest containment incident. None if either cannot be
        established (the caller then uses the registration time: stricter)."""
        changed = _parse_time(self.changed_at)
        if changed is None or self.contained_at_unknown:
            return None
        if self.contained_at is not None and self.contained_at > changed:
            return self.contained_at
        return changed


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
                if h.state.is_contained and not data.get("authorized_recovery"):
                    h._note_incident(ts)
            elif event_type == EventType.RECOVERY_COMPLETED.value:
                h = get(agent_id)
                h.state = AgentState(data.get("to_state"))
                h.reason, h.changed_at = "authorized recovery", ts
            elif event_type in (EventType.CONTAINMENT_APPLIED.value,
                                EventType.CONTAINMENT_FALLBACK.value):
                h = get(agent_id)
                h.incidents += 1
                if event_type == EventType.CONTAINMENT_APPLIED.value:
                    # Covers containment whose state change failed (hold only).
                    held = _LEVEL_STATE.get(data.get("level"))
                else:
                    # A fallback hold always contains; if its recorded state
                    # cannot be read, restore the strictest one (fail closed).
                    try:
                        held = AgentState(data.get("state"))
                    except ValueError:
                        held = AgentState.LOCKED
                    if not held.is_contained:
                        held = AgentState.LOCKED
                # Every containment record is an incident, even at an unchanged
                # level. Its in-memory time if recorded, else the record's time.
                h._note_incident(data.get("incident_at"), ts)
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
