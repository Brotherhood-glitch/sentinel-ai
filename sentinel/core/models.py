"""Core data models: agent lifecycle states, agent records and events.

These are plain, immutable-where-possible data structures shared by every
Sentinel module. They contain no security logic themselves.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from types import MappingProxyType
from typing import Any, Mapping

from sentinel.exceptions import InvalidAgentIdError

#: Allowed agent identifier format: 1-128 chars, starts alphanumeric,
#: then letters, digits, ``_ . : -``. Restricting the format prevents log
#: injection (e.g. newlines) and confusing look-alike identifiers.
AGENT_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:\-]{0,127}$")

#: Allowed tool / action name format.
TOOL_NAME_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]{0,127}$")

#: Allowed destination entry in policies: a lowercase host name or IPv4
#: address, optionally prefixed with ``*.`` to match any subdomain.
_LABEL = r"[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?"
DESTINATION_PATTERN = re.compile(rf"^(?:\*\.)?{_LABEL}(?:\.{_LABEL})*$")


def validate_agent_id(agent_id: object) -> str:
    """Return ``agent_id`` if it is a valid identifier, else raise.

    Raises:
        InvalidAgentIdError: if the value is not a string of the allowed format.
    """
    if not isinstance(agent_id, str) or not AGENT_ID_PATTERN.fullmatch(agent_id):
        raise InvalidAgentIdError(
            f"invalid agent id {agent_id!r}: must match {AGENT_ID_PATTERN.pattern}"
        )
    return agent_id


def utc_now() -> datetime:
    """Return the current time as a timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


class AgentState(str, Enum):
    """Lifecycle state of a supervised agent, ordered by restriction level.

    * ``ACTIVE`` - operating normally.
    * ``MONITORED`` - Response Level 1: suspicious activity recorded, still operating.
    * ``QUARANTINED`` - Response Level 2: protected tools and external actions blocked.
    * ``LOCKED`` - Response Level 3: emergency containment, fully isolated.

    Moving *towards* a more restrictive state is always allowed. Moving
    away from ``QUARANTINED`` or ``LOCKED`` requires authorized recovery.
    """

    ACTIVE = "active"
    MONITORED = "monitored"
    QUARANTINED = "quarantined"
    LOCKED = "locked"

    @property
    def level(self) -> int:
        """Numeric restriction level (0 = least restricted)."""
        return _STATE_LEVELS[self]

    @property
    def is_contained(self) -> bool:
        """True if the agent is quarantined or locked."""
        return self in (AgentState.QUARANTINED, AgentState.LOCKED)


_STATE_LEVELS = {
    AgentState.ACTIVE: 0,
    AgentState.MONITORED: 1,
    AgentState.QUARANTINED: 2,
    AgentState.LOCKED: 3,
}


class EventType(str, Enum):
    """Kinds of events flowing through the supervisor's event bus."""

    SUPERVISOR_STARTED = "supervisor.started"
    SUPERVISOR_STOPPED = "supervisor.stopped"
    CONFIG_LOADED = "config.loaded"
    AGENT_REGISTERED = "agent.registered"
    AGENT_DEREGISTERED = "agent.deregistered"
    AGENT_STATE_CHANGED = "agent.state_changed"
    HANDLER_ERROR = "supervisor.handler_error"
    # Generic activity events; the interceptor (Phase 2) emits richer ones.
    AGENT_ACTIVITY = "agent.activity"
    SECURITY_DECISION = "security.decision"
    #: System-level alerts not attributable to one agent (e.g. config changed on disk).
    SECURITY_ALERT = "security.alert"
    # Containment and recovery (Phase 4)
    CONTAINMENT_APPLIED = "containment.applied"
    #: The interceptor's last-resort hold, set when the containment engine
    #: itself raised (Phase 7). Replayed at start like ``containment.applied``.
    CONTAINMENT_FALLBACK = "containment.fallback_hold"
    OPERATION_CANCELLED = "operation.cancelled"
    PROCESS_STARTED = "process.started"
    RECOVERY_DENIED = "recovery.denied"
    RECOVERY_COMPLETED = "recovery.completed"
    # Provider adapters (Phase 6)
    PROVIDER_ERROR = "provider.error"


@dataclass
class AgentRecord:
    """The supervisor's record of one registered agent.

    Only the supervisor mutates these; callers receive copies via
    :meth:`snapshot` so they cannot alter supervisor state directly.
    """

    agent_id: str
    name: str
    state: AgentState = AgentState.ACTIVE
    registered_at: datetime = field(default_factory=utc_now)
    state_changed_at: datetime = field(default_factory=utc_now)
    state_reason: str = "registered"
    metadata: Mapping[str, Any] = field(default_factory=dict)
    #: The supervisor's containment sequence number of this agent's latest
    #: containment incident (0 = never contained in this process). Unlike
    #: ``state_changed_at`` it is strictly increasing within one ``Supervisor``
    #: object, so two incidents are never "equal". A repeat incident at the
    #: same state also takes a new number (and a new ``state_changed_at``).
    containment_seq: int = 0

    def snapshot(self) -> "AgentRecord":
        """Return a detached copy safe to hand to callers."""
        return AgentRecord(
            agent_id=self.agent_id,
            name=self.name,
            state=self.state,
            registered_at=self.registered_at,
            state_changed_at=self.state_changed_at,
            state_reason=self.state_reason,
            metadata=MappingProxyType(dict(self.metadata)),
            containment_seq=self.containment_seq,
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly dict."""
        return {
            "agent_id": self.agent_id,
            "name": self.name,
            "state": self.state.value,
            "registered_at": self.registered_at.isoformat(),
            "state_changed_at": self.state_changed_at.isoformat(),
            "state_reason": self.state_reason,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class Event:
    """An immutable event published on the supervisor's event bus."""

    event_type: EventType
    agent_id: str | None = None
    data: Mapping[str, Any] = field(default_factory=dict)
    event_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    timestamp: datetime = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        # Freeze the payload so handlers cannot alter what other handlers see.
        object.__setattr__(self, "data", MappingProxyType(dict(self.data)))
