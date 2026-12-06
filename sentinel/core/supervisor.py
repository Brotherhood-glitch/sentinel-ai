"""The core supervisor: central coordination for Sentinel AI.

Responsibilities (Phase 1):

* **Lifecycle** - ``start()`` / ``stop()``; records config fingerprints at start.
* **Agent registry** - register, look up, list and deregister agents.
* **Agent state** - enforce the one-way containment ladder
  ``ACTIVE -> MONITORED -> QUARANTINED -> LOCKED``. Containment can always be
  tightened; it can only be loosened from QUARANTINED/LOCKED through the
  authorized recovery path (Recovery Manager, Phase 4).
* **Event bus** - every event is written to the audit log *first*, then
  delivered to subscribed handlers. A failing handler cannot stop delivery
  to the others or crash the supervisor; the failure is itself audited.

Trust boundary: the supervisor runs inside the same Python process as the
application it protects. It can enforce decisions on calls routed through it,
but it cannot stop code in the same process from bypassing it entirely (for
example, calling a tool function directly). See SECURITY.md.
"""

from __future__ import annotations

import contextlib
import os
from datetime import datetime
import threading
from collections import defaultdict
from typing import Any, Callable, Iterator, Mapping

from sentinel.audit.logger import AuditLogger
from sentinel.core.config import SentinelConfig, load_config
from sentinel.core.replay import replay_agents, replay_states
from sentinel.core.models import (
    AgentRecord,
    AgentState,
    Event,
    EventType,
    utc_now,
    validate_agent_id,
)
from sentinel.exceptions import (
    AuditIntegrityError,
    DuplicateAgentError,
    InvalidStateTransitionError,
    StaleRecoveryAuthorizationError,
    SupervisorNotRunningError,
    UnauthorizedRecoveryError,
    UnknownAgentError,
)

EventHandler = Callable[[Event], None]

#: Event types the supervisor emits itself. Outside callers may not forge them
#: through :meth:`Supervisor.emit`.
_INTERNAL_EVENTS = frozenset({
    EventType.SUPERVISOR_STARTED, EventType.SUPERVISOR_STOPPED,
    EventType.CONFIG_LOADED, EventType.AGENT_REGISTERED,
    EventType.AGENT_DEREGISTERED, EventType.AGENT_STATE_CHANGED,
    EventType.HANDLER_ERROR, EventType.SECURITY_DECISION, EventType.SECURITY_ALERT,
    EventType.CONTAINMENT_APPLIED, EventType.CONTAINMENT_FALLBACK,
    EventType.OPERATION_CANCELLED,
    EventType.PROCESS_STARTED, EventType.RECOVERY_DENIED, EventType.RECOVERY_COMPLETED,
    EventType.PROVIDER_ERROR,
})


def newer_than_authorization(changed_at: Any, seq: int | None, *,
                             not_after: Any = None,
                             seq_not_after: int | None = None) -> bool:
    """True if a containment is NOT covered by a recovery authorization.

    ``not_after`` (a time) and ``seq_not_after`` (a containment sequence
    number) are the authorization's bounds; ``None`` means "no bound". A
    containment recorded after EITHER bound is newer. Fail-closed: if a bound
    is given but the containment's own time or number is missing (inconsistent
    metadata), it counts as newer, never as covered. (Phase 7.)
    """
    if not_after is not None and (changed_at is None or changed_at > not_after):
        return True
    if seq_not_after is not None and (not isinstance(seq, int) or seq <= 0
                                      or seq > seq_not_after):
        return True
    return False


class RecoveryCapability:
    """Opaque token proving the holder is the (single) authorized recovery path.

    Issued once per supervisor via :meth:`Supervisor._issue_recovery_capability`
    to the Recovery Manager. Python cannot stop other code in the same process
    from reaching private attributes; this makes the authorized path explicit
    and auditable, not unbreakable (see SECURITY.md, in-process enforcement).
    """

    __slots__ = ("_owner_id",)

    def __init__(self, owner_id: int) -> None:
        self._owner_id = owner_id


def build_audit_logger(config: SentinelConfig) -> AuditLogger:
    """Create the audit logger described by ``config.settings.audit``.

    The HMAC key, if any, is read from the environment variable *named* in
    the settings, never from the config file itself.
    """
    audit = config.settings.audit
    key_text = os.environ.get(audit.hmac_key_env)
    key = key_text.encode("utf-8") if key_text else None
    return AuditLogger(audit.path, hmac_key=key, redact_secrets=audit.redact_secrets)


class Supervisor:
    """Central coordinator that registers agents, tracks state and routes events.

    Args:
        config: validated configuration; defaults to :func:`load_config`.
        audit: audit logger; defaults to one built from ``config``.

    Example::

        sup = Supervisor()
        sup.start()
        sup.register_agent("agent-001", name="Support bot")
        sup.emit(EventType.AGENT_ACTIVITY, agent_id="agent-001", data={"action": "reply"})
    """

    def __init__(self, config: SentinelConfig | None = None,
                 audit: AuditLogger | None = None) -> None:
        self._config = config if config is not None else load_config()
        self._audit = audit if audit is not None else build_audit_logger(self._config)
        self._agents: dict[str, AgentRecord] = {}
        self._handlers: dict[EventType | None, list[EventHandler]] = defaultdict(list)
        self._lock = threading.RLock()
        self._running = False
        self._started_at = None
        self._recovery_capability: RecoveryCapability | None = None
        #: The one containment engine attached to this supervisor (Phase 4).
        self._containment: Any = None
        #: Contained states recovered from the audit log at start (agent -> state).
        self._restored: dict[str, AgentState] = {}
        #: When each restored state was originally applied (from the audit log).
        self._restored_at: dict[str, datetime] = {}
        #: Containment sequence: strictly increasing, one number per
        #: containment incident (agent state, engine hold or fallback hold).
        #: Wall-clock times can tie (coarse clocks) or jump; this cannot.
        #: In memory only and per object: it is NOT reset by stop()/start(),
        #: and a new Supervisor starts from zero. Guarded by its own leaf
        #: lock, which never acquires another lock, so any component may call it.
        self._containment_seq = 0
        self._seq_lock = threading.Lock()
        #: Interceptor fallback holds (Phase 7): agent -> (state, time, seq).
        #: Set only when the containment engine itself raised. Owned by the
        #: supervisor so every Interceptor sees them, and released only by
        #: authorized recovery that covers them. Guarded by a lock that only
        #: ever acquires ``_seq_lock`` inside it.
        self._fallback_holds: dict[str, tuple[AgentState, datetime, int]] = {}
        self._fallback_lock = threading.Lock()

    # ------------------------------------------------------------------ #
    # Properties                                                         #
    # ------------------------------------------------------------------ #
    @property
    def config(self) -> SentinelConfig:
        """The (immutable) configuration in force."""
        return self._config

    @property
    def audit(self) -> AuditLogger:
        return self._audit

    @property
    def running(self) -> bool:
        return self._running

    @property
    def containment(self) -> Any:
        """The :class:`~sentinel.containment.ContainmentEngine` attached, or None."""
        return self._containment

    def _attach_containment(self, engine: Any) -> None:
        """Attach the single containment engine (called by its constructor).

        Raises:
            InvalidStateTransitionError: an engine is already attached. Two
                engines would mean two separate deny-lists.
        """
        with self._lock:
            if self._containment is not None and self._containment is not engine:
                raise InvalidStateTransitionError(
                    "a containment engine is already attached to this supervisor")
            self._containment = engine

    def _next_containment_seq(self) -> int:
        """Issue the next containment sequence number (internal, Phase 7)."""
        with self._seq_lock:
            self._containment_seq += 1
            return self._containment_seq

    def _current_containment_seq(self) -> int:
        """The last containment sequence number issued (internal, Phase 7).

        Every containment recorded after this call gets a larger number.
        """
        with self._seq_lock:
            return self._containment_seq

    # ------------------------------------------------------------------ #
    # Fallback holds (internal, Phase 7)                                 #
    # ------------------------------------------------------------------ #
    def _set_fallback_hold(self, agent_id: str, state: AgentState,
                           data: Mapping[str, Any] | None = None) -> bool:
        """Hold an agent at ``state`` because the containment engine failed.

        Every call is a new containment incident: it takes a new time and
        sequence number even if the held state does not rise, so a recovery
        token issued (or a recovery started) before it does not cover it.
        The hold is set in memory FIRST (it cannot be lost to an audit
        failure), then recorded as ``containment.fallback_hold`` so it is
        restored as a contained state after a restart.

        Returns True if it was audited. Never raises for an audit failure.
        """
        if state not in (AgentState.QUARANTINED, AgentState.LOCKED):
            raise InvalidStateTransitionError(f"not a containment state: {state!r}")
        with self._fallback_lock:
            current = self._fallback_holds.get(agent_id)
            held = state if current is None or state.level > current[0].level else current[0]
            changed_at = utc_now()
            seq = self._next_containment_seq()
            self._fallback_holds[agent_id] = (held, changed_at, seq)
        try:
            self._record_internal(EventType.CONTAINMENT_FALLBACK, agent_id, {
                **dict(data or {}), "requested_state": state.value, "state": held.value,
                "incident_at": changed_at.isoformat()}, "critical")
        except Exception:  # noqa: BLE001 - the in-memory hold stands regardless
            return False
        return True

    def _fallback_hold(self, agent_id: str) -> tuple[AgentState, datetime, int] | None:
        """The agent's fallback hold as ``(state, time, seq)``, or None."""
        with self._fallback_lock:
            return self._fallback_holds.get(agent_id)

    def _release_fallback_hold(self, capability: object, agent_id: str, *,
                               not_after: Any = None,
                               seq_not_after: int | None = None) -> bool:
        """Lift an agent's fallback hold. Only for the Recovery Manager.

        A hold set after either bound is KEPT and False is returned (also if
        its metadata is missing: fail closed). True if there is no hold left.
        """
        if capability is None or capability is not self._recovery_capability:
            raise UnauthorizedRecoveryError("releasing a hold requires the recovery capability")
        with self._fallback_lock:
            hold = self._fallback_holds.get(agent_id)
            if hold is None:
                return True
            _, changed_at, seq = hold
            if newer_than_authorization(changed_at, seq, not_after=not_after,
                                        seq_not_after=seq_not_after):
                return False
            del self._fallback_holds[agent_id]
            return True

    def _effective_state(self, agent_id: str, recorded: AgentState | None = None) -> AgentState:
        """The state ENFORCED for an agent (internal, Phase 7).

        The strictest of its recorded state (``recorded`` if given, else read
        now), the attached containment engine's hold and any fallback hold.
        Every path that authorizes work for an agent, or removes it, must use
        this and not ``AgentRecord.state`` alone: a hold can be in force while
        the recorded state is not contained (the engine's state change failed,
        the engine itself raised, or a recovery released the older state and
        kept a newer hold).

        Takes the engine's hold lock and then the fallback lock, one at a
        time; neither acquires anything but the sequence lock, so this may be
        called while holding the supervisor lock.

        Raises:
            UnknownAgentError: ``recorded`` not given and the agent is unknown.
        """
        state = self.get_agent(agent_id).state if recorded is None else recorded
        engine = self._containment
        if engine is not None:
            state = engine.effective_state(agent_id, state)
        fallback = self._fallback_hold(agent_id)
        if fallback is not None and fallback[0].level > state.level:
            state = fallback[0]
        return state

    @contextlib.contextmanager
    def _exclusive(self) -> Iterator[None]:
        """Hold the supervisor lock (internal, Phase 7).

        Every agent state change and every audit record is made under this
        lock, so none can be recorded in between. The Recovery Manager uses it
        to compute the state it reports and record ``recovery.completed`` as
        one step. Containment HOLDS can still be set meanwhile (they do not
        take this lock), but their audit records are then written AFTER, so
        replaying the log never lets the older recovery record overwrite them.
        """
        with self._lock:
            yield

    # ------------------------------------------------------------------ #
    # Lifecycle                                                          #
    # ------------------------------------------------------------------ #
    def start(self) -> None:
        """Start supervising. Verifies the audit chain and records config fingerprints.

        Raises:
            AuditIntegrityError: if the existing audit log has been tampered with.
        """
        with self._lock:
            if self._running:
                return
            if self._audit.sealed:
                raise AuditIntegrityError(
                    f"refusing to start: audit log is sealed: {self._audit.sealed_reason}")
            result = self._audit.verify()
            if not result.ok:
                raise AuditIntegrityError(
                    f"refusing to start: audit log failed verification at seq "
                    f"{result.error_seq}: {result.reason}")
            self._restored = self._replay_containment()
            self._running = True
            self._started_at = utc_now()
            self._publish(Event(EventType.SUPERVISOR_STARTED, data={
                "audit_algorithm": self._audit.algorithm,
                "audit_records_verified": result.records_checked,
                "contained_agents_restored": sorted(self._restored),
            }))
            self._publish(Event(EventType.CONFIG_LOADED, data={
                "settings_source": self._config.settings_source,
                "policies_source": self._config.policies_source,
                "settings_fingerprint": self._config.settings_fingerprint,
                "policies_fingerprint": self._config.policies_fingerprint,
            }))

    def stop(self) -> None:
        """Stop supervising. Agent records are kept (evidence is preserved)."""
        with self._lock:
            if not self._running:
                return
            self._publish(Event(EventType.SUPERVISOR_STOPPED,
                                data={"agents": len(self._agents)}))
            self._running = False

    def __enter__(self) -> "Supervisor":
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()

    def _require_running(self) -> None:
        if not self._running:
            raise SupervisorNotRunningError("supervisor is not running; call start()")

    def _replay_containment(self) -> dict[str, AgentState]:
        """Rebuild each agent's last containment state from the (verified) audit log.

        This keeps QUARANTINED / LOCKED agents contained across restarts of the
        host application: re-registering after a restart restores the state.
        Only the audit log is trusted for this; it has already been verified.
        """
        records = self._audit.records()
        self._restored_at = {}
        for agent_id, hist in replay_agents(records).items():
            # The LATEST containment incident (Phase 7), including repeat
            # incidents at an unchanged level and fallback holds, so a token
            # signed before any of them stays stale after a restart.
            restored_at = hist.restore_time()
            if restored_at is not None:
                self._restored_at[agent_id] = restored_at
            # else: unknown -> registration time (stricter: fail closed)
        return replay_states(records)

    # ------------------------------------------------------------------ #
    # Agent registry                                                     #
    # ------------------------------------------------------------------ #
    def register_agent(self, agent_id: str, *, name: str | None = None,
                       metadata: Mapping[str, Any] | None = None) -> AgentRecord:
        """Register a new agent and return a snapshot of its record.

        Raises:
            InvalidAgentIdError: malformed identifier.
            DuplicateAgentError: identifier already registered.
        """
        validate_agent_id(agent_id)
        with self._lock:
            self._require_running()
            if agent_id in self._agents:
                raise DuplicateAgentError(f"agent {agent_id!r} is already registered")
            record = AgentRecord(agent_id=agent_id, name=name or agent_id,
                                 metadata=dict(metadata or {}))
            restored = self._restored.pop(agent_id, None)
            if restored is not None:
                # Contained before a restart: it stays contained (no unauthorized restart).
                record.state = restored
                record.state_reason = "state restored from audit log"
                # Keep the ORIGINAL time, so a recovery token signed after the
                # incident but before the restart is not treated as stale.
                original = self._restored_at.pop(agent_id, None)
                if original is not None:
                    record.state_changed_at = original
                # It predates any recovery started from now on.
                record.containment_seq = self._next_containment_seq()
            self._agents[agent_id] = record
            declared = agent_id in self._config.policies.agents
            self._publish(Event(EventType.AGENT_REGISTERED, agent_id=agent_id, data={
                "name": record.name, "declared_in_policy": declared,
                "restored_state": restored.value if restored else None}))
            return record.snapshot()

    def deregister_agent(self, agent_id: str) -> None:
        """Remove an agent. Contained agents cannot be deregistered.

        Blocking this stops a quarantined/locked agent from escaping
        containment by being removed and registered again with a clean state.
        "Contained" is the ENFORCED state (Phase 7): also an agent whose
        recorded state is not contained but which a containment engine hold or
        a fallback hold still holds.
        """
        with self._lock:
            self._require_running()
            record = self._get(agent_id)
            enforced = self._effective_state(agent_id, record.state)
            if enforced.is_contained:
                raise InvalidStateTransitionError(
                    f"agent {agent_id!r} is {enforced.value}; contained agents "
                    f"cannot be deregistered")
            del self._agents[agent_id]
            self._publish(Event(EventType.AGENT_DEREGISTERED, agent_id=agent_id))

    def _get(self, agent_id: str) -> AgentRecord:
        try:
            return self._agents[agent_id]
        except KeyError:
            raise UnknownAgentError(f"agent {agent_id!r} is not registered") from None

    def get_agent(self, agent_id: str) -> AgentRecord:
        """Return a snapshot of one agent's record."""
        with self._lock:
            return self._get(agent_id).snapshot()

    def list_agents(self) -> list[AgentRecord]:
        """Return snapshots of all registered agents, sorted by id."""
        with self._lock:
            return [self._agents[a].snapshot() for a in sorted(self._agents)]

    # ------------------------------------------------------------------ #
    # Agent state                                                        #
    # ------------------------------------------------------------------ #
    def escalate_agent(self, agent_id: str, new_state: AgentState, reason: str) -> AgentRecord:
        """Move an agent to an equal-or-more-restrictive state.

        The one permitted relaxation is ``MONITORED -> ACTIVE`` (Level 1 is
        observation only). Releasing a QUARANTINED or LOCKED agent raises
        :class:`UnauthorizedRecoveryError`; that requires the Recovery Manager.
        """
        if not isinstance(new_state, AgentState):
            raise InvalidStateTransitionError(f"not an AgentState: {new_state!r}")
        if not reason or not isinstance(reason, str):
            raise InvalidStateTransitionError("a reason is required for state changes")
        with self._lock:
            self._require_running()
            record = self._get(agent_id)
            old = record.state
            if new_state.level < old.level:
                if old.is_contained:
                    raise UnauthorizedRecoveryError(
                        f"agent {agent_id!r} is {old.value}; release requires "
                        f"authorized recovery")
                if not (old is AgentState.MONITORED and new_state is AgentState.ACTIVE):
                    raise InvalidStateTransitionError(
                        f"cannot move {agent_id!r} from {old.value} to {new_state.value}")
            if new_state is old:
                if not old.is_contained:
                    return record.snapshot()
                # A repeat containment request at the SAME contained state is
                # a new incident (Phase 7): new time and sequence number, and
                # audited, so a recovery token issued, or a recovery started,
                # before it does not cover it - here or after a restart.
                record.state_changed_at = utc_now()
                record.state_reason = reason
                record.containment_seq = self._next_containment_seq()
                self._publish(Event(EventType.AGENT_STATE_CHANGED, agent_id=agent_id, data={
                    "from": old.value, "to": new_state.value, "reason": reason,
                    "repeat_containment": True,
                }))
                return record.snapshot()
            record.state = new_state
            record.state_changed_at = utc_now()
            record.state_reason = reason
            if new_state.is_contained:
                record.containment_seq = self._next_containment_seq()
            self._publish(Event(EventType.AGENT_STATE_CHANGED, agent_id=agent_id, data={
                "from": old.value, "to": new_state.value, "reason": reason,
            }))
            return record.snapshot()

    # ------------------------------------------------------------------ #
    # Event bus                                                          #
    # ------------------------------------------------------------------ #
    def subscribe(self, handler: EventHandler,
                  event_type: EventType | None = None) -> Callable[[], None]:
        """Register ``handler`` for one event type (or all events if ``None``).

        Returns a function that unsubscribes the handler.
        """
        with self._lock:
            self._handlers[event_type].append(handler)

        def unsubscribe() -> None:
            with self._lock:
                try:
                    self._handlers[event_type].remove(handler)
                except ValueError:
                    pass

        return unsubscribe

    def emit(self, event_type: EventType, *, agent_id: str | None = None,
             data: Mapping[str, Any] | None = None) -> Event:
        """Publish an event from outside the supervisor.

        Raises:
            SupervisorNotRunningError: supervisor is stopped.
            UnknownAgentError: ``agent_id`` is unregistered and
                ``reject_unregistered_agents`` is enabled.
            InvalidStateTransitionError: ``event_type`` is reserved for the
                supervisor (e.g. forging ``agent.state_changed``).
        """
        if not isinstance(event_type, EventType):
            raise ValueError(f"not an EventType: {event_type!r}")
        if event_type in _INTERNAL_EVENTS:
            raise InvalidStateTransitionError(
                f"{event_type.value!r} is reserved for the supervisor")
        with self._lock:
            self._require_running()
            if agent_id is not None:
                validate_agent_id(agent_id)
                if (agent_id not in self._agents
                        and self._config.settings.supervisor.reject_unregistered_agents):
                    raise UnknownAgentError(f"agent {agent_id!r} is not registered")
            event = Event(event_type, agent_id=agent_id, data=dict(data or {}))
            self._publish(event)
            return event

    def _record_security_decision(self, agent_id: str, data: Mapping[str, Any],
                                  severity: str) -> Event:
        """Internal API for Sentinel components (the interceptor) to record a decision.

        Not for application code: ``security.decision`` events cannot be
        emitted through :meth:`emit`, so decisions cannot be forged that way.

        Raises:
            SupervisorNotRunningError / AuditIntegrityError / OSError: if the
                decision could not be audited. Callers must then deny.
        """
        with self._lock:
            self._require_running()
            event = Event(EventType.SECURITY_DECISION, agent_id=agent_id, data=dict(data))
            self._publish(event, severity=severity)
            return event

    def _record_internal(self, event_type: EventType, agent_id: str | None,
                         data: Mapping[str, Any], severity: str | None = None) -> Event:
        """Internal API for Sentinel components (containment, recovery) to audit events.

        Only supervisor-reserved event types are accepted, so application
        events cannot be passed off as containment/recovery records and vice versa.

        Raises:
            SupervisorNotRunningError / AuditIntegrityError / OSError on failure.
        """
        if event_type not in _INTERNAL_EVENTS:
            raise ValueError(f"{event_type!r} is not an internal event type")
        with self._lock:
            self._require_running()
            event = Event(event_type, agent_id=agent_id, data=dict(data))
            self._publish(event, severity=severity)
            return event

    def _issue_recovery_capability(self) -> RecoveryCapability:
        """Issue the single recovery capability. Can only be called once.

        Raises:
            InvalidStateTransitionError: if a capability was already issued, so a
                second "recovery manager" cannot be created later by other code.
        """
        with self._lock:
            if self._recovery_capability is not None:
                raise InvalidStateTransitionError(
                    "a recovery capability has already been issued for this supervisor")
            self._recovery_capability = RecoveryCapability(id(self))
            return self._recovery_capability

    def _release_agent(self, capability: object, agent_id: str, new_state: AgentState,
                       reason: str, data: Mapping[str, Any], *,
                       contained_not_after: Any = None,
                       contained_seq_not_after: int | None = None) -> AgentRecord:
        """Release a contained agent. Only for the authorized Recovery Manager.

        ``contained_not_after`` (a time) and ``contained_seq_not_after`` (a
        containment sequence number) bound the containment the authorization
        covers; a containment recorded after EITHER bound is refused.

        Raises:
            UnauthorizedRecoveryError: wrong/missing capability, agent not
                contained, or an invalid target state.
            StaleRecoveryAuthorizationError: the containment is newer than
                the authorization covers.
        """
        with self._lock:
            self._require_running()
            if capability is None or capability is not self._recovery_capability:
                raise UnauthorizedRecoveryError("release requires the recovery capability")
            if new_state not in (AgentState.ACTIVE, AgentState.MONITORED):
                raise UnauthorizedRecoveryError(f"cannot release to {new_state!r}")
            record = self._get(agent_id)
            old = record.state
            if not old.is_contained:
                raise UnauthorizedRecoveryError(f"agent {agent_id!r} is not contained")
            # Checked under the same lock as the release: containment applied
            # after the authorization was issued is not covered by it.
            if newer_than_authorization(record.state_changed_at, record.containment_seq,
                                        not_after=contained_not_after,
                                        seq_not_after=contained_seq_not_after):
                raise StaleRecoveryAuthorizationError(
                    f"agent {agent_id!r} was contained again ({old.value}) after the "
                    f"recovery authorization was issued")
            # Audit FIRST: if the release cannot be recorded, it does not happen.
            self._publish(Event(EventType.AGENT_STATE_CHANGED, agent_id=agent_id, data={
                "from": old.value, "to": new_state.value, "reason": reason,
                "authorized_recovery": True, **dict(data)}))
            record.state = new_state
            record.state_changed_at = utc_now()
            record.state_reason = reason
            self._restored.pop(agent_id, None)
            return record.snapshot()

    def _record_system_alert(self, data: Mapping[str, Any], severity: str) -> Event:
        """Internal API: record a system-level security alert (not tied to an agent)."""
        with self._lock:
            self._require_running()
            event = Event(EventType.SECURITY_ALERT, data=dict(data))
            self._publish(event, severity=severity)
            return event

    def _publish(self, event: Event, severity: str | None = None) -> None:
        """Audit first, then deliver. Caller must hold the lock.

        If the audit write raises, nothing is delivered and the error propagates.
        """
        self._audit.record(event.event_type.value, agent_id=event.agent_id,
                           severity=severity,
                           data={"event_id": event.event_id, **dict(event.data)})
        handlers = list(self._handlers.get(event.event_type, ())) + \
            list(self._handlers.get(None, ()))
        for handler in handlers:
            try:
                handler(event)
            except Exception as exc:  # noqa: BLE001 - isolate faulty handlers
                if event.event_type is EventType.HANDLER_ERROR:
                    continue  # never recurse on errors about errors
                self._publish(Event(EventType.HANDLER_ERROR, agent_id=event.agent_id, data={
                    "failed_event_id": event.event_id,
                    "handler": getattr(handler, "__qualname__", repr(handler)),
                    "error": f"{type(exc).__name__}: {exc}",
                }))

    # ------------------------------------------------------------------ #
    def status(self) -> dict[str, Any]:
        """Summary suitable for the CLI ``status`` command."""
        with self._lock:
            counts = {s.value: 0 for s in AgentState}
            for rec in self._agents.values():
                counts[rec.state.value] += 1
            return {
                "running": self._running,
                "started_at": self._started_at.isoformat() if self._started_at else None,
                "agents": counts,
                "audit_algorithm": self._audit.algorithm,
                "audit_path": str(self._audit.path) if self._audit.path else None,
                "settings_fingerprint": self._config.settings_fingerprint,
                "policies_fingerprint": self._config.policies_fingerprint,
            }
