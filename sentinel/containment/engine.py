"""The Containment Engine: deterministic QUARANTINE and EMERGENCY containment.

The three enforcement levels are clearly separated:

==============  ==============================================================
BLOCK           Deny one operation. Done by the policy engine on every
                decision; nothing else changes.
QUARANTINE      Agent -> QUARANTINED: all tool calls and external actions are
                denied. Connected integrations *suspend* the agent's access.
EMERGENCY       Agent -> LOCKED: everything is denied. Connected integrations
                *revoke* the agent's credentials, in-flight protected
                operations are cancelled, and supervised child processes are
                terminated - the last one only when
                ``containment.allow_process_termination`` is true.
==============  ==============================================================

Safety properties:

* **Hold first.** Before any action is attempted the agent is put on the
  engine's deny-list ("hold"). The interceptor treats a held agent as at
  least that contained, so if the state change, a revocation or a process
  termination fails, protected operations stay denied anyway.
* **Honest results.** Every action reports ``done``, ``already_done``,
  ``skipped`` (with the reason) or ``failed`` (with the error).
  :attr:`ContainmentResult.success` is only true if no action failed.
* **Idempotent.** Actions that succeeded are remembered per agent and never
  repeated: repeated emergency signals do not revoke twice or kill twice.
  Actions that *failed* are retried on the next signal.
* **Never relaxes.** Asking for QUARANTINE on a LOCKED agent does not lower
  the level. It is still recorded as a new incident (new time and
  containment sequence number), like any repeat request, so a recovery
  authorization that predates it does not cover it. Only the Recovery
  Manager (with a verified authorization) can lift a hold.
* **Scope.** Only connected integrations and processes started through
  :class:`~sentinel.containment.processes.ProcessSupervisor` are affected.
  Sentinel cannot shut down remote AI provider infrastructure.
"""

from __future__ import annotations

import dataclasses
import threading
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from sentinel.containment.integrations import ContainmentIntegration
from sentinel.containment.pending import PendingOperations
from sentinel.containment.policy import ContainmentLevel, ContainmentPolicy, ContainmentVerdict
from sentinel.containment.processes import ProcessSupervisor
from sentinel.core.models import AgentState, EventType, utc_now
from sentinel.core.operations import OperationKind
from sentinel.core.supervisor import Supervisor, newer_than_authorization
from sentinel.exceptions import ContainmentError, UnauthorizedRecoveryError

#: The agent state each containment level corresponds to.
LEVEL_STATE = {
    ContainmentLevel.QUARANTINE: AgentState.QUARANTINED,
    ContainmentLevel.EMERGENCY: AgentState.LOCKED,
}


@dataclass(frozen=True)
class ActionResult:
    """Outcome of one containment action."""

    action: str   # e.g. "state:locked", "revoke:mock-credentials", "terminate:pid=123"
    status: str   # "done", "already_done", "skipped", "failed"
    detail: str = ""

    def to_dict(self) -> dict[str, str]:
        return {"action": self.action, "status": self.status, "detail": self.detail}


@dataclass(frozen=True)
class ContainmentResult:
    """What a containment request actually did. Never claims more than happened."""

    agent_id: str
    level: ContainmentLevel
    reason: str
    trigger: str                       # "automatic" or "manual"
    actions: tuple[ActionResult, ...]
    audited: bool
    applied_at: Any = field(default_factory=utc_now)

    @property
    def success(self) -> bool:
        """True only if no containment action failed."""
        return not any(a.status == "failed" for a in self.actions)

    @property
    def failures(self) -> tuple[ActionResult, ...]:
        return tuple(a for a in self.actions if a.status == "failed")

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "level": self.level.value,
            "reason": self.reason,
            "trigger": self.trigger,
            "success": self.success,
            "audited": self.audited,
            "actions": [a.to_dict() for a in self.actions],
            "applied_at": self.applied_at.isoformat(),
        }


class ContainmentEngine:
    """Applies containment. One engine per supervisor.

    Args:
        supervisor: the (started) supervisor whose agents are contained.
        integrations: connected systems to suspend/revoke access in.
        processes: process supervisor for child processes (one is created
            if omitted; start agent processes through ``engine.processes``).

    Raises:
        ContainmentError: duplicate integration names.
        InvalidStateTransitionError: another engine is already attached.
    """

    def __init__(self, supervisor: Supervisor, *,
                 integrations: Iterable[ContainmentIntegration] = (),
                 processes: ProcessSupervisor | None = None) -> None:
        self._sup = supervisor
        settings = supervisor.config.settings
        self._settings = settings.containment
        self._policy = ContainmentPolicy(settings.containment, settings.risk)
        self._integrations = tuple(integrations)
        names = [i.name for i in self._integrations]
        if any(not isinstance(n, str) or not n for n in names) or len(set(names)) != len(names):
            raise ContainmentError("integrations need unique, non-empty names")
        self._processes = processes or ProcessSupervisor(supervisor)
        self._pending = PendingOperations()
        #: Serializes containment actions (may be slow: integrations, process waits).
        self._lock = threading.RLock()
        #: Guards the deny-list only; held briefly so lookups by every
        #: operation never wait behind a slow containment action.
        self._holds_lock = threading.Lock()
        self._holds: dict[str, ContainmentLevel] = {}
        #: When each hold's latest containment incident was recorded (every
        #: apply() is one, even if the level did not rise; for stale-recovery
        #: checks).
        self._hold_times: dict[str, Any] = {}
        #: The supervisor's containment sequence number of each hold's latest
        #: incident (exact ordering; times can tie on coarse clocks).
        self._hold_seqs: dict[str, int] = {}
        self._done: dict[str, set[str]] = {}
        supervisor._attach_containment(self)

    # ------------------------------------------------------------------ #
    @property
    def policy(self) -> ContainmentPolicy:
        return self._policy

    @property
    def processes(self) -> ProcessSupervisor:
        return self._processes

    @property
    def pending(self) -> PendingOperations:
        return self._pending

    @property
    def integrations(self) -> tuple[ContainmentIntegration, ...]:
        return self._integrations

    def hold_changed_at(self, agent_id: str) -> Any:
        """When the agent's latest containment incident was recorded (None if no hold)."""
        with self._holds_lock:
            return self._hold_times.get(agent_id) if agent_id in self._holds else None

    def hold_changed_seq(self, agent_id: str) -> int | None:
        """The sequence number of the agent's latest containment incident (None if no hold)."""
        with self._holds_lock:
            return self._hold_seqs.get(agent_id) if agent_id in self._holds else None

    def hold(self, agent_id: str) -> ContainmentLevel | None:
        """The containment level this engine is enforcing for an agent, if any."""
        with self._holds_lock:
            return self._holds.get(agent_id)

    def effective_state(self, agent_id: str, recorded: AgentState) -> AgentState:
        """The stricter of the agent's recorded state and this engine's hold.

        This is what the interceptor gives the policy engine, so a failed
        state change cannot leave a contained agent with access.
        """
        level = self.hold(agent_id)
        if level is None:
            return recorded
        held = LEVEL_STATE[level]
        return held if held.level > recorded.level else recorded

    def evaluate(self, kind: OperationKind, risk: object) -> ContainmentVerdict:
        """Apply the configured containment policy to one operation's risk."""
        return self._policy.evaluate(kind, risk)

    # ------------------------------------------------------------------ #
    # The kill switch                                                    #
    # ------------------------------------------------------------------ #
    def quarantine(self, agent_id: str, reason: str) -> ContainmentResult:
        """Manually quarantine an agent (operator / host application)."""
        return self.apply(agent_id, ContainmentLevel.QUARANTINE, reason, trigger="manual")

    def emergency(self, agent_id: str, reason: str) -> ContainmentResult:
        """Manually trigger emergency containment (the kill switch)."""
        return self.apply(agent_id, ContainmentLevel.EMERGENCY, reason, trigger="manual")

    def apply(self, agent_id: str, level: ContainmentLevel, reason: str, *,
              trigger: str = "manual",
              context: Mapping[str, Any] | None = None) -> ContainmentResult:
        """Apply QUARANTINE or EMERGENCY containment to one agent.

        Never raises for a failed *action*: failures are reported in the
        result (and audited). Raises only for invalid requests.

        Raises:
            ContainmentError: BLOCK requested (that is per-operation), bad reason.
        """
        if not isinstance(level, ContainmentLevel) or level is ContainmentLevel.BLOCK:
            raise ContainmentError("containment level must be QUARANTINE or EMERGENCY")
        if not isinstance(reason, str) or not reason.strip():
            raise ContainmentError("a reason is required")
        if not isinstance(agent_id, str):
            raise ContainmentError("agent_id must be a string")

        # 1. Hold FIRST (before waiting for any other containment in progress),
        #    so every failure or delay below still leaves the agent denied.
        #    Every request is a new containment INCIDENT (Phase 7): it takes a
        #    new time and sequence number even when the level does not rise
        #    (a repeat or lower-level request), so a recovery token issued, or
        #    a recovery started, before it does not cover it. The level itself
        #    never decreases.
        with self._holds_lock:
            current = self._holds.get(agent_id)
            if current is None or level.rank > current.rank:
                self._holds[agent_id] = level
            incident_at = utc_now()
            incident_seq = self._sup._next_containment_seq()
            self._hold_times[agent_id] = incident_at
            self._hold_seqs[agent_id] = incident_seq
        with self._lock:
            with self._holds_lock:
                effective = self._holds.get(agent_id, level)
            done = self._done.setdefault(agent_id, set())
            actions: list[ActionResult] = []

            # 2. Agent state (QUARANTINED / LOCKED).
            actions.append(self._set_state(agent_id, LEVEL_STATE[effective], reason, done))

            # 3. Level-specific actions (EMERGENCY includes QUARANTINE's suspend
            #    only implicitly: revocation is stronger than suspension).
            if effective is ContainmentLevel.QUARANTINE:
                for integ in self._integrations:
                    actions.append(self._once(done, f"suspend:{integ.name}",
                                              lambda i=integ: i.suspend(agent_id)))
            else:
                actions.append(self._cancel_pending(agent_id, reason, done))
                for integ in self._integrations:
                    actions.append(self._once(done, f"revoke:{integ.name}",
                                              lambda i=integ: i.revoke(agent_id)))
                actions.extend(self._terminate(agent_id))

            result = ContainmentResult(agent_id=agent_id, level=effective, reason=reason,
                                       trigger=trigger, actions=tuple(actions), audited=False)
            audited = self._audit(result, requested=level, context=context,
                                  incident_at=incident_at)
            return dataclasses.replace(result, audited=audited)

    # ------------------------------------------------------------------ #
    def _set_state(self, agent_id: str, target: AgentState, reason: str,
                   done: set[str]) -> ActionResult:
        key = f"state:{target.value}"
        try:
            current = self._sup.get_agent(agent_id).state
        except Exception as exc:  # noqa: BLE001 - e.g. unknown agent
            return ActionResult(key, "failed", f"{type(exc).__name__}: {exc}")
        if current.level >= target.level:
            done.add(key)
            return ActionResult(key, "already_done", f"agent is {current.value}")
        try:
            self._sup.escalate_agent(agent_id, target, f"containment: {reason}")
        except Exception as exc:  # noqa: BLE001
            # escalate_agent changes the state before auditing; report what is true.
            try:
                now = self._sup.get_agent(agent_id).state
            except Exception:  # noqa: BLE001
                now = None
            if now is not None and now.level >= target.level:
                done.add(key)
                return ActionResult(key, "done", f"state changed but not audited: "
                                                 f"{type(exc).__name__}: {exc}")
            return ActionResult(key, "failed", f"{type(exc).__name__}: {exc}")
        done.add(key)
        return ActionResult(key, "done")

    @staticmethod
    def _once(done: set[str], key: str, action: Any) -> ActionResult:
        if key in done:
            return ActionResult(key, "already_done")
        try:
            action()
        except Exception as exc:  # noqa: BLE001 - integration failures are reported
            return ActionResult(key, "failed", f"{type(exc).__name__}: {exc}")
        done.add(key)
        return ActionResult(key, "done")

    def _cancel_pending(self, agent_id: str, reason: str, done: set[str]) -> ActionResult:
        key = "cancel_pending"
        try:
            new, already = self._pending.cancel_agent(agent_id, reason)
        except Exception as exc:  # noqa: BLE001
            return ActionResult(key, "failed", f"{type(exc).__name__}: {exc}")
        if new:
            done.add(key)
            return ActionResult(key, "done", f"{new} cancelled")
        if key in done:
            return ActionResult(key, "already_done", f"{already} already cancelled")
        done.add(key)
        return ActionResult(key, "done", "none in flight")

    def _terminate(self, agent_id: str) -> list[ActionResult]:
        procs = self._processes.processes(agent_id)
        if not procs:
            return []
        if not self._settings.allow_process_termination:
            return [ActionResult(f"terminate:pid={p.pid}", "skipped",
                                 "not authorized: containment.allow_process_termination "
                                 "is false") for p in procs]
        try:
            results = self._processes.terminate_agent(
                agent_id, timeout=self._settings.process_termination_timeout_seconds)
        except Exception as exc:  # noqa: BLE001
            return [ActionResult("terminate", "failed", f"{type(exc).__name__}: {exc}")]
        status_map = {"terminated": "done", "killed": "done",
                      "already_exited": "already_done", "failed": "failed"}
        return [ActionResult(f"terminate:pid={r.pid}", status_map.get(r.status, "failed"),
                             (r.status + (f": {r.detail}" if r.detail else "")))
                for r in results]

    def _audit(self, result: ContainmentResult, *, requested: ContainmentLevel,
               context: Mapping[str, Any] | None, incident_at: Any = None) -> bool:
        data = result.to_dict()
        data["requested_level"] = requested.value
        if incident_at is not None:
            # When the hold recorded this incident; replayed at restart so
            # the restored state keeps the LATEST incident's time.
            data["incident_at"] = incident_at.isoformat()
        if context:
            data["context"] = dict(context)
        severity = "critical" if result.level is ContainmentLevel.EMERGENCY else "high"
        try:
            self._sup._record_internal(EventType.CONTAINMENT_APPLIED, result.agent_id,
                                       data, severity)
        except Exception:  # noqa: BLE001 - result.audited tells the caller
            return False
        return True

    # ------------------------------------------------------------------ #
    def _release_hold(self, capability: object, agent_id: str, *,
                      not_after: Any = None, seq_not_after: int | None = None) -> bool:
        """Lift an agent's hold. Only for the Recovery Manager (capability-checked).

        Completed actions are forgotten so a later incident runs them again.
        If the hold's latest incident was recorded after ``not_after`` (a
        time) or after ``seq_not_after`` (a containment sequence number), or
        its time or number is missing, the hold is KEPT (a newer containment
        the authorization did not cover) and False is returned. (Phase 7 fix.)
        """
        if capability is None or capability is not self._sup._recovery_capability:
            raise UnauthorizedRecoveryError("releasing a hold requires the recovery capability")
        with self._lock:
            with self._holds_lock:
                # Missing time or number counts as newer (fail closed).
                if agent_id in self._holds and newer_than_authorization(
                        self._hold_times.get(agent_id), self._hold_seqs.get(agent_id),
                        not_after=not_after, seq_not_after=seq_not_after):
                    return False
                self._holds.pop(agent_id, None)
                self._hold_times.pop(agent_id, None)
                self._hold_seqs.pop(agent_id, None)
            self._done.pop(agent_id, None)
            return True
