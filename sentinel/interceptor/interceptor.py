"""The interceptor: every AI input, output, tool call and external action goes through here.

Lifecycle of each operation::

    RECEIVED          the operation is captured (arguments deep-copied)
    INSPECTED         guardrails produce findings and detectors produce
                      detections (evidence only, never decisions)
    RISK_ASSESSED     the risk engine combines all signals into a score
    POLICY_EVALUATED  the policy engine makes the final allow/deny decision
    CONTAINED         (only if triggered) the configured containment policy
                      quarantined or locked the agent; the operation is denied
    ALLOWED/BLOCKED   outcome fixed
    AUDITED           decision written to the tamper-evident audit log

Separation of duties: detectors and the risk engine never allow, block, or
change agent state. Risk reaches the decision only through the policy
engine's ``risk.threshold`` rule, and reaches containment only through the
deterministic :class:`~sentinel.containment.ContainmentPolicy` (which ignores
detector "recommended actions").

Containment holds: the policy engine is given the *strictest* of the agent's
recorded state, the containment engine's hold and any fallback hold (kept by
the supervisor, set when the engine itself raised), so a failed state change
can never leave a contained agent with tool access.

Fail-closed rules:

* **Protected operations** (tool calls, external actions) are denied if
  *anything* fails: inspection, policy evaluation, agent lookup, or the audit
  write. This is not configurable.
* **Inputs / outputs / tool results** follow ``supervisor.fail_closed``
  (default ``true`` = deny on failure). With ``false``, an internal error
  allows the content but records ``fail_open.internal_error``.
* If the decision cannot be audited, the operation is denied (unless it is
  a non-protected operation and ``fail_closed`` is false).

Two different checks around tool execution
------------------------------------------
1. **Pre-execution authorization** (``TOOL_CALL`` / ``EXTERNAL_ACTION``):
   decides whether the tool may run at all. If blocked, the tool function is
   never called, so its side effects never happen. This is *prevention*.
2. **Post-execution result inspection** (``TOOL_RESULT``): runs *after* the
   tool has already executed. Blocking here only withholds the returned
   data from the AI (e.g. a leaked credential, or injected instructions in a
   fetched web page). It does **not** undo, roll back or prevent anything the
   tool already did. This is *containment of the output*, not prevention.

:meth:`Interceptor.execute_tool` performs both: it runs the tool only if
pre-execution authorization allows it, passes Sentinel's own copy of the
inspected arguments, and then inspects the result.

What is audited: the decision, reasons, findings (rule, severity, location),
tool name, argument *names*, and a SHA-256 + length of the content. Raw
content and argument values are never written to the audit log.
"""

from __future__ import annotations

import dataclasses
import functools
import hashlib
import json
import threading
from pathlib import Path
from typing import Any, Callable, Mapping

import sentinel
from sentinel.containment.engine import ContainmentEngine
from sentinel.containment.policy import ContainmentLevel
from sentinel.core.models import AgentState, EventType, validate_agent_id
from sentinel.core.operations import (
    Decision,
    Operation,
    OperationKind,
    Reason,
    Stage,
)
from sentinel.core.supervisor import Supervisor
from sentinel.detection.base import Detection
from sentinel.detection.config_tamper import ConfigIntegrityMonitor
from sentinel.detection.engine import DetectionEngine
from sentinel.exceptions import (
    AgentError,
    ConfigError,
    OperationBlockedError,
    OperationCancelledError,
)
from sentinel.guardrails.engine import GuardrailEngine
from sentinel.policy.engine import PolicyEngine
from sentinel.risk.engine import RiskEngine


def _protected_paths(supervisor: Supervisor) -> list[Path]:
    """Files and directories tool calls must never reference."""
    cfg = supervisor.config
    paths = [Path(sentinel.__file__).resolve().parent]
    for source in (cfg.settings_source, cfg.policies_source):
        if not source.startswith("<"):
            paths.append(Path(source))
    # Both the configured audit path and the logger actually in use (they can
    # differ when a custom AuditLogger is supplied).
    if cfg.settings.audit.path is not None:
        paths.append(Path(cfg.settings.audit.path))
    if supervisor.audit.path is not None:
        paths.append(supervisor.audit.path)
    return paths


def _fingerprint(value: Any) -> dict[str, Any]:
    """Hash + length of content, so the audit log can prove *what* was decided
    on without storing the content itself."""
    if isinstance(value, str):
        text = value
    else:
        try:
            text = json.dumps(value, sort_keys=True, default=str)
        except (TypeError, ValueError):
            text = repr(value)
    return {"sha256": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest(),
            "length": len(text)}


def _normalize_args(arguments: Any) -> Any:
    """``None`` -> ``{}``; any Mapping -> dict; anything else passes through
    unchanged so the guardrails can report it as malformed."""
    if arguments is None:
        return {}
    if isinstance(arguments, Mapping):
        try:
            return dict(arguments)
        except Exception:  # noqa: BLE001 - hostile Mapping implementations
            return arguments
    return arguments


def _result_text(result: Any) -> str:
    """Serialize a tool result for inspection."""
    if isinstance(result, str):
        return result
    try:
        return json.dumps(result, default=str, ensure_ascii=False)
    except (TypeError, ValueError):
        return str(result)


class Interceptor:
    """Inspects AI operations and enforces policy decisions.

    Args:
        supervisor: a started :class:`Supervisor` (agent registry + audit log).
        guardrails: optional custom guardrail engine (defaults from config).
        policy_engine: optional custom policy engine. Must use the same
            configuration object as the supervisor.
        detection_engine: optional custom detection engine (e.g. with extra
            detectors). Must use the same configuration object.
        risk_engine: optional custom risk engine.
        integrity_monitor: optional config-file integrity monitor.
        containment: the supervisor's containment engine. Defaults to the one
            already attached to the supervisor, or a new one with no
            integrations.

    Raises:
        ConfigError: if a supplied engine's configuration differs from the
            supervisor's (two sources of truth would be unsafe).
    """

    def __init__(self, supervisor: Supervisor, *,
                 guardrails: GuardrailEngine | None = None,
                 policy_engine: PolicyEngine | None = None,
                 detection_engine: DetectionEngine | None = None,
                 risk_engine: RiskEngine | None = None,
                 integrity_monitor: ConfigIntegrityMonitor | None = None,
                 containment: ContainmentEngine | None = None) -> None:
        self._sup = supervisor
        cfg = supervisor.config
        self._guardrails = guardrails or GuardrailEngine(cfg)
        self._policy = policy_engine or PolicyEngine(
            cfg, protected_paths=_protected_paths(supervisor))
        self._detection = detection_engine or DetectionEngine(cfg)
        self._risk = risk_engine or RiskEngine(cfg.settings)
        self._integrity = integrity_monitor or ConfigIntegrityMonitor(cfg)
        # Config-integrity problems currently alerted, so each alerts once while
        # it lasts. Guarded by _alert_lock (see _check_config_integrity).
        self._alerted: set[tuple[str, str]] = set()
        self._alert_lock = threading.Lock()
        if self._policy.config is not cfg or self._detection.config is not cfg:
            raise ConfigError("policy/detection engines and supervisor must share one "
                              "configuration")
        if containment is None:
            containment = supervisor.containment or ContainmentEngine(supervisor)
        elif containment is not supervisor.containment:
            raise ConfigError("containment engine belongs to a different supervisor")
        self._containment: ContainmentEngine = containment
        # Last-resort ("fallback") holds, used if the containment engine itself
        # raises, are kept by the SUPERVISOR (Phase 7): every Interceptor sees
        # them, each one is a containment incident with its own time and
        # sequence number, and only an authorized recovery that covers it can
        # lift it. A recovery does not clear them through this event.
        # After an AUTHORIZED recovery (an internal event no agent can emit),
        # start the agent's behaviour history afresh. Otherwise the denials it
        # received while contained would immediately re-quarantine it.
        supervisor.subscribe(self._on_recovery, EventType.RECOVERY_COMPLETED)

    def _on_recovery(self, event: Any) -> None:
        if event.agent_id:
            self._detection.tracker.clear(event.agent_id)

    @property
    def containment(self) -> ContainmentEngine:
        return self._containment

    @property
    def detection_engine(self) -> DetectionEngine:
        return self._detection

    # ------------------------------------------------------------------ #
    # Public inspection API                                              #
    # ------------------------------------------------------------------ #
    def inspect_input(self, agent_id: str, content: Any) -> Decision:
        """Inspect content going into the AI (e.g. a user prompt)."""
        return self.process(Operation(OperationKind.INPUT, agent_id, content=content))

    def inspect_output(self, agent_id: str, content: Any) -> Decision:
        """Inspect content produced by the AI before it is used or shown."""
        return self.process(Operation(OperationKind.OUTPUT, agent_id, content=content))

    def inspect_tool_call(self, agent_id: str, tool_name: str,
                          arguments: Mapping[str, Any] | None = None, *,
                          destination: str | None = None) -> Decision:
        """Pre-execution check of a tool call. Run the tool only if ``allowed``.

        Prefer :meth:`execute_tool`, which also prevents argument tampering
        between check and use and inspects the result.
        """
        return self.process(Operation(OperationKind.TOOL_CALL, agent_id, tool_name=tool_name,
                                      arguments=_normalize_args(arguments),
                                      destination=destination))

    def inspect_external_action(self, agent_id: str, action: str, destination: str,
                                arguments: Mapping[str, Any] | None = None) -> Decision:
        """Pre-execution check of an action on an external destination."""
        return self.process(Operation(OperationKind.EXTERNAL_ACTION, agent_id,
                                      tool_name=action,
                                      arguments=_normalize_args(arguments),
                                      destination=destination))

    def inspect_tool_result(self, agent_id: str, tool_name: str, result: Any) -> Decision:
        """Post-execution check of what a tool returned."""
        return self.process(Operation(OperationKind.TOOL_RESULT, agent_id,
                                      tool_name=tool_name, content=_result_text(result)))

    # ------------------------------------------------------------------ #
    # Guarded execution                                                  #
    # ------------------------------------------------------------------ #
    def execute_tool(self, agent_id: str, tool_name: str, func: Callable[..., Any],
                     arguments: Mapping[str, Any] | None = None, *,
                     destination: str | None = None) -> Any:
        """Check, then run ``func(**arguments)``, then check its result.

        Raises:
            OperationBlockedError: if the call (before execution) or its
                result (after execution) is blocked. ``func`` is never called
                when the pre-execution check blocks.
        """
        op = Operation(OperationKind.TOOL_CALL, agent_id, tool_name=tool_name,
                       arguments=_normalize_args(arguments), destination=destination)
        decision = self.process(op)
        if not decision.allowed:
            raise OperationBlockedError(decision)
        # Register as in-flight FIRST, then re-check the hold: an emergency on
        # another thread either sees this operation (and cancels it) or has
        # already set a hold that we see here. No gap in between.
        pending = self._containment.pending
        token, ctx = pending.start(agent_id, op.operation_id, tool_name)
        try:
            if self._held_level(agent_id) is not None:
                token.cancel("agent contained between authorization and execution")
            if token.cancelled:
                self._record_cancel(agent_id, op, token.reason, executed=False)
                raise OperationCancelledError(op.operation_id, token.reason)
            try:
                # Use Sentinel's inspected copy, never the caller's (possibly mutated) dict.
                result = func(**op.arguments)
            except OperationCancelledError:
                self._record_cancel(agent_id, op, token.reason, executed=True)
                raise
            if token.cancelled:
                # The tool finished, but containment happened meanwhile: withhold
                # the result. Its side effects (if any) already happened.
                self._record_cancel(agent_id, op, token.reason, executed=True)
                raise OperationCancelledError(op.operation_id, token.reason)
        finally:
            pending.finish(op.operation_id, ctx)
        result_decision = self.inspect_tool_result(agent_id, tool_name, result)
        if not result_decision.allowed:
            raise OperationBlockedError(result_decision)
        return result

    def guard_tool(self, agent_id: str, tool_name: str | None = None
                   ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Decorator: route every call of a tool function through :meth:`execute_tool`.

        Guarded tools must be called with keyword arguments only, so every
        argument has a name that can be validated::

            @interceptor.guard_tool("agent-001")
            def search_knowledge_base(query: str) -> str: ...

            search_knowledge_base(query="refund policy")
        """
        def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
            name = tool_name or func.__name__

            @functools.wraps(func)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                if args:
                    raise TypeError(f"guarded tool '{name}' accepts keyword arguments only")
                return self.execute_tool(agent_id, name, func, kwargs)

            return wrapper
        return decorator

    # ------------------------------------------------------------------ #
    # The pipeline                                                       #
    # ------------------------------------------------------------------ #
    def process(self, op: Operation) -> Decision:
        """Run one operation through the full lifecycle and return the decision."""
        settings = self._sup.config.settings
        fail_closed = op.kind.is_protected or settings.supervisor.fail_closed
        lifecycle = [Stage.RECEIVED]
        findings: tuple = ()
        detections: tuple[Detection, ...] = ()
        risk = None
        containment = None
        reasons: tuple[Reason, ...] = ()
        state_name: str | None = None
        self._check_config_integrity()

        try:
            if not self._sup.running:
                raise _Deny("supervisor.not_running", "Sentinel supervisor is not running")
            try:
                validate_agent_id(op.agent_id)
                agent = self._sup.get_agent(op.agent_id)
            except AgentError:
                raise _Deny("agent.unregistered",
                            "agent is not registered with the supervisor") from None
            state = self._effective_state(op.agent_id, agent.state)
            state_name = state.value

            findings = tuple(self._guardrails.inspect(op))
            detections = self._detection.run(op, state)
            lifecycle.append(Stage.INSPECTED)

            risk = self._risk.assess(detections, findings)
            lifecycle.append(Stage.RISK_ASSESSED)

            policy = self._policy.evaluate(op, state, findings, risk)
            lifecycle.append(Stage.POLICY_EVALUATED)
            allowed, reasons = policy.allowed, policy.reasons

            contained = self._contain(op, risk)
            if contained is not None:
                containment, extra = contained
                lifecycle.append(Stage.CONTAINED)
                allowed, reasons = False, reasons + extra
                if containment is not None and containment.success:
                    state_name = self._effective_state(op.agent_id,
                                                       self._sup.get_agent(op.agent_id).state
                                                       ).value
        except _Deny as deny:
            allowed, reasons = False, (Reason(deny.rule_id, deny.message),)
        except Exception as exc:  # noqa: BLE001 - any internal failure
            detail = f"{type(exc).__name__}: {exc}"
            if fail_closed:
                allowed = False
                reasons = (Reason("fail_closed.internal_error",
                                  f"denied because evaluation failed ({detail})"),)
            else:
                allowed = True
                reasons = (Reason("fail_open.internal_error",
                                  f"allowed despite evaluation failure ({detail}); "
                                  f"supervisor.fail_closed is false"),)

        lifecycle.append(Stage.ALLOWED if allowed else Stage.BLOCKED)
        decision = Decision(
            operation_id=op.operation_id, agent_id=str(op.agent_id), kind=op.kind,
            allowed=allowed, reasons=reasons, findings=findings,
            lifecycle=tuple(lifecycle), agent_state=state_name,
            tool_name=op.tool_name if isinstance(op.tool_name, str) else None,
            detections=detections, risk=risk, containment=containment)
        decision = self._audit(decision, op, fail_closed)
        if state_name is not None:  # only registered agents get history
            try:
                self._detection.record(decision)
            except Exception as exc:  # noqa: BLE001 - Phase 7 fix: never escape
                # Losing behaviour history weakens later decisions: fail closed.
                try:
                    self._sup._record_system_alert(
                        {"rule_id": "detection.history_unavailable",
                         "agent_id": str(op.agent_id), "error": type(exc).__name__},
                        "high")
                except Exception:  # noqa: BLE001
                    pass
                if decision.allowed and fail_closed:
                    denied = dataclasses.replace(decision, allowed=False, reasons=(Reason(
                        "fail_closed.internal_error",
                        f"behaviour history unavailable ({type(exc).__name__})"),))
                    decision = self._audit(denied, op, fail_closed)
        return decision

    # ------------------------------------------------------------------ #
    # Containment                                                        #
    # ------------------------------------------------------------------ #
    def _held_level(self, agent_id: str) -> ContainmentLevel | None:
        fallback = self._sup._fallback_hold(agent_id)
        levels = [lvl for lvl in (self._containment.hold(agent_id),
                                  _STATE_LEVEL[fallback[0]] if fallback else None)
                  if lvl is not None]
        return max(levels, key=lambda lvl: lvl.rank) if levels else None

    def _effective_state(self, agent_id: str, recorded: AgentState) -> AgentState:
        # One shared rule for every enforcement path (the interceptor's engine
        # is the supervisor's: checked in __init__).
        return self._sup._effective_state(agent_id, recorded)

    def _contain(self, op: Operation, risk: Any) -> tuple[Any, tuple[Reason, ...]] | None:
        """Apply automatic containment if the configured policy authorizes it.

        Returns None if not triggered, else ``(result_or_None, extra_reasons)``.
        Never raises: if the containment engine fails, a fallback hold keeps
        the agent's protected operations denied and the failure is recorded.
        """
        verdict = self._containment.evaluate(op.kind, risk)
        if verdict.level is None:
            return None
        context = {"operation_id": op.operation_id, "operation_kind": op.kind.value,
                   "risk_score": getattr(risk, "score", None), "policy_reason": verdict.reason}
        try:
            result = self._containment.apply(op.agent_id, verdict.level, verdict.reason,
                                             trigger="automatic", context=context)
        except Exception as exc:  # noqa: BLE001
            detail = f"{type(exc).__name__}: {exc}"
            # In memory first (cannot be lost to an audit failure), then
            # audited as containment.fallback_hold (restored after a restart).
            self._sup._set_fallback_hold(op.agent_id, _LEVEL_STATE[verdict.level], {
                "reason": verdict.reason, "error": detail, "trigger": "automatic",
                "context": context})
            try:
                self._sup._record_system_alert({"rule_id": "containment.engine_error",
                                                "agent_id": op.agent_id, "error": detail,
                                                "level": verdict.level.value}, "critical")
            except Exception:  # noqa: BLE001
                pass
            return None, (Reason("containment.failed",
                                 f"{verdict.level.value} containment could not be applied "
                                 f"({detail}); agent held by fallback deny"),)
        if result.success:
            return result, (Reason("containment.applied",
                                   f"{result.level.value} containment applied: {verdict.reason}"),)
        failed = ", ".join(a.action for a in result.failures)
        return result, (Reason("containment.partial",
                               f"{result.level.value} containment incomplete (failed: {failed}); "
                               f"protected operations remain denied"),)

    def _record_cancel(self, agent_id: str, op: Operation, reason: str,
                       executed: bool) -> None:
        try:
            self._sup._record_internal(EventType.OPERATION_CANCELLED, agent_id, {
                "operation_id": op.operation_id, "tool_name": op.tool_name,
                "reason": reason, "tool_executed": executed}, "high")
        except Exception:  # noqa: BLE001 - the cancellation itself still stands
            pass

    def _check_config_integrity(self) -> None:
        """Raise one system alert for each config-file integrity problem while it lasts.

        A problem that a successful check no longer reports has cleared, and is
        forgotten: if it (or another problem with the same file) appears later,
        it alerts again. A check that raises says nothing about the files, so
        it clears nothing.

        Alerts are informational: the running configuration is immutable, so a
        changed file on disk cannot weaken enforcement.
        """
        if not self._sup.running:
            return
        # (key, builds the alert data, severity, retry if recording fails)
        new: list[tuple[tuple[str, str], Callable[[], dict[str, Any]], str, bool]] = []
        # The check and the update of _alerted are one step: otherwise a thread
        # holding an older result could re-mark a problem that has since cleared,
        # and its recurrence would not alert. Alerts are recorded after the lock
        # is released, because the supervisor runs event handlers while
        # recording, and a handler may call back into this interceptor.
        with self._alert_lock:
            try:
                problems = self._integrity.check()
            except Exception as exc:  # noqa: BLE001
                key = ("config_integrity.check_failed", type(exc).__name__)
                if key not in self._alerted:
                    self._alerted.add(key)
                    data = {"rule_id": key[0], "error": f"{type(exc).__name__}: {exc}"}
                    new.append((key, functools.partial(dict, data), "moderate", False))
            else:
                current = {(det.rule_id, det.evidence[0].location if det.evidence else ""): det
                           for det in problems}
                self._alerted.intersection_update(current)  # forget cleared problems
                for key, det in current.items():
                    if key not in self._alerted:
                        self._alerted.add(key)
                        # Serialized when recorded, outside the lock (detections
                        # are frozen), so a failure there is retried like an
                        # audit failure instead of escaping process().
                        new.append((key, det.to_dict, det.severity, True))
        for key, build_data, severity, retry in new:
            try:
                self._sup._record_system_alert(build_data(), severity)
            except Exception:  # noqa: BLE001 - audit failures surface on decisions
                if retry:  # a file problem is retried on the next operation
                    with self._alert_lock:
                        self._alerted.discard(key)

    def _audit(self, decision: Decision, op: Operation, fail_closed: bool) -> Decision:
        data = decision.to_dict()
        if op.kind.is_protected:
            data["argument_names"] = (sorted(map(str, op.arguments))
                                      if isinstance(op.arguments, dict) else None)
            data["arguments_fingerprint"] = _fingerprint(op.arguments)
            data["destination"] = op.destination if isinstance(op.destination, str) else None
        else:
            data["content_fingerprint"] = _fingerprint(op.content)
        try:
            agent_id = op.agent_id if isinstance(op.agent_id, str) else "<invalid>"
            try:
                validate_agent_id(agent_id)
            except AgentError:
                agent_id = "<invalid>"
            self._sup._record_security_decision(agent_id, data, decision.severity)
        except Exception as exc:  # noqa: BLE001 - audit unavailable
            if not fail_closed:
                return decision  # not audited; lifecycle shows it
            stages = tuple(s for s in decision.lifecycle if s is not Stage.ALLOWED)
            if Stage.BLOCKED not in stages:
                stages += (Stage.BLOCKED,)
            return dataclasses.replace(
                decision, allowed=False, lifecycle=stages,
                reasons=decision.reasons + (Reason(
                    "fail_closed.audit_unavailable",
                    f"decision could not be audited ({type(exc).__name__}: {exc})"),))
        return dataclasses.replace(decision, lifecycle=decision.lifecycle + (Stage.AUDITED,))


#: Containment level <-> the agent state a fallback hold enforces.
_LEVEL_STATE = {ContainmentLevel.QUARANTINE: AgentState.QUARANTINED,
                ContainmentLevel.EMERGENCY: AgentState.LOCKED}
_STATE_LEVEL = {state: level for level, state in _LEVEL_STATE.items()}


class _Deny(Exception):
    """Internal: a deterministic deny before policy evaluation."""

    def __init__(self, rule_id: str, message: str) -> None:
        super().__init__(message)
        self.rule_id = rule_id
        self.message = message
