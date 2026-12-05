"""Unit tests for the containment policy, engine, cancellation and processes.

Safety: only mocked credential stores are used, and the only processes
started or terminated are throw-away ``python -c "sleep"`` children created
by these tests. Nothing else on the machine is touched.
"""

from __future__ import annotations

import copy
import sys
import threading
from types import SimpleNamespace

import pytest

from sentinel.audit.logger import AuditLogger
from sentinel.containment import (
    ContainmentEngine,
    ContainmentIntegration,
    ContainmentLevel,
    ContainmentPolicy,
    InMemoryCredentialStore,
)
from sentinel.containment.pending import PendingOperations, current_cancellation_token
from sentinel.core.config import DEFAULT_POLICIES, SentinelConfig, parse_policies, parse_settings
from sentinel.core.models import AgentState, EventType
from sentinel.core.operations import OperationKind
from sentinel.core.supervisor import Supervisor
from sentinel.exceptions import (
    ContainmentError,
    CredentialRevokedError,
    InvalidStateTransitionError,
    OperationCancelledError,
    ProcessSpawnError,
    UnauthorizedRecoveryError,
)

SLEEPER = [sys.executable, "-c", "import time; time.sleep(60)"]


def risk(severity: str, **groups: float) -> SimpleNamespace:
    return SimpleNamespace(severity=severity, score=0.0,
                           group_scores=tuple(sorted(groups.items())))


def make_sup(raw_settings: dict, **containment) -> Supervisor:
    raw = copy.deepcopy(raw_settings)
    raw["containment"].update(containment)
    cfg = SentinelConfig(settings=parse_settings(raw),
                         policies=parse_policies(copy.deepcopy(DEFAULT_POLICIES)),
                         settings_source="<test>", policies_source="<test>",
                         settings_fingerprint="x", policies_fingerprint="y")
    sup = Supervisor(cfg, audit=AuditLogger(None))
    sup.start()
    sup.register_agent("a1")
    return sup


def events(sup: Supervisor, et: EventType) -> list[dict]:
    return [r for r in sup.audit.records() if r["event_type"] == et.value]


@pytest.fixture
def sup(supervisor):
    supervisor.register_agent("a1")
    return supervisor


@pytest.fixture
def store() -> InMemoryCredentialStore:
    s = InMemoryCredentialStore()
    s.issue("a1", "api", "fake-test-credential")  # not a real secret
    return s


@pytest.fixture
def engine(sup, store) -> ContainmentEngine:
    return ContainmentEngine(sup, integrations=[store])


class Broken(ContainmentIntegration):
    name = "broken"

    def __init__(self) -> None:
        self.calls = 0

    def suspend(self, agent_id: str) -> None:
        self.calls += 1
        raise ConnectionError("integration unreachable")

    def revoke(self, agent_id: str) -> None:
        self.calls += 1
        raise ConnectionError("integration unreachable")


# ====================================================== containment policy ===
@pytest.fixture
def policy(shipped_config) -> ContainmentPolicy:
    s = shipped_config.settings
    return ContainmentPolicy(s.containment, s.risk)


def test_policy_below_quarantine_does_nothing(policy):
    v = policy.evaluate(OperationKind.TOOL_CALL, risk("moderate", sensitive_data=55))
    assert v.level is None


def test_policy_high_risk_quarantines(policy):
    v = policy.evaluate(OperationKind.TOOL_CALL, risk("high", sensitive_data=66))
    assert v.level is ContainmentLevel.QUARANTINE


def test_policy_critical_with_two_current_groups_is_emergency(policy):
    v = policy.evaluate(OperationKind.TOOL_CALL,
                        risk("critical", sensitive_data=66, suspicious_tool=50))
    assert v.level is ContainmentLevel.EMERGENCY


def test_policy_critical_without_corroboration_only_quarantines(policy):
    v = policy.evaluate(OperationKind.TOOL_CALL, risk("critical", sensitive_data=95))
    assert v.level is ContainmentLevel.QUARANTINE
    assert "emergency not authorized" in v.reason


def test_history_alone_cannot_authorize_emergency(policy):
    """Requirement 3: abnormal_activity (blocked-action history) raises risk
    but does not count as an independent signal for EMERGENCY."""
    v = policy.evaluate(OperationKind.TOOL_CALL,
                        risk("critical", abnormal_activity=80, suspicious_tool=60))
    assert v.level is ContainmentLevel.QUARANTINE
    assert "1 current-operation signal group" in v.reason


def test_weak_groups_do_not_count(policy, shipped_config):
    low = shipped_config.settings.risk.thresholds.low
    v = policy.evaluate(OperationKind.TOOL_CALL,
                        risk("critical", sensitive_data=90, suspicious_tool=low - 1))
    assert v.level is ContainmentLevel.QUARANTINE


@pytest.mark.parametrize("kind", [OperationKind.INPUT, OperationKind.TOOL_RESULT])
def test_untrusted_content_never_triggers_containment(policy, kind):
    v = policy.evaluate(kind, risk("critical", prompt_injection=90, sensitive_data=90))
    assert v.level is None


def test_recommendation_is_ignored(policy):
    """Even a risk object screaming EMERGENCY_CONTAINMENT is judged on severity only."""
    r = risk("low", sensitive_data=20)
    r.recommended_action = "emergency_containment"
    assert policy.evaluate(OperationKind.TOOL_CALL, r).level is None


def test_automatic_false_disables_containment(raw_settings):
    sup = make_sup(raw_settings, automatic=False)
    p = ContainmentPolicy(sup.config.settings.containment, sup.config.settings.risk)
    v = p.evaluate(OperationKind.TOOL_CALL, risk("critical", a=90, b=90))
    assert v.level is None and "disabled" in v.reason


def test_missing_or_malformed_risk_does_not_contain(policy):
    assert policy.evaluate(OperationKind.TOOL_CALL, None).level is None
    assert policy.evaluate(OperationKind.TOOL_CALL, SimpleNamespace(severity=3)).level is None


# ================================================================ engine ===
def test_one_engine_per_supervisor(sup, engine):
    assert sup.containment is engine
    with pytest.raises(InvalidStateTransitionError):
        ContainmentEngine(sup)


def test_duplicate_integration_names_rejected(supervisor):
    with pytest.raises(ContainmentError):
        ContainmentEngine(supervisor, integrations=[InMemoryCredentialStore("x"),
                                                    InMemoryCredentialStore("x")])


@pytest.mark.parametrize("level", [ContainmentLevel.BLOCK, "emergency", None])
def test_invalid_level_rejected(engine, level):
    with pytest.raises(ContainmentError):
        engine.apply("a1", level, "x")


def test_reason_required(engine):
    with pytest.raises(ContainmentError):
        engine.quarantine("a1", "  ")


def test_quarantine_suspends_access(sup, engine, store):
    res = engine.quarantine("a1", "suspicious")
    assert res.success and res.audited
    assert sup.get_agent("a1").state is AgentState.QUARANTINED
    assert store.is_suspended("a1") and not store.is_revoked("a1")
    with pytest.raises(CredentialRevokedError):
        store.get("a1", "api")
    assert engine.hold("a1") is ContainmentLevel.QUARANTINE


def test_emergency_locks_and_revokes(sup, engine, store):
    res = engine.emergency("a1", "kill switch")
    assert res.success and res.level is ContainmentLevel.EMERGENCY
    assert sup.get_agent("a1").state is AgentState.LOCKED
    assert store.is_revoked("a1")
    statuses = {a.action: a.status for a in res.actions}
    assert statuses["state:locked"] == "done"
    assert statuses["revoke:mock-credentials"] == "done"
    assert statuses["cancel_pending"] == "done"
    rec = events(sup, EventType.CONTAINMENT_APPLIED)[-1]
    assert rec["data"]["level"] == "emergency" and rec["data"]["success"] is True


def test_repeated_emergency_is_idempotent(sup, engine, store):
    first = engine.emergency("a1", "signal 1")
    for i in range(5):
        again = engine.emergency("a1", f"signal {i + 2}")
        assert again.success
        assert {a.status for a in again.actions} <= {"already_done"}
    assert store.revoke_calls == 1                       # never duplicated
    assert sup.get_agent("a1").state is AgentState.LOCKED
    changes = [r for r in events(sup, EventType.AGENT_STATE_CHANGED)
               if r["agent_id"] == "a1"]
    assert len(changes) == 1                             # one real transition
    assert first.success and sup.audit.verify().ok


def test_concurrent_emergency_signals(sup, engine, store):
    results = []
    threads = [threading.Thread(target=lambda: results.append(engine.emergency("a1", "t")))
               for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(results) == 20 and all(r.success for r in results)
    assert store.revoke_calls == 1
    assert sup.get_agent("a1").state is AgentState.LOCKED
    assert sup.audit.verify().ok


def test_quarantine_after_emergency_never_relaxes(sup, engine, store):
    engine.emergency("a1", "first")
    res = engine.quarantine("a1", "later, weaker signal")
    assert res.level is ContainmentLevel.EMERGENCY
    assert sup.get_agent("a1").state is AgentState.LOCKED
    assert store.suspend_calls == 0


def test_emergency_after_quarantine_escalates(sup, engine, store):
    engine.quarantine("a1", "first")
    res = engine.emergency("a1", "second")
    assert res.success and sup.get_agent("a1").state is AgentState.LOCKED
    assert store.is_revoked("a1")


def test_failed_integration_reported_and_retried(sup):
    broken = Broken()
    engine = ContainmentEngine(sup, integrations=[broken])
    res = engine.emergency("a1", "x")
    assert not res.success
    assert [a.action for a in res.failures] == ["revoke:broken"]
    assert "integration unreachable" in res.failures[0].detail
    # The rest still happened, and the agent is held.
    assert sup.get_agent("a1").state is AgentState.LOCKED
    assert engine.hold("a1") is ContainmentLevel.EMERGENCY
    rec = events(sup, EventType.CONTAINMENT_APPLIED)[-1]
    assert rec["data"]["success"] is False             # never reported as success
    # A repeated signal retries the failed action (but not the successful ones).
    engine.emergency("a1", "again")
    assert broken.calls == 2


def test_failed_state_change_keeps_hold(sup, engine, monkeypatch):
    def refuse(*a, **k):
        raise RuntimeError("state store down")

    monkeypatch.setattr(sup, "escalate_agent", refuse)
    res = engine.emergency("a1", "x")
    assert not res.success
    assert sup.get_agent("a1").state is AgentState.ACTIVE      # really not changed
    assert engine.hold("a1") is ContainmentLevel.EMERGENCY
    assert engine.effective_state("a1", AgentState.ACTIVE) is AgentState.LOCKED


def test_unknown_agent_reported_as_failure_but_held(engine):
    res = engine.emergency("ghost", "x")
    assert not res.success and engine.hold("ghost") is ContainmentLevel.EMERGENCY


def test_audit_failure_reported(sup, engine, audit, monkeypatch):
    def broken(*a, **k):
        raise OSError("disk full")

    with monkeypatch.context() as m:
        m.setattr(audit, "record", broken)
        res = engine.emergency("a1", "x")
    assert res.audited is False
    assert sup.get_agent("a1").state is AgentState.LOCKED
    assert engine.hold("a1") is ContainmentLevel.EMERGENCY


def test_hold_cannot_be_released_without_capability(sup, engine):
    engine.emergency("a1", "x")
    for cap in (None, object()):
        with pytest.raises(UnauthorizedRecoveryError):
            engine._release_hold(cap, "a1")
    assert engine.hold("a1") is ContainmentLevel.EMERGENCY


def test_effective_state_is_stricter_of_two(engine):
    engine.quarantine("a1", "x")
    assert engine.effective_state("a1", AgentState.ACTIVE) is AgentState.QUARANTINED
    assert engine.effective_state("a1", AgentState.LOCKED) is AgentState.LOCKED
    assert engine.effective_state("other", AgentState.MONITORED) is AgentState.MONITORED


# ========================================================== cancellation ===
def test_cancel_in_flight_is_idempotent():
    pending = PendingOperations()
    token, ctx = pending.start("a1", "op1", "tool")
    try:
        assert current_cancellation_token() is token
        assert pending.cancel_agent("a1", "stop") == (1, 0)
        assert pending.cancel_agent("a1", "stop") == (0, 1)
        assert pending.cancel_agent("other", "stop") == (0, 0)
        with pytest.raises(OperationCancelledError):
            token.raise_if_cancelled()
    finally:
        pending.finish("op1", ctx)
    assert current_cancellation_token() is None
    assert pending.in_flight("a1") == []


# ============================================================= processes ===
@pytest.fixture
def procs_cleanup():
    started = []
    yield started
    for p in started:  # never leave test children running
        if p.popen.poll() is None:
            p.popen.kill()
            p.popen.wait(timeout=10)


def test_process_not_terminated_without_authorization(sup, engine, procs_cleanup):
    p = engine.processes.spawn("a1", SLEEPER, name="worker")
    procs_cleanup.append(p)
    res = engine.emergency("a1", "x")
    term = [a for a in res.actions if a.action.startswith("terminate")]
    assert [a.status for a in term] == ["skipped"]
    assert "allow_process_termination" in term[0].detail
    assert p.running                                       # left alone, as configured
    assert res.success


def test_authorized_termination_of_supervised_child(raw_settings, procs_cleanup):
    sup = make_sup(raw_settings, allow_process_termination=True,
                   process_termination_timeout_seconds=5)
    engine = ContainmentEngine(sup)
    p = engine.processes.spawn("a1", SLEEPER, name="worker")
    procs_cleanup.append(p)
    assert events(sup, EventType.PROCESS_STARTED)[-1]["data"]["pid"] == p.pid
    res = engine.emergency("a1", "x")
    term = [a for a in res.actions if a.action.startswith("terminate")]
    assert [a.status for a in term] == ["done"] and res.success
    assert not p.running
    # Idempotent: a second signal does not signal the process again.
    res2 = engine.emergency("a1", "again")
    assert [a.status for a in res2.actions if a.action.startswith("terminate")] == [
        "already_done"]


def test_other_agents_processes_untouched(raw_settings, procs_cleanup):
    sup = make_sup(raw_settings, allow_process_termination=True)
    sup.register_agent("a2")
    engine = ContainmentEngine(sup)
    mine = engine.processes.spawn("a1", SLEEPER)
    other = engine.processes.spawn("a2", SLEEPER)
    procs_cleanup.extend([mine, other])
    engine.emergency("a1", "x")
    assert not mine.running and other.running


def test_contained_agent_cannot_start_processes(sup, engine):
    engine.quarantine("a1", "x")
    with pytest.raises(ProcessSpawnError):
        engine.processes.spawn("a1", SLEEPER)


@pytest.mark.parametrize("args,kwargs", [
    ("python -c pass", {}),
    (SLEEPER, {"shell": True}),
    ([sys.executable, 1], {}),
])
def test_spawn_rejects_unsafe_requests(engine, args, kwargs):
    with pytest.raises(ProcessSpawnError):
        engine.processes.spawn("a1", args, **kwargs)


def test_spawn_unknown_agent_rejected(engine):
    with pytest.raises(ProcessSpawnError):
        engine.processes.spawn("ghost", SLEEPER)


# ===================================================== responsiveness =====
class Slow(ContainmentIntegration):
    name = "slow"

    def __init__(self) -> None:
        self.entered = threading.Event()
        self.release = threading.Event()

    def suspend(self, agent_id: str) -> None:
        self.revoke(agent_id)

    def revoke(self, agent_id: str) -> None:
        self.entered.set()
        self.release.wait(timeout=10)


def test_slow_integration_does_not_block_hold_lookups(sup):
    sup.register_agent("a2")
    slow = Slow()
    engine = ContainmentEngine(sup, integrations=[slow])
    worker = threading.Thread(target=engine.emergency, args=("a1", "x"))
    worker.start()
    try:
        assert slow.entered.wait(timeout=10)       # containment is mid-revocation
        lookups = {}
        reader = threading.Thread(target=lambda: lookups.update(
            a1=engine.hold("a1"), a2=engine.hold("a2")))
        reader.start()
        reader.join(timeout=2)
        assert not reader.is_alive(), "hold lookup blocked behind a slow integration"
        assert lookups == {"a1": ContainmentLevel.EMERGENCY, "a2": None}
    finally:
        slow.release.set()
        worker.join(timeout=10)


# =============================================== persistence of holds =====
def test_hold_only_containment_survives_restart(tmp_path, shipped_config, monkeypatch):
    """State change failed, so only the hold applied; a restart must not free the agent."""
    path = tmp_path / "audit.jsonl"
    sup = Supervisor(shipped_config, audit=AuditLogger(path))
    sup.start()
    sup.register_agent("a1")
    engine = ContainmentEngine(sup)

    def refuse(*a, **k):
        raise RuntimeError("state store down")

    with monkeypatch.context() as m:
        m.setattr(sup, "escalate_agent", refuse)
        assert not engine.emergency("a1", "x").success
    assert sup.get_agent("a1").state is AgentState.ACTIVE
    sup.stop()

    sup2 = Supervisor(shipped_config, audit=AuditLogger(path))
    sup2.start()
    assert sup2.register_agent("a1").state is AgentState.LOCKED
