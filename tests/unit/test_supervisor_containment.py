"""Phase 4 supervisor features: config, recovery capability, release path,
containment restored from the audit log after a restart."""

from __future__ import annotations

from pathlib import Path

import pytest

from sentinel.audit.logger import AuditLogger
from sentinel.core.config import parse_settings
from sentinel.core.models import AgentState, EventType
from sentinel.core.supervisor import Supervisor
from sentinel.exceptions import (
    ConfigError,
    InvalidStateTransitionError,
    UnauthorizedRecoveryError,
)


# ---------------------------------------------------------------- config ---
def test_containment_and_recovery_defaults(shipped_config):
    c = shipped_config.settings.containment
    assert c.automatic is True
    assert c.emergency_min_independent_signals == 2
    assert c.trigger_on == ("tool_call", "external_action", "output")
    assert c.allow_process_termination is False
    r = shipped_config.settings.recovery
    assert r.require_authorization is True
    assert r.authorization_public_key_env == "SENTINEL_RECOVERY_PUBLIC_KEY"
    assert r.restore_state == "monitored"


@pytest.mark.parametrize("section,patch", [
    ("containment", {"trigger_on": ["input"]}),          # users could trigger containment
    ("containment", {"trigger_on": ["tool_result"]}),
    ("containment", {"trigger_on": "tool_call"}),
    ("containment", {"emergency_min_independent_signals": 0}),
    ("containment", {"process_termination_timeout_seconds": 0}),
    ("containment", {"automatic": "yes"}),
    ("recovery", {"restore_state": "locked"}),
    ("recovery", {"max_authorization_age_seconds": 1}),
    ("recovery", {"authorization_public_key_env": "MCowBQYDK2VwAyEA/actual/key=="}),
    ("recovery", {"require_authorization": False}),
])
def test_bad_containment_recovery_settings(raw_settings, section, patch):
    raw_settings[section].update(patch)
    with pytest.raises(ConfigError):
        parse_settings(raw_settings)


def test_old_recovery_key_name_rejected(raw_settings):
    raw_settings["recovery"]["authorization_key_env"] = "SENTINEL_RECOVERY_KEY"
    with pytest.raises(ConfigError, match="unknown key"):
        parse_settings(raw_settings)


# ------------------------------------------------- recovery capability -----
def test_capability_issued_only_once(supervisor):
    supervisor._issue_recovery_capability()
    with pytest.raises(InvalidStateTransitionError):
        supervisor._issue_recovery_capability()


def test_release_requires_the_capability(supervisor):
    cap = supervisor._issue_recovery_capability()
    supervisor.register_agent("a1")
    supervisor.escalate_agent("a1", AgentState.LOCKED, "incident")
    for fake in (None, object(), type(cap)(id(supervisor))):
        with pytest.raises(UnauthorizedRecoveryError):
            supervisor._release_agent(fake, "a1", AgentState.ACTIVE, "x", {})
    assert supervisor.get_agent("a1").state is AgentState.LOCKED
    rec = supervisor._release_agent(cap, "a1", AgentState.MONITORED, "recovered", {})
    assert rec.state is AgentState.MONITORED


def test_release_only_from_contained_and_to_safe_states(supervisor):
    cap = supervisor._issue_recovery_capability()
    supervisor.register_agent("a1")
    with pytest.raises(UnauthorizedRecoveryError, match="not contained"):
        supervisor._release_agent(cap, "a1", AgentState.ACTIVE, "x", {})
    supervisor.escalate_agent("a1", AgentState.QUARANTINED, "incident")
    with pytest.raises(UnauthorizedRecoveryError):
        supervisor._release_agent(cap, "a1", AgentState.LOCKED, "x", {})


def test_release_not_applied_if_audit_fails(supervisor, audit, monkeypatch):
    cap = supervisor._issue_recovery_capability()
    supervisor.register_agent("a1")
    supervisor.escalate_agent("a1", AgentState.LOCKED, "incident")

    def broken(*a, **k):
        raise OSError("disk full")

    with monkeypatch.context() as m:  # undone before fixture teardown
        m.setattr(audit, "record", broken)
        with pytest.raises(OSError):
            supervisor._release_agent(cap, "a1", AgentState.ACTIVE, "x", {})
    assert supervisor.get_agent("a1").state is AgentState.LOCKED


def test_escalation_applied_even_if_audit_fails(supervisor, audit, monkeypatch):
    supervisor.register_agent("a1")

    def broken(*a, **k):
        raise OSError("disk full")

    with monkeypatch.context() as m:
        m.setattr(audit, "record", broken)
        with pytest.raises(OSError):
            supervisor.escalate_agent("a1", AgentState.LOCKED, "incident")
    assert supervisor.get_agent("a1").state is AgentState.LOCKED  # fail safe


def test_record_internal_rejects_application_event_types(supervisor):
    with pytest.raises(ValueError):
        supervisor._record_internal(EventType.AGENT_ACTIVITY, None, {})
    supervisor._record_internal(EventType.CONTAINMENT_APPLIED, None, {"x": 1})


@pytest.mark.parametrize("et", [EventType.CONTAINMENT_APPLIED, EventType.RECOVERY_COMPLETED,
                                EventType.RECOVERY_DENIED, EventType.OPERATION_CANCELLED,
                                EventType.PROCESS_STARTED])
def test_phase4_events_cannot_be_forged_via_emit(supervisor, et):
    with pytest.raises(InvalidStateTransitionError, match="reserved"):
        supervisor.emit(et)


# ------------------------------------------- persistence across restarts ---
def _restart(shipped_config, path: Path) -> Supervisor:
    sup = Supervisor(shipped_config, audit=AuditLogger(path))
    sup.start()
    return sup


@pytest.mark.parametrize("state", [AgentState.QUARANTINED, AgentState.LOCKED])
def test_containment_survives_restart(tmp_path, shipped_config, state):
    path = tmp_path / "audit.jsonl"
    sup = _restart(shipped_config, path)
    sup.register_agent("a1")
    sup.register_agent("a2")
    sup.escalate_agent("a1", state, "incident")
    sup.stop()

    sup2 = _restart(shipped_config, path)  # the host application restarted
    assert sup2.register_agent("a1").state is state
    assert sup2.register_agent("a2").state is AgentState.ACTIVE
    with pytest.raises(UnauthorizedRecoveryError):
        sup2.escalate_agent("a1", AgentState.ACTIVE, "restart trick")


def test_recovered_agent_stays_recovered_after_restart(tmp_path, shipped_config):
    path = tmp_path / "audit.jsonl"
    sup = _restart(shipped_config, path)
    cap = sup._issue_recovery_capability()
    sup.register_agent("a1")
    sup.escalate_agent("a1", AgentState.LOCKED, "incident")
    sup._release_agent(cap, "a1", AgentState.MONITORED, "authorized", {})
    sup.stop()
    assert _restart(shipped_config, path).register_agent("a1").state is AgentState.MONITORED


def test_restore_is_recorded(tmp_path, shipped_config):
    path = tmp_path / "audit.jsonl"
    sup = _restart(shipped_config, path)
    sup.register_agent("a1")
    sup.escalate_agent("a1", AgentState.LOCKED, "incident")
    sup.stop()
    sup2 = _restart(shipped_config, path)
    sup2.register_agent("a1")
    recs = sup2.audit.records()
    started = [r for r in recs if r["event_type"] == "supervisor.started"][-1]
    assert started["data"]["contained_agents_restored"] == ["a1"]
    reg = [r for r in recs if r["event_type"] == "agent.registered"][-1]
    assert reg["data"]["restored_state"] == "locked"
