"""Tests for the core supervisor: lifecycle, registry, state ladder, event bus."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sentinel.audit.logger import AuditLogger
from sentinel.core.config import load_config
from sentinel.core.models import AgentState, EventType
from sentinel.core.supervisor import Supervisor
from sentinel.exceptions import (
    AuditIntegrityError,
    DuplicateAgentError,
    InvalidAgentIdError,
    InvalidStateTransitionError,
    SupervisorNotRunningError,
    UnauthorizedRecoveryError,
    UnknownAgentError,
)


def _types(audit: AuditLogger) -> list[str]:
    return [r["event_type"] for r in audit.records()]


# ------------------------------------------------------------ lifecycle ----
def test_start_records_startup_and_config_fingerprints(supervisor, audit):
    recs = audit.records()
    assert recs[0]["event_type"] == "supervisor.started"
    assert recs[1]["event_type"] == "config.loaded"
    assert recs[1]["data"]["settings_fingerprint"] == supervisor.config.settings_fingerprint


def test_operations_require_running_supervisor(shipped_config, audit):
    sup = Supervisor(shipped_config, audit=audit)
    with pytest.raises(SupervisorNotRunningError):
        sup.register_agent("a1")
    sup.start()
    sup.stop()
    with pytest.raises(SupervisorNotRunningError):
        sup.emit(EventType.AGENT_ACTIVITY)
    assert _types(audit)[-1] == "supervisor.stopped"


def test_context_manager(shipped_config, audit):
    with Supervisor(shipped_config, audit=audit) as sup:
        assert sup.running
    assert not sup.running


def test_refuses_to_start_with_tampered_audit_log(tmp_path: Path, shipped_config):
    path = tmp_path / "audit.jsonl"
    log = AuditLogger(path)
    log.record("x")
    log.record("y")
    lines = path.read_text().splitlines()
    rec = json.loads(lines[0])
    rec["event_type"] = "edited"
    lines[0] = json.dumps(rec)
    path.write_text("\n".join(lines) + "\n")
    sup = Supervisor(shipped_config, audit=AuditLogger(path, verify_on_open=False))
    with pytest.raises(AuditIntegrityError):
        sup.start()
    assert not sup.running


def test_default_construction_uses_settings_audit_path(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    sup = Supervisor(load_config())
    sup.start()
    sup.stop()
    assert (tmp_path / "logs" / "sentinel-audit.jsonl").exists()
    assert sup.audit.verify().ok


def test_hmac_key_read_from_environment(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SENTINEL_AUDIT_HMAC_KEY", "z" * 40)
    sup = Supervisor(load_config())
    assert sup.audit.algorithm == "hmac-sha256"


# ------------------------------------------------------------- registry ----
def test_register_and_list(supervisor, audit):
    rec = supervisor.register_agent("example-assistant", name="Helper")
    assert rec.state is AgentState.ACTIVE and rec.name == "Helper"
    supervisor.register_agent("other-agent")
    assert [a.agent_id for a in supervisor.list_agents()] == ["example-assistant",
                                                              "other-agent"]
    reg = [r for r in audit.records() if r["event_type"] == "agent.registered"]
    assert reg[0]["data"]["declared_in_policy"] is True
    assert reg[1]["data"]["declared_in_policy"] is False


def test_duplicate_registration_rejected(supervisor):
    supervisor.register_agent("a1")
    with pytest.raises(DuplicateAgentError):
        supervisor.register_agent("a1")


@pytest.mark.parametrize("bad", ["", " a", "a b", "a\nINJECTED", "x" * 200, None, 42])
def test_invalid_agent_ids_rejected(supervisor, bad):
    with pytest.raises(InvalidAgentIdError):
        supervisor.register_agent(bad)


def test_snapshots_cannot_change_supervisor_state(supervisor):
    snap = supervisor.register_agent("a1")
    snap.state = AgentState.ACTIVE
    supervisor.escalate_agent("a1", AgentState.QUARANTINED, "test")
    snap2 = supervisor.get_agent("a1")
    snap2.state = AgentState.ACTIVE  # mutating a copy
    assert supervisor.get_agent("a1").state is AgentState.QUARANTINED


def test_unknown_agent(supervisor):
    with pytest.raises(UnknownAgentError):
        supervisor.get_agent("ghost")


def test_deregister(supervisor):
    supervisor.register_agent("a1")
    supervisor.deregister_agent("a1")
    assert supervisor.list_agents() == []


# ---------------------------------------------------------- state ladder ---
def test_escalation_path_is_audited(supervisor, audit):
    supervisor.register_agent("a1")
    for state in (AgentState.MONITORED, AgentState.QUARANTINED, AgentState.LOCKED):
        supervisor.escalate_agent("a1", state, f"to {state.value}")
    changes = [r["data"] for r in audit.records()
               if r["event_type"] == "agent.state_changed"]
    assert [(c["from"], c["to"]) for c in changes] == [
        ("active", "monitored"), ("monitored", "quarantined"), ("quarantined", "locked")]


def test_monitored_can_return_to_active(supervisor):
    supervisor.register_agent("a1")
    supervisor.escalate_agent("a1", AgentState.MONITORED, "suspicious")
    assert supervisor.escalate_agent("a1", AgentState.ACTIVE, "cleared").state \
        is AgentState.ACTIVE


@pytest.mark.parametrize("contained", [AgentState.QUARANTINED, AgentState.LOCKED])
@pytest.mark.parametrize("target", [AgentState.ACTIVE, AgentState.MONITORED])
def test_contained_agent_cannot_be_released_without_recovery(supervisor, contained, target):
    supervisor.register_agent("a1")
    supervisor.escalate_agent("a1", contained, "incident")
    with pytest.raises(UnauthorizedRecoveryError):
        supervisor.escalate_agent("a1", target, "please let me out")
    assert supervisor.get_agent("a1").state is contained


def test_locked_cannot_downgrade_to_quarantined(supervisor):
    supervisor.register_agent("a1")
    supervisor.escalate_agent("a1", AgentState.LOCKED, "critical")
    with pytest.raises(UnauthorizedRecoveryError):
        supervisor.escalate_agent("a1", AgentState.QUARANTINED, "downgrade")


@pytest.mark.parametrize("contained", [AgentState.QUARANTINED, AgentState.LOCKED])
def test_contained_agent_cannot_escape_by_reregistering(supervisor, contained):
    supervisor.register_agent("a1")
    supervisor.escalate_agent("a1", contained, "incident")
    with pytest.raises(InvalidStateTransitionError):
        supervisor.deregister_agent("a1")
    with pytest.raises(DuplicateAgentError):
        supervisor.register_agent("a1")


def test_state_change_requires_reason(supervisor):
    supervisor.register_agent("a1")
    with pytest.raises(InvalidStateTransitionError):
        supervisor.escalate_agent("a1", AgentState.LOCKED, "")


# ------------------------------------------------------------ event bus ----
def test_emit_is_audited_and_delivered(supervisor, audit):
    supervisor.register_agent("a1")
    seen = []
    supervisor.subscribe(seen.append, EventType.AGENT_ACTIVITY)
    ev = supervisor.emit(EventType.AGENT_ACTIVITY, agent_id="a1", data={"action": "reply"})
    assert seen == [ev]
    last = audit.records()[-1]
    assert last["event_type"] == "agent.activity"
    assert last["data"]["event_id"] == ev.event_id


def test_wildcard_subscription_and_unsubscribe(supervisor):
    seen = []
    unsubscribe = supervisor.subscribe(seen.append)
    supervisor.register_agent("a1")
    unsubscribe()
    supervisor.register_agent("a2")
    assert [e.agent_id for e in seen] == ["a1"]


def test_unregistered_agent_events_rejected(supervisor):
    with pytest.raises(UnknownAgentError):
        supervisor.emit(EventType.AGENT_ACTIVITY, agent_id="ghost")


@pytest.mark.parametrize("forged", [EventType.AGENT_STATE_CHANGED,
                                    EventType.SUPERVISOR_STOPPED,
                                    EventType.CONFIG_LOADED,
                                    EventType.SECURITY_DECISION])
def test_internal_events_cannot_be_forged(supervisor, forged):
    with pytest.raises(InvalidStateTransitionError, match="reserved"):
        supervisor.emit(forged)


def test_faulty_handler_is_isolated_and_audited(supervisor, audit):
    supervisor.register_agent("a1")
    good = []

    def bad_handler(event):
        raise RuntimeError("boom")

    supervisor.subscribe(bad_handler, EventType.AGENT_ACTIVITY)
    supervisor.subscribe(good.append, EventType.AGENT_ACTIVITY)
    supervisor.emit(EventType.AGENT_ACTIVITY, agent_id="a1")
    assert len(good) == 1
    err = audit.records()[-1]
    assert err["event_type"] == "supervisor.handler_error"
    assert "RuntimeError: boom" in err["data"]["error"]


def test_event_data_is_read_only_for_handlers(supervisor):
    supervisor.register_agent("a1")
    errors = []
    supervisor.subscribe(lambda e: e.data.__setitem__("x", 1), EventType.AGENT_ACTIVITY)
    supervisor.subscribe(lambda e: errors.append(dict(e.data)), EventType.AGENT_ACTIVITY)
    supervisor.emit(EventType.AGENT_ACTIVITY, agent_id="a1", data={"x": 0})
    assert errors == [{"x": 0}]


def test_secrets_in_event_data_are_redacted(supervisor, audit):
    supervisor.register_agent("a1")
    supervisor.emit(EventType.AGENT_ACTIVITY, agent_id="a1",
                    data={"output": "here is AKIAIOSFODNN7EXAMPLE"})
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(audit.records())


def test_status(supervisor):
    supervisor.register_agent("a1")
    supervisor.register_agent("a2")
    supervisor.escalate_agent("a2", AgentState.LOCKED, "x")
    st = supervisor.status()
    assert st["running"] is True
    assert st["agents"] == {"active": 1, "monitored": 0, "quarantined": 0, "locked": 1}


def test_whole_session_audit_chain_verifies(supervisor, audit):
    supervisor.register_agent("a1")
    supervisor.emit(EventType.AGENT_ACTIVITY, agent_id="a1")
    supervisor.escalate_agent("a1", AgentState.LOCKED, "x")
    assert audit.verify().ok


def test_refuses_to_start_on_sealed_audit_log(tmp_path: Path, shipped_config):
    path = tmp_path / "audit.jsonl"
    log = AuditLogger(path)
    log.record("x")
    with path.open("a") as fh:
        fh.write("tamper\n")
    with pytest.raises(AuditIntegrityError):
        log.record("y")  # seals
    with pytest.raises(AuditIntegrityError, match="sealed"):
        Supervisor(shipped_config, audit=log).start()
