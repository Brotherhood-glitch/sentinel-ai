"""Phase 7: stale recovery tokens (F5), recovery timestamps, clock assumptions.

The rule under test: a recovery token only covers containment the operator
could have reviewed - containment recorded no later than the token's
``issued_at_ms`` AND no later than the moment ``recover()`` started. A
newer containment (e.g. an emergency during or after signing) must stay in
force until a NEW token is signed.

Timing is controlled through ``create_recovery_token(now=...)`` (the
operator's clock) and, where sub-millisecond control is needed, by fixing
the supervisor's clock. Known gaps are strict ``xfail`` tests.
"""

from __future__ import annotations

import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

from sentinel.audit.logger import AuditLogger
from sentinel.containment import ContainmentEngine, ContainmentLevel
from sentinel.core.models import AgentState
from sentinel.core.supervisor import Supervisor
from sentinel.exceptions import RecoveryDeniedError
from sentinel.interceptor import Interceptor
from sentinel.recovery import RecoveryManager, create_recovery_token, generate_recovery_keypair
from sentinel.recovery.tokens import CLOCK_SKEW_SECONDS
from tests.conftest import operator_token

AGENT = "a1"


@pytest.fixture(scope="module")
def keys():
    return generate_recovery_keypair()


@pytest.fixture
def env(supervisor, keys):
    supervisor.register_agent(AGENT)
    engine = ContainmentEngine(supervisor)
    manager = RecoveryManager(supervisor, public_key=keys[1])   # real clock
    return supervisor, engine, manager


def sign(keys, at: float, agent: str = AGENT) -> str:
    """A token signed when the OPERATOR's clock read ``at``."""
    return create_recovery_token(keys[0], agent, operator="oncall-operator",
                                 reason="incident reviewed", now=at)


def contained_at(sup, agent: str = AGENT) -> float:
    return sup.get_agent(agent).state_changed_at.timestamp()


def denied(manager, token, code="stale_authorization", agent=AGENT):
    with pytest.raises(RecoveryDeniedError) as exc:
        manager.recover(agent, token)
    assert exc.value.code == f"recovery.{code}", str(exc.value)


def authorized_releases(sup):
    return [r for r in sup.audit.records() if r["event_type"] == "agent.state_changed"
            and r["data"].get("authorized_recovery")]


def denial_codes(sup):
    return [r["data"]["code"] for r in sup.audit.records()
            if r["event_type"] == "recovery.denied"]


# ======================================================= F5: stale tokens ===
def test_token_signed_before_newer_emergency_cannot_release(env, keys):
    sup, engine, manager = env
    engine.quarantine(AGENT, "suspicious output")
    old_token = operator_token(keys[0], AGENT)        # covers the quarantine only
    time.sleep(0.002)
    engine.emergency(AGENT, "credential exfiltration attempt")

    denied(manager, old_token)
    assert sup.get_agent(AGENT).state is AgentState.LOCKED
    assert engine.hold(AGENT) is ContainmentLevel.EMERGENCY
    assert authorized_releases(sup) == []
    assert denial_codes(sup) == ["recovery.stale_authorization"]

    # A token signed after the operator saw the emergency works.
    assert manager.recover(AGENT, operator_token(keys[0], AGENT)).to_state == "monitored"
    assert engine.hold(AGENT) is None


def test_stale_token_stays_refused_on_every_retry(env, keys):
    sup, engine, manager = env
    engine.quarantine(AGENT, "x")
    old_token = operator_token(keys[0], AGENT)
    time.sleep(0.002)
    engine.emergency(AGENT, "y")
    for _ in range(3):
        denied(manager, old_token)
    assert sup.get_agent(AGENT).state is AgentState.LOCKED


def test_newer_hold_only_containment_makes_token_stale(env, keys, monkeypatch):
    """The emergency's state change failed, so only the engine's hold records
    it. The hold's own timestamp must still make the old token stale."""
    sup, engine, manager = env
    engine.quarantine(AGENT, "x")
    old_token = operator_token(keys[0], AGENT)
    time.sleep(0.002)
    with monkeypatch.context() as mp:
        mp.setattr(sup, "escalate_agent",
                   lambda *a, **k: (_ for _ in ()).throw(RuntimeError("state store down")))
        engine.emergency(AGENT, "y")
    assert sup.get_agent(AGENT).state is AgentState.QUARANTINED     # state unchanged
    denied(manager, old_token)
    assert engine.hold(AGENT) is ContainmentLevel.EMERGENCY


def test_containment_applied_during_recovery_is_not_released(env, keys, monkeypatch):
    """Deterministic version of the 40/40 race: an emergency lands after the
    recovery checks began but before the release. The release, checked under
    the supervisor lock, refuses."""
    sup, engine, manager = env
    engine.quarantine(AGENT, "x")
    token = operator_token(keys[0], AGENT)                  # valid when recover() starts
    real_validate = manager._validate_security_configuration

    def emergency_mid_recovery():
        engine.emergency(AGENT, "new incident during recovery")
        return real_validate()

    monkeypatch.setattr(manager, "_validate_security_configuration", emergency_mid_recovery)
    denied(manager, token)
    assert sup.get_agent(AGENT).state is AgentState.LOCKED
    assert engine.hold(AGENT) is ContainmentLevel.EMERGENCY
    assert authorized_releases(sup) == []


def test_hold_only_containment_during_recovery_stays_in_force(env, keys, monkeypatch):
    """If the mid-recovery emergency only reached the hold (state change
    failed), the old state is released but the newer hold is KEPT."""
    sup, engine, manager = env
    engine.quarantine(AGENT, "x")
    token = operator_token(keys[0], AGENT)
    real_validate = manager._validate_security_configuration
    real_escalate = sup.escalate_agent

    def emergency_mid_recovery():
        sup.escalate_agent = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("down"))
        try:
            engine.emergency(AGENT, "new incident during recovery")
        finally:
            sup.escalate_agent = real_escalate
        return real_validate()

    monkeypatch.setattr(manager, "_validate_security_configuration", emergency_mid_recovery)
    result = manager.recover(AGENT, token)
    assert result.to_state == "locked"
    assert any("newer containment" in n for n in result.notes)
    assert engine.hold(AGENT) is ContainmentLevel.EMERGENCY
    icp = Interceptor(sup, containment=engine)
    assert icp.inspect_tool_call(AGENT, "search_knowledge_base", {"query": "q"}).blocked


def test_concurrent_emergency_never_leaves_agent_released(shipped_config, keys):
    """Stress version of the race: recovery with a token for the quarantine,
    and an emergency, run concurrently. Whatever the interleaving, the agent
    must end up LOCKED (either recovery is refused, or the emergency lands
    after the release and re-locks)."""
    for i in range(40):
        sup = Supervisor(shipped_config, audit=AuditLogger(None))
        sup.start()
        sup.register_agent(AGENT)
        engine = ContainmentEngine(sup)
        manager = RecoveryManager(sup, public_key=keys[1])
        engine.quarantine(AGENT, "x")
        token = operator_token(keys[0], AGENT)
        barrier = threading.Barrier(2)

        def kill_switch():
            barrier.wait()
            engine.emergency(AGENT, "y")

        t = threading.Thread(target=kill_switch)
        t.start()
        barrier.wait()
        try:
            manager.recover(AGENT, token)
        except RecoveryDeniedError as exc:
            assert exc.code == "recovery.stale_authorization", exc
        t.join(10)
        final = engine.effective_state(AGENT, sup.get_agent(AGENT).state)
        assert final is AgentState.LOCKED, f"iteration {i}: {final}"
        sup.stop()


# ==================================================== recovery timestamps ===
def test_token_signed_before_the_containment_is_stale(env, keys):
    sup, engine, manager = env
    before = time.time()
    time.sleep(0.005)
    engine.quarantine(AGENT, "x")
    assert contained_at(sup) > before
    denied(manager, sign(keys, before))


def test_token_signed_after_the_containment_is_accepted(env, keys):
    sup, engine, manager = env
    engine.quarantine(AGENT, "x")
    assert manager.recover(AGENT, sign(keys, contained_at(sup) + 0.005)).to_state == \
        "monitored"


@pytest.fixture
def fixed_containment_clock(monkeypatch):
    """Containment recorded at T = <whole second> + 123.5 ms (2 s ago)."""
    t = (datetime.now(timezone.utc) - timedelta(seconds=2)).replace(microsecond=123_500)
    for module in ("sentinel.core.supervisor", "sentinel.containment.engine"):
        monkeypatch.setattr(f"{module}.utc_now", lambda: t)
    return t


def test_token_in_same_millisecond_after_containment_is_refused(env, keys,
                                                                fixed_containment_clock):
    """Millisecond precision: a token signed 0.3 ms AFTER the containment, in
    the same millisecond, has issued_at_ms = T truncated, which is earlier
    than T. It is conservatively refused (fail closed)."""
    sup, engine, manager = env
    engine.quarantine(AGENT, "x")
    t = fixed_containment_clock.timestamp()
    assert contained_at(sup) == t
    denied(manager, sign(keys, t + 0.0003))


def test_token_in_next_millisecond_is_accepted(env, keys, fixed_containment_clock):
    sup, engine, manager = env
    engine.quarantine(AGENT, "x")
    t = fixed_containment_clock.timestamp()
    assert manager.recover(AGENT, sign(keys, t + 0.001)).to_state == "monitored"


def test_successful_recovery_moves_state_time_forward(env, keys):
    sup, engine, manager = env
    engine.quarantine(AGENT, "x")
    contained = sup.get_agent(AGENT).state_changed_at
    started = datetime.now(timezone.utc)
    manager.recover(AGENT, operator_token(keys[0], AGENT))
    released = sup.get_agent(AGENT).state_changed_at
    assert released >= started > contained


def _file_env(cfg, path, keys):
    sup = Supervisor(cfg, audit=AuditLogger(path))
    sup.start()
    sup.register_agent(AGENT)
    return sup, ContainmentEngine(sup), RecoveryManager(sup, public_key=keys[1])


def test_restart_keeps_original_containment_time(shipped_config, tmp_path, keys):
    """A token signed after the incident but before a restart stays valid:
    the restored state keeps the containment's time as RECORDED in the audit
    log (not the restart time). The audit timestamp is taken just after the
    in-memory change, so it is never earlier (errs towards 'stale')."""
    path = tmp_path / "audit.jsonl"
    sup, engine, _ = _file_env(shipped_config, path, keys)
    engine.quarantine(AGENT, "x")
    in_memory = sup.get_agent(AGENT).state_changed_at
    recorded = datetime.fromisoformat(next(
        r["timestamp"] for r in sup.audit.records()
        if r["event_type"] == "agent.state_changed" and r["agent_id"] == AGENT))
    token = sign(keys, recorded.timestamp() + 0.005)
    sup.stop()

    time.sleep(0.01)
    sup2, _, manager2 = _file_env(shipped_config, path, keys)
    assert sup2.get_agent(AGENT).state is AgentState.QUARANTINED
    restored = sup2.get_agent(AGENT).state_changed_at
    assert restored == recorded and in_memory <= restored < in_memory + timedelta(seconds=1)
    assert manager2.recover(AGENT, token).to_state == "monitored"
    sup2.stop()


def test_restart_does_not_make_a_stale_token_valid(shipped_config, tmp_path, keys):
    path = tmp_path / "audit.jsonl"
    sup, engine, _ = _file_env(shipped_config, path, keys)
    engine.quarantine(AGENT, "x")
    old_token = operator_token(keys[0], AGENT)
    time.sleep(0.002)
    engine.emergency(AGENT, "y")
    sup.stop()

    sup2, _, manager2 = _file_env(shipped_config, path, keys)
    assert sup2.get_agent(AGENT).state is AgentState.LOCKED
    denied(manager2, old_token)
    sup2.stop()


# ============================================ clock synchronization ========
def test_operator_clock_behind_fails_closed(env, keys):
    """Operator clock 10 s slow: a token really signed AFTER the containment
    looks older than it and is refused. Safe, but the operator must fix NTP
    (or wait) - documented assumption."""
    sup, engine, manager = env
    engine.quarantine(AGENT, "x")
    time.sleep(0.002)
    denied(manager, sign(keys, time.time() - 10))


@pytest.mark.parametrize("ahead", [5, 20, CLOCK_SKEW_SECONDS - 1])
def test_operator_clock_ahead_within_tolerance_accepted(env, keys, ahead):
    sup, engine, manager = env
    engine.quarantine(AGENT, "x")
    assert manager.recover(AGENT, sign(keys, time.time() + ahead)).to_state == "monitored"


def test_operator_clock_ahead_beyond_tolerance_refused(env, keys):
    sup, engine, manager = env
    engine.quarantine(AGENT, "x")
    denied(manager, sign(keys, time.time() + CLOCK_SKEW_SECONDS + 10), code="not_yet_valid")


def test_containment_after_recover_started_refused_even_if_operator_clock_ahead(
        env, keys, monkeypatch):
    """The second bound (the moment recover() started, on THIS host's clock)
    does not depend on the operator's clock."""
    sup, engine, manager = env
    engine.quarantine(AGENT, "x")
    token = sign(keys, time.time() + 25)            # claims to be 25 s in the future
    real_validate = manager._validate_security_configuration

    def emergency_mid_recovery():
        engine.emergency(AGENT, "y")
        return real_validate()

    monkeypatch.setattr(manager, "_validate_security_configuration", emergency_mid_recovery)
    denied(manager, token)
    assert sup.get_agent(AGENT).state is AgentState.LOCKED


@pytest.mark.xfail(strict=True, reason="known limitation: with the operator's clock AHEAD, "
                                       "a containment between the real signing time and "
                                       "recover() is covered by the token (clock-sync "
                                       "assumption, SECURITY.md)")
def test_KNOWN_LIMITATION_operator_clock_ahead_covers_containment_before_use(env, keys):
    sup, engine, manager = env
    engine.quarantine(AGENT, "x")
    token = sign(keys, time.time() + 20)            # really signed now, clock 20 s fast
    time.sleep(0.002)
    engine.emergency(AGENT, "new incident after signing")
    with pytest.raises(RecoveryDeniedError):
        manager.recover(AGENT, token)
