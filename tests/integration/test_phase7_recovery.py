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
from tests.conftest import operator_token, wait_for_clock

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
    wait_for_clock(0.002)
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
    wait_for_clock(0.002)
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
    wait_for_clock(0.002)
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
    wait_for_clock(0.005)
    engine.quarantine(AGENT, "x")
    assert contained_at(sup) > before
    denied(manager, sign(keys, before))


def test_token_signed_after_the_containment_is_accepted(env, keys):
    sup, engine, manager = env
    engine.quarantine(AGENT, "x")
    assert manager.recover(AGENT, sign(keys, contained_at(sup) + 0.005)).to_state == \
        "monitored"


#: Modules that read this host's clock for containment and recovery times.
HOST_CLOCK_MODULES = ("sentinel.core.supervisor", "sentinel.containment.engine",
                      "sentinel.recovery.manager")

#: The Windows system clock tick before Python 3.13 (GetSystemTimeAsFileTime).
WINDOWS_TICK = timedelta(microseconds=15_625)


class CoarseHostClock:
    """A deterministic coarse host clock: every reading returns the current
    tick until the test advances it, so readings taken microseconds apart are
    EQUAL - the worst case of a ~15.6 ms clock. The operator's clock (token
    ``now=``) and token expiry (``time.time``) are not affected."""

    def __init__(self, monkeypatch, start: datetime) -> None:
        self.now = start
        for module in HOST_CLOCK_MODULES:
            monkeypatch.setattr(f"{module}.utc_now", lambda: self.now)

    def tick(self, n: int = 1) -> datetime:
        self.now += WINDOWS_TICK * n
        return self.now


@pytest.fixture
def coarse_clock(monkeypatch):
    """Host clock frozen at T = <whole second> + 123.5 ms (2 s ago)."""
    t = (datetime.now(timezone.utc) - timedelta(seconds=2)).replace(microsecond=123_500)
    return CoarseHostClock(monkeypatch, t)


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


def test_successful_recovery_moves_state_time_forward(env, keys, monkeypatch):
    """The release records its own time, read when it happens; the state's
    time is not left at the containment time.

    The host clock is controlled: two real readings taken microseconds apart
    can be EQUAL on a coarse clock (~15.6 ms on Windows before Python 3.13),
    so comparing them strictly tested the clock, not Sentinel."""
    sup, engine, manager = env
    contained_t = (datetime.now(timezone.utc) - timedelta(seconds=10)).replace(
        microsecond=123_500)
    clock = CoarseHostClock(monkeypatch, contained_t)
    engine.quarantine(AGENT, "x")
    assert sup.get_agent(AGENT).state_changed_at == contained_t
    released_t = clock.tick(400)                     # the operator reviews, then recovers
    manager.recover(AGENT, sign(keys, contained_t.timestamp() + 1))
    released = sup.get_agent(AGENT).state_changed_at
    assert released == released_t
    assert released > contained_t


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

    wait_for_clock(0.01)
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
    wait_for_clock(0.002)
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
    wait_for_clock(0.002)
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
    wait_for_clock(0.002)
    engine.emergency(AGENT, "new incident after signing")
    with pytest.raises(RecoveryDeniedError):
        manager.recover(AGENT, token)


# ================================ coarse host clock (equal timestamps) ======
# On Windows before Python 3.13 the system clock advances in ~15.6 ms ticks,
# so a containment and the start of recover() can carry the SAME time. Times
# alone cannot order them; the supervisor's containment sequence number does.
# These tests freeze the host clock (every reading equal) so they fail the
# same way on every platform and Python version if that ordering is lost.

def test_coarse_clock_containment_seq_orders_equal_times(env, coarse_clock):
    sup, engine, _ = env
    engine.quarantine(AGENT, "x")
    first = sup.get_agent(AGENT)
    engine.emergency(AGENT, "y")
    second = sup.get_agent(AGENT)
    assert first.state_changed_at == second.state_changed_at == coarse_clock.now
    assert second.containment_seq > first.containment_seq > 0
    assert engine.hold_changed_seq(AGENT) > first.containment_seq
    assert engine.hold_changed_at(AGENT) == coarse_clock.now


@pytest.mark.parametrize("hook", [
    "_nonces_in_audit",                     # before the pre-release staleness check
    "_validate_security_configuration",     # after it: caught under the supervisor lock
])
def test_coarse_clock_containment_during_recovery_refused(env, keys, coarse_clock,
                                                          monkeypatch, hook):
    """The fail-open this fixes: an emergency recorded in the same clock tick
    as the start of recover() was treated as covered and released."""
    sup, engine, manager = env
    engine.quarantine(AGENT, "x")
    token = sign(keys, coarse_clock.now.timestamp() + 25)      # operator clock ahead
    real = getattr(manager, hook)

    def emergency_mid_recovery(*a, **k):
        engine.emergency(AGENT, "new incident during recovery")
        assert sup.get_agent(AGENT).state_changed_at == coarse_clock.now   # a tie
        return real(*a, **k)

    monkeypatch.setattr(manager, hook, emergency_mid_recovery)
    denied(manager, token)
    assert sup.get_agent(AGENT).state is AgentState.LOCKED
    assert engine.hold(AGENT) is ContainmentLevel.EMERGENCY
    assert authorized_releases(sup) == []
    assert denial_codes(sup) == ["recovery.stale_authorization"]


def test_coarse_clock_hold_only_containment_during_recovery_kept(env, keys, coarse_clock,
                                                                 monkeypatch):
    sup, engine, manager = env
    engine.quarantine(AGENT, "x")
    token = sign(keys, coarse_clock.now.timestamp() + 0.001)
    real_validate = manager._validate_security_configuration
    real_escalate = sup.escalate_agent

    def emergency_mid_recovery():
        sup.escalate_agent = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("down"))
        try:
            engine.emergency(AGENT, "new incident during recovery")
        finally:
            sup.escalate_agent = real_escalate
        assert engine.hold_changed_at(AGENT) == coarse_clock.now           # a tie
        return real_validate()

    monkeypatch.setattr(manager, "_validate_security_configuration", emergency_mid_recovery)
    result = manager.recover(AGENT, token)
    assert result.to_state == "locked"
    assert any("newer containment" in n for n in result.notes)
    assert engine.hold(AGENT) is ContainmentLevel.EMERGENCY
    icp = Interceptor(sup, containment=engine)
    assert icp.inspect_tool_call(AGENT, "search_knowledge_base", {"query": "q"}).blocked


def test_coarse_clock_containment_before_recovery_in_same_tick_accepted(env, keys,
                                                                        coarse_clock):
    """No over-correction: a containment recorded BEFORE recover() started, in
    the same tick, is covered by a token signed after it."""
    sup, engine, manager = env
    engine.quarantine(AGENT, "x")
    assert manager.recover(AGENT, sign(keys, coarse_clock.now.timestamp() + 0.001)
                           ).to_state == "monitored"
    assert engine.hold(AGENT) is None
    assert sup.get_agent(AGENT).state_changed_at == coarse_clock.now     # same tick


def test_coarse_clock_token_in_same_millisecond_still_refused(env, keys, coarse_clock):
    """The issue-time bound is unchanged: truncated to the millisecond, a token
    signed 0.3 ms after the containment reads as older and is refused."""
    _, engine, manager = env
    engine.quarantine(AGENT, "x")
    denied(manager, sign(keys, coarse_clock.now.timestamp() + 0.0003))


def test_token_time_boundary_stress_concurrent_emergency_after_signing(
        shipped_config, keys, coarse_clock):
    """Stress test of the FIRST bound (the token's ``issued_at_ms``) under a
    coarse host clock, with an emergency racing recover() 40 times.

    The token is signed at T + 1 ms and the host clock then moves one tick, so
    the emergency is recorded at T + 15.625 ms - later than the token's issue
    time. The token is therefore already stale under the ``issued_at_ms``
    rule whenever the emergency lands before the release (and an emergency
    after the release simply re-contains the agent). It checks that, whatever
    the interleaving, the agent ends LOCKED and any refusal is
    ``stale_authorization``. It does NOT exercise the containment sequence
    number (it passes with that check disabled); see
    ``test_concurrent_emergency_after_recovery_start_refused_by_sequence_alone``.
    """
    for i in range(40):
        sup = Supervisor(shipped_config, audit=AuditLogger(None))
        sup.start()
        sup.register_agent(AGENT)
        engine = ContainmentEngine(sup)
        manager = RecoveryManager(sup, public_key=keys[1])
        engine.quarantine(AGENT, "x")
        token = sign(keys, coarse_clock.now.timestamp() + 0.001)
        # Next tick: the emergency is recorded AFTER the token's issue time,
        # so the issued_at_ms rule alone makes the token stale for it.
        coarse_clock.tick()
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


#: Upper bound for every wait in the deterministic concurrency test (seconds).
#: The waits normally complete in microseconds; this only stops a broken run
#: from hanging.
_WAIT = 10

#: Where the concurrent emergency lands inside recover(): all AFTER the
#: containment sequence number is captured (recover()'s first statement).
_EMERGENCY_HOOKS = {
    "before_precheck": "_nonces_in_audit",                 # step 4, before the check
    "before_release": "_validate_security_configuration",  # step 7, after the check
}


@pytest.mark.parametrize("point", [*_EMERGENCY_HOOKS, "after_state_release",
                                   "inflight_during_release"])
def test_concurrent_emergency_after_recovery_start_refused_by_sequence_alone(
        env, keys, coarse_clock, monkeypatch, point):
    """Isolates the SECOND bound (containment after recover() started).

    * The token's issue time is 25 s AFTER every containment, so the
      ``issued_at_ms`` rule cannot refuse.
    * Every host timestamp is EQUAL, so the ``started`` time comparison
      cannot refuse either.
    * The emergency runs in a real thread and is released at an exact point
      inside recover() by events (no sleeps), so the interleaving is
      deterministic.

    Only the containment sequence number can stop the release. With that
    check disabled, all four cases fail.
    """
    sup, engine, manager = env
    engine.quarantine(AGENT, "x")
    token = sign(keys, coarse_clock.now.timestamp() + 25)
    go, done = threading.Event(), threading.Event()
    escalation_blocked, resume_escalation = threading.Event(), threading.Event()
    errors: list[BaseException] = []

    if point == "inflight_during_release":
        # The emergency raises the hold; its state change is held back until
        # the older containment's state has been released.
        real_escalate = sup.escalate_agent

        def slow_escalate(*a, **k):
            escalation_blocked.set()
            if not resume_escalation.wait(_WAIT):
                raise TimeoutError("escalation was never resumed")
            return real_escalate(*a, **k)

        monkeypatch.setattr(sup, "escalate_agent", slow_escalate)

    def kill_switch():
        try:
            if not go.wait(_WAIT):
                raise TimeoutError("emergency was never released")
            engine.emergency(AGENT, "concurrent incident")
        except BaseException as exc:  # noqa: BLE001 - asserted by the test
            errors.append(exc)
        finally:
            done.set()

    # Daemon: even if the join below timed out, the thread could not keep
    # the test process alive.
    thread = threading.Thread(target=kill_switch, name="kill-switch", daemon=True)
    thread.start()

    def run_emergency_to_completion():
        go.set()
        assert done.wait(_WAIT), "emergency did not finish"

    def assert_isolated():
        # Neither time comparison can refuse: equal host times, all covered
        # by the token's issue time.
        for t in (sup.get_agent(AGENT).state_changed_at, engine.hold_changed_at(AGENT)):
            assert t == coarse_clock.now
            assert t.timestamp() < coarse_clock.now.timestamp() + 25

    if point in _EMERGENCY_HOOKS:
        real_hook = getattr(manager, _EMERGENCY_HOOKS[point])

        def hook(*a, **k):
            run_emergency_to_completion()
            assert_isolated()
            return real_hook(*a, **k)

        monkeypatch.setattr(manager, _EMERGENCY_HOOKS[point], hook)
    else:
        real_release = sup._release_agent

        def release_then_emergency(*a, **k):
            if point == "inflight_during_release":
                go.set()
                assert escalation_blocked.wait(_WAIT), "emergency never reached escalation"
                assert engine.hold(AGENT) is ContainmentLevel.EMERGENCY
                try:
                    record = real_release(*a, **k)          # older state released
                finally:
                    resume_escalation.set()                 # never leave it blocked
                assert done.wait(_WAIT), "emergency did not finish"
            else:
                record = real_release(*a, **k)              # older state released
                run_emergency_to_completion()               # before the hold is lifted
            assert_isolated()
            return record

        monkeypatch.setattr(sup, "_release_agent", release_then_emergency)

    try:
        if point in _EMERGENCY_HOOKS:
            denied(manager, token)                          # recovery.stale_authorization
            assert authorized_releases(sup) == []
        else:
            result = manager.recover(AGENT, token)          # older STATE released...
            assert result.to_state == "locked"              # ...newer hold kept
            assert any("newer containment" in n for n in result.notes)
    finally:
        # Cleanup only (no assertions here, so a failure above is not masked):
        # release every wait the worker could be blocked on, then join it.
        go.set()
        resume_escalation.set()
        thread.join(_WAIT)
    assert not thread.is_alive(), "kill-switch thread did not finish"
    assert errors == []
    assert engine.hold(AGENT) is ContainmentLevel.EMERGENCY
    assert sup.get_agent(AGENT).state is AgentState.LOCKED
