"""Phase 7: containment INCIDENT identity for recovery authorization.

A recovery token (and a recovery already running) must only cover the
containment incidents the operator could have reviewed. Every incident gets a
new time and a new containment sequence number, including:

* a repeat request at the SAME level, or a request at a LOWER level, on an
  agent that is already contained (Stage 1);
* the interceptor's FALLBACK hold, set when the containment engine itself
  raises (Stage 3);

and the latest incident's time survives a restart through the audit log
(Stages 2 and 4).

Unless stated otherwise every test here is DETERMINISTIC: the host clock is a
controlled, frozen clock (every reading equal until the test advances it - the
worst case of a coarse clock), and where a second thread is used it is
released at an exact point by events, never by sleeps. The one stress test is
marked as such in its name and docstring.
"""

from __future__ import annotations

import contextlib
import threading
from datetime import datetime, timedelta, timezone

import pytest

from sentinel.audit.logger import AuditLogger
from sentinel.containment import ContainmentEngine, ContainmentLevel
from sentinel.containment.policy import ContainmentVerdict
from sentinel.core.models import AgentState, EventType
from sentinel.core.replay import replay_agents
from sentinel.core.supervisor import Supervisor
from sentinel.exceptions import RecoveryDeniedError
from sentinel.interceptor import Interceptor
from sentinel.recovery import RecoveryManager, create_recovery_token, generate_recovery_keypair

AGENT = "example-assistant"        # declared in the shipped policy
OTHER = "a2"

#: Every module that reads this host's clock for containment, recovery and
#: audit times (the audit logger too, so restart tests are fully controlled).
HOST_CLOCK_MODULES = ("sentinel.core.supervisor", "sentinel.containment.engine",
                      "sentinel.recovery.manager", "sentinel.audit.logger")

#: The Windows system clock tick before Python 3.13.
TICK = timedelta(microseconds=15_625)

#: Upper bound for every wait on another thread (seconds); normally microseconds.
_WAIT = 10


class HostClock:
    """A frozen, controlled host clock: readings are EQUAL until ``tick()``."""

    def __init__(self, monkeypatch, start: datetime) -> None:
        self.now = start
        for module in HOST_CLOCK_MODULES:
            monkeypatch.setattr(f"{module}.utc_now", lambda: self.now)

    def tick(self, n: int = 1) -> datetime:
        self.now += TICK * n
        return self.now

    def ms(self, offset_ms: float = 0.0) -> float:
        """Unix seconds at ``now + offset_ms`` (for the operator's clock)."""
        return self.now.timestamp() + offset_ms / 1000


@pytest.fixture(scope="module")
def keys():
    return generate_recovery_keypair()


@pytest.fixture
def clock(monkeypatch):
    """Host clock frozen at <whole second> + 123.5 ms, 5 s ago."""
    t = (datetime.now(timezone.utc) - timedelta(seconds=5)).replace(microsecond=123_500)
    return HostClock(monkeypatch, t)


@pytest.fixture
def env(supervisor, keys, clock):
    supervisor.register_agent(AGENT)
    engine = ContainmentEngine(supervisor)
    manager = RecoveryManager(supervisor, public_key=keys[1])
    return supervisor, engine, manager


def sign(keys, at: float, agent: str = AGENT) -> str:
    """A token signed when the OPERATOR's clock read ``at`` (Unix seconds)."""
    return create_recovery_token(keys[0], agent, operator="oncall-operator",
                                 reason="incident reviewed", now=at)


def denied(manager, token, code="stale_authorization", agent=AGENT):
    with pytest.raises(RecoveryDeniedError) as exc:
        manager.recover(agent, token)
    assert exc.value.code == f"recovery.{code}", str(exc.value)


def records(sup, event_type: EventType):
    return [r for r in sup.audit.records() if r["event_type"] == event_type.value]


def authorized_releases(sup):
    return [r for r in records(sup, EventType.AGENT_STATE_CHANGED)
            if r["data"].get("authorized_recovery")]


def benign(icp, agent: str = AGENT):
    return icp.inspect_tool_call(agent, "search_knowledge_base", {"query": "refund policy"})


@contextlib.contextmanager
def engine_failing(engine, level: ContainmentLevel = ContainmentLevel.EMERGENCY,
                   *, after_hold: bool = False):
    """Make the next automatic containment trigger, and make the engine RAISE.

    ``after_hold=False``: apply() raises before it does anything (engine
    unavailable). ``after_hold=True``: the real apply() runs, sets its hold,
    then raises in the middle of the containment actions.
    """
    engine.evaluate = lambda kind, risk: ContainmentVerdict(level, "injected verdict")
    if after_hold:
        def crash(*a, **k):
            raise RuntimeError("injected failure during containment")
        engine._set_state = crash
    else:
        def crash(*a, **k):
            raise RuntimeError("injected engine failure")
        engine.apply = crash
    try:
        yield
    finally:
        for name in ("evaluate", "apply", "_set_state"):
            engine.__dict__.pop(name, None)


def force_fallback(icp, engine, level=ContainmentLevel.EMERGENCY, agent=AGENT,
                   after_hold=False):
    """Trigger the interceptor's fallback hold through a real operation."""
    with engine_failing(engine, level, after_hold=after_hold):
        decision = benign(icp, agent)
    assert decision.blocked
    assert "containment.failed" in {r.rule_id for r in decision.reasons}
    return decision


# ============================================================================
# Stage 1: same-level and lower-level re-containment
# ============================================================================

@pytest.mark.parametrize("first,again,expected", [
    ("quarantine", "quarantine", AgentState.QUARANTINED),    # same level
    ("emergency", "emergency", AgentState.LOCKED),           # same level
    ("emergency", "quarantine", AgentState.LOCKED),          # lower level
])
def test_recontainment_after_signing_makes_token_stale(env, keys, clock, first, again,
                                                       expected):
    """Scenario: the operator reviews incident 1 and signs; a NEW incident at the
    same (or a lower) level follows. Before the fix the hold and state kept
    incident 1's time and number, so the old token released incident 2."""
    sup, engine, manager = env
    getattr(engine, first)(AGENT, "incident 1")
    seq_1 = engine.hold_changed_seq(AGENT)
    token = sign(keys, clock.ms(+1))                 # covers incident 1 only
    clock.tick()
    getattr(engine, again)(AGENT, "incident 2")
    assert engine.hold_changed_seq(AGENT) > seq_1
    assert engine.hold_changed_at(AGENT) == clock.now
    denied(manager, token)
    assert sup.get_agent(AGENT).state is expected
    assert engine.hold(AGENT) is not None
    assert authorized_releases(sup) == []
    # Not over-corrected: a token signed after incident 2 releases the agent.
    assert manager.recover(AGENT, sign(keys, clock.ms(+1))).to_state == "monitored"


def test_lower_level_request_does_not_lower_the_hold(env, clock):
    _, engine, _ = env
    engine.emergency(AGENT, "x")
    result = engine.quarantine(AGENT, "y")
    assert engine.hold(AGENT) is ContainmentLevel.EMERGENCY
    assert result.level is ContainmentLevel.EMERGENCY


@pytest.mark.parametrize("first,again", [("quarantine", "quarantine"),
                                         ("emergency", "emergency"),
                                         ("emergency", "quarantine")])
@pytest.mark.parametrize("hook", ["_nonces_in_audit",                  # before the check
                                  "_validate_security_configuration"])  # after it
def test_recontainment_during_recovery_refused(env, keys, clock, monkeypatch,
                                               first, again, hook):
    """Scenario: a same/lower-level incident lands while recover() runs, in the
    same clock tick, with a token that covers every time (operator clock 25 s
    ahead). Only the incident's new sequence number can stop it.

    Before the pre-release check: refused. After it: the incident only renewed
    the engine's HOLD (the state was already at that level), so - as for any
    hold-only containment during recovery - the older state is released and
    the newer hold is KEPT; the agent stays denied."""
    sup, engine, manager = env
    getattr(engine, first)(AGENT, "incident 1")
    expected = sup.get_agent(AGENT).state
    token = sign(keys, clock.ms(+25_000))
    real = getattr(manager, hook)

    def recontain(*a, **k):
        getattr(engine, again)(AGENT, "incident during recovery")
        assert engine.hold_changed_at(AGENT) == clock.now          # a tie
        return real(*a, **k)

    monkeypatch.setattr(manager, hook, recontain)
    if hook == "_nonces_in_audit":
        denied(manager, token)
        assert sup.get_agent(AGENT).state is expected
        assert authorized_releases(sup) == []
    else:
        result = manager.recover(AGENT, token)
        assert any("newer containment" in n for n in result.notes)
        assert result.to_state == expected.value
    assert engine.hold(AGENT) is not None
    assert engine.effective_state(AGENT, sup.get_agent(AGENT).state) is expected
    assert benign(Interceptor(sup, containment=engine)).blocked


@pytest.mark.parametrize("again", ["quarantine", "emergency"])
def test_recontainment_after_state_release_keeps_hold(env, keys, clock, monkeypatch,
                                                      again):
    """A repeat incident landing between the state release and the hold release
    keeps the hold: the agent is never left without containment."""
    sup, engine, manager = env
    engine.quarantine(AGENT, "incident 1")
    token = sign(keys, clock.ms(+25_000))
    real_release = sup._release_agent

    def release_then_recontain(*a, **k):
        record = real_release(*a, **k)
        getattr(engine, again)(AGENT, "incident during release")
        return record

    monkeypatch.setattr(sup, "_release_agent", release_then_recontain)
    result = manager.recover(AGENT, token)
    assert any("newer containment" in n for n in result.notes)
    assert result.to_state in ("quarantined", "locked")
    assert engine.hold(AGENT) is not None
    icp = Interceptor(sup, containment=engine)
    assert benign(icp).blocked


@pytest.mark.parametrize("again", ["quarantine", "emergency"])
@pytest.mark.parametrize("point", ["before_precheck", "before_release",
                                   "after_state_release"])
def test_concurrent_recontainment_with_recovery(env, keys, clock, monkeypatch, again,
                                                point):
    """A real second thread applies a same-level (quarantine) or higher-level
    incident at an exact point inside recover(), released by events. Neither
    time comparison can refuse (equal host times, token 25 s ahead)."""
    sup, engine, manager = env
    engine.quarantine(AGENT, "incident 1")
    token = sign(keys, clock.ms(+25_000))
    go, done = threading.Event(), threading.Event()
    errors: list[BaseException] = []

    def other_thread():
        try:
            if not go.wait(_WAIT):
                raise TimeoutError("never released")
            getattr(engine, again)(AGENT, "concurrent incident")
        except BaseException as exc:  # noqa: BLE001 - asserted below
            errors.append(exc)
        finally:
            done.set()

    thread = threading.Thread(target=other_thread, daemon=True)
    thread.start()

    def run_other():
        go.set()
        assert done.wait(_WAIT), "concurrent containment did not finish"

    if point == "after_state_release":
        real_release = sup._release_agent

        def wrapper(*a, **k):
            record = real_release(*a, **k)
            run_other()
            return record

        monkeypatch.setattr(sup, "_release_agent", wrapper)
    else:
        name = {"before_precheck": "_nonces_in_audit",
                "before_release": "_validate_security_configuration"}[point]
        real = getattr(manager, name)

        def wrapper(*a, **k):
            run_other()
            return real(*a, **k)

        monkeypatch.setattr(manager, name, wrapper)

    # Refused when the incident is seen by a check before or AT the state
    # release (the pre-release check, or the release under the supervisor
    # lock for an emergency that changes the state). Otherwise the older
    # state is released and the newer HOLD is kept.
    refused = point == "before_precheck" or (point == "before_release"
                                             and again == "emergency")
    try:
        if refused:
            denied(manager, token)
        else:
            result = manager.recover(AGENT, token)
            assert any("newer containment" in n for n in result.notes)
    finally:
        go.set()
        thread.join(_WAIT)
    assert not thread.is_alive() and errors == []
    assert engine.hold(AGENT) is not None
    assert benign(Interceptor(sup, containment=engine)).blocked


def test_concurrent_same_level_incidents_get_distinct_ordered_numbers(env, clock):
    """Two incidents racing on the hold: each gets its own number and the hold
    keeps the LATER one (numbers are issued under the hold lock)."""
    sup, engine, _ = env
    first_hold_set, release_first = threading.Event(), threading.Event()
    second_numbered = threading.Event()
    real_set_state = engine._set_state
    real_next = sup._next_containment_seq
    seqs: list[int] = []

    def slow_set_state(*a, **k):
        # The first incident has set its hold and holds the engine lock.
        if not seqs:
            seqs.append(engine.hold_changed_seq(AGENT))
            first_hold_set.set()
            assert release_first.wait(_WAIT)
        return real_set_state(*a, **k)

    def numbered(*a, **k):
        n = real_next(*a, **k)
        if threading.current_thread().name == "second":
            second_numbered.set()
        return n

    engine._set_state = slow_set_state
    sup._next_containment_seq = numbered
    try:
        t = threading.Thread(target=engine.quarantine, args=(AGENT, "first"),
                             name="first", daemon=True)
        t.start()
        assert first_hold_set.wait(_WAIT)
        # The second incident takes its hold number at once (the hold step does
        # not wait for the engine lock the first one is holding).
        t2 = threading.Thread(target=engine.quarantine, args=(AGENT, "second"),
                              name="second", daemon=True)
        t2.start()
        assert second_numbered.wait(_WAIT)
        second = engine.hold_changed_seq(AGENT)
        release_first.set()
        t.join(_WAIT)
        t2.join(_WAIT)
    finally:
        release_first.set()
        sup.__dict__.pop("_next_containment_seq", None)
    assert not t.is_alive() and not t2.is_alive()
    assert second > seqs[0]
    assert engine.hold_changed_seq(AGENT) == second      # the later incident stays


def test_repeat_escalation_to_same_contained_state_is_an_incident(env, keys, clock):
    """Direct Supervisor API: a second QUARANTINED request on a QUARANTINED
    agent is a recorded incident (new time, number and audit record)."""
    sup, _, manager = env
    sup.escalate_agent(AGENT, AgentState.QUARANTINED, "incident 1")
    first = sup.get_agent(AGENT)
    token = sign(keys, clock.ms(+1))
    clock.tick()
    sup.escalate_agent(AGENT, AgentState.QUARANTINED, "incident 2")
    second = sup.get_agent(AGENT)
    assert second.containment_seq > first.containment_seq
    assert second.state_changed_at == clock.now > first.state_changed_at
    repeat = records(sup, EventType.AGENT_STATE_CHANGED)[-1]["data"]
    assert repeat["repeat_containment"] is True
    assert (repeat["from"], repeat["to"]) == ("quarantined", "quarantined")
    denied(manager, token)


def test_repeat_escalation_of_uncontained_state_is_not_an_incident(env, clock):
    sup, _, _ = env
    sup.escalate_agent(AGENT, AgentState.MONITORED, "watch")
    before = (sup._current_containment_seq(), len(sup.audit.records()))
    sup.escalate_agent(AGENT, AgentState.MONITORED, "watch again")
    assert (sup._current_containment_seq(), len(sup.audit.records())) == before


def test_harmless_operations_after_recovery_are_not_incidents(env, keys, clock):
    """No over-counting: after a successful recovery, ordinary allowed
    operations take no sequence number and record no containment."""
    sup, engine, manager = env
    icp = Interceptor(sup, containment=engine)
    engine.quarantine(AGENT, "incident")
    assert manager.recover(AGENT, sign(keys, clock.ms(+1))).to_state == "monitored"
    seq = sup._current_containment_seq()
    applied = len(records(sup, EventType.CONTAINMENT_APPLIED))
    for _ in range(20):
        assert benign(icp).allowed
    assert sup._current_containment_seq() == seq
    assert len(records(sup, EventType.CONTAINMENT_APPLIED)) == applied
    assert sup.get_agent(AGENT).state is AgentState.MONITORED


def test_blocked_operations_of_a_contained_agent_are_not_incidents(env, clock):
    """Being denied BECAUSE of containment does not create new incidents
    (otherwise a contained agent could make every token stale by retrying)."""
    sup, engine, _ = env
    icp = Interceptor(sup, containment=engine)
    engine.quarantine(AGENT, "incident")
    seq = sup._current_containment_seq()
    for _ in range(20):
        assert benign(icp).blocked
    assert sup._current_containment_seq() == seq


# ---------------------------------------------- inconsistent metadata ---
def test_hold_without_sequence_number_is_kept_and_refused(env, keys, clock):
    """Fail closed: a hold whose number is missing is treated as newer."""
    sup, engine, manager = env
    engine.quarantine(AGENT, "incident")
    del engine._hold_seqs[AGENT]
    denied(manager, sign(keys, clock.ms(+1)))
    assert engine.hold(AGENT) is ContainmentLevel.QUARANTINE


def test_hold_without_time_is_kept_and_refused(env, keys, clock):
    _, engine, manager = env
    engine.quarantine(AGENT, "incident")
    del engine._hold_times[AGENT]
    denied(manager, sign(keys, clock.ms(+1)))
    assert engine.hold(AGENT) is ContainmentLevel.QUARANTINE


def test_contained_state_without_sequence_number_refused(env, keys, clock):
    sup, _, manager = env
    sup.escalate_agent(AGENT, AgentState.LOCKED, "incident")
    sup._agents[AGENT].containment_seq = 0                 # inconsistent record
    denied(manager, sign(keys, clock.ms(+1)))
    assert sup.get_agent(AGENT).state is AgentState.LOCKED


# ============================================================================
# Stage 2: restart, reconstruction and audit replay
# ============================================================================

def _start(cfg, path, keys, register=(AGENT,)):
    sup = Supervisor(cfg, audit=AuditLogger(path))
    sup.start()
    for agent in register:
        sup.register_agent(agent)
    return sup, ContainmentEngine(sup), RecoveryManager(sup, public_key=keys[1])


def test_stop_start_same_object_keeps_counter_and_incidents(env, keys, clock):
    """stop()/start() on the SAME Supervisor: the counter is not reset, agent
    records and holds are kept, and ordering still refuses newer incidents."""
    sup, engine, manager = env
    engine.quarantine(AGENT, "incident 1")
    token = sign(keys, clock.ms(+1))
    seq = sup._current_containment_seq()
    sup.stop()
    sup.start()
    assert sup._current_containment_seq() == seq
    assert sup.get_agent(AGENT).state is AgentState.QUARANTINED
    assert engine.hold(AGENT) is ContainmentLevel.QUARANTINE
    clock.tick()
    engine.quarantine(AGENT, "incident 2 after restart")
    assert engine.hold_changed_seq(AGENT) > seq
    denied(manager, token)


def test_recovery_refused_while_stopped(env, keys, clock):
    sup, engine, manager = env
    engine.quarantine(AGENT, "incident")
    sup.stop()
    denied(manager, sign(keys, clock.ms(+1)), code="supervisor_not_running")
    sup.start()


@pytest.mark.parametrize("first,again,expected", [
    ("quarantine", "quarantine", AgentState.QUARANTINED),
    ("emergency", "quarantine", AgentState.LOCKED),
])
def test_new_supervisor_restores_latest_incident_time(shipped_config, tmp_path, keys,
                                                      clock, first, again, expected):
    """A NEW Supervisor object on the same audit log (a process restart): the
    restored state keeps the LATEST incident's time. Before the fix it kept
    incident 1's time, so a token signed between the incidents released the
    agent after a restart."""
    path = tmp_path / "audit.jsonl"
    sup, engine, _ = _start(shipped_config, path, keys)
    getattr(engine, first)(AGENT, "incident 1")
    token = sign(keys, clock.ms(+1))                 # covers incident 1 only
    incident_2 = clock.tick(3)
    getattr(engine, again)(AGENT, "incident 2")
    sup.stop()

    clock.tick(10)
    sup2, _, manager2 = _start(shipped_config, path, keys)
    record = sup2.get_agent(AGENT)
    assert record.state is expected
    assert record.state_changed_at == incident_2
    assert record.containment_seq >= 1              # a fresh number in this process
    denied(manager2, token)
    assert manager2.recover(AGENT, sign(keys, clock.ms(+1))).to_state == "monitored"
    sup2.stop()


def test_new_supervisor_counter_restarts_but_restored_agent_is_ordered(
        shipped_config, tmp_path, keys, clock):
    path = tmp_path / "audit.jsonl"
    sup, engine, _ = _start(shipped_config, path, keys)
    for _ in range(5):
        engine.quarantine(AGENT, "incident")
    assert sup._current_containment_seq() >= 5
    sup.stop()
    sup2 = Supervisor(shipped_config, audit=AuditLogger(path))
    sup2.start()
    assert sup2._current_containment_seq() == 0      # in memory, per object
    restored = sup2.register_agent(AGENT)
    assert restored.containment_seq == 1             # numbered at registration
    sup2.stop()


def test_restart_with_multiple_agents_and_incidents(shipped_config, tmp_path, keys,
                                                    clock):
    path = tmp_path / "audit.jsonl"
    sup, engine, _ = _start(shipped_config, path, keys, register=(AGENT, OTHER))
    engine.quarantine(AGENT, "a1 incident 1")
    engine.emergency(OTHER, "a2 incident 1")
    tok_a1 = sign(keys, clock.ms(+1), AGENT)
    tok_a2 = sign(keys, clock.ms(+1), OTHER)
    t2 = clock.tick(2)
    engine.quarantine(AGENT, "a1 incident 2")        # same level
    sup.stop()

    clock.tick(5)
    sup2, _, manager2 = _start(shipped_config, path, keys, register=(AGENT, OTHER))
    assert sup2.get_agent(AGENT).state is AgentState.QUARANTINED
    assert sup2.get_agent(AGENT).state_changed_at == t2
    assert sup2.get_agent(OTHER).state is AgentState.LOCKED
    denied(manager2, tok_a1, agent=AGENT)            # newer incident after signing
    assert manager2.recover(OTHER, tok_a2).to_state == "monitored"   # a2: covered
    denied(manager2, tok_a2, code="replayed", agent=OTHER)           # single use
    sup2.stop()


def test_restart_replays_used_token_as_replayed(shipped_config, tmp_path, keys, clock):
    path = tmp_path / "audit.jsonl"
    sup, engine, manager = _start(shipped_config, path, keys)
    engine.quarantine(AGENT, "incident 1")
    token = sign(keys, clock.ms(+1))
    assert manager.recover(AGENT, token).to_state == "monitored"
    clock.tick()
    engine.quarantine(AGENT, "incident 2")
    sup.stop()
    sup2, _, manager2 = _start(shipped_config, path, keys)
    denied(manager2, token, code="replayed")
    sup2.stop()


def test_unknown_incident_time_after_restart_fails_closed(shipped_config, tmp_path,
                                                          keys, clock, monkeypatch):
    """If the audit log does not establish when the agent was last contained,
    the restored state takes the registration time: every token signed before
    the restart is stale (fail closed)."""
    path = tmp_path / "audit.jsonl"
    sup, engine, _ = _start(shipped_config, path, keys)
    engine.quarantine(AGENT, "incident")
    token = sign(keys, clock.ms(+1))                 # valid before the restart
    sup.stop()
    monkeypatch.setattr("sentinel.core.replay.AgentHistory.restore_time",
                        lambda self: None)
    clock.tick(10)
    sup2, _, manager2 = _start(shipped_config, path, keys)
    assert sup2.get_agent(AGENT).state is AgentState.QUARANTINED
    # The record's registration time (later than the token): not the incident's.
    assert sup2.get_agent(AGENT).state_changed_at.timestamp() > clock.ms(+1)
    denied(manager2, token)
    sup2.stop()


def _rec(event_type, ts, **data):
    return {"agent_id": AGENT, "event_type": event_type, "timestamp": ts, "data": data}


def test_replay_latest_incident_and_unreadable_times():
    t0, t1, t2 = (f"2026-01-01T00:00:0{i}+00:00" for i in range(3))
    recs = [_rec("agent.state_changed", t0, to="quarantined", reason="x"),
            _rec("containment.applied", t1, level="quarantine", incident_at=t1),
            _rec("containment.applied", t2, level="quarantine", incident_at="garbage")]
    hist = replay_agents(recs)[AGENT]
    assert hist.state is AgentState.QUARANTINED
    assert hist.restore_time() == datetime.fromisoformat(t2)   # falls back to record time
    assert hist.incidents == 2
    bad = recs + [_rec("containment.applied", "not-a-time", level="quarantine")]
    assert replay_agents(bad)[AGENT].restore_time() is None     # unknown -> fail closed
    naive = recs + [_rec("containment.applied", "2026-01-01T00:00:09",
                         level="quarantine")]
    assert replay_agents(naive)[AGENT].restore_time() is None


def test_replay_fallback_record_with_unreadable_state_restores_locked():
    recs = [_rec("containment.fallback_hold", "2026-01-01T00:00:00+00:00",
                 state="???", incident_at="2026-01-01T00:00:00+00:00")]
    assert replay_agents(recs)[AGENT].state is AgentState.LOCKED


# ============================================================================
# Stage 3: interceptor fallback holds
# ============================================================================

@pytest.fixture
def icp_env(env):
    sup, engine, manager = env
    return sup, engine, Interceptor(sup, containment=engine), manager


@pytest.mark.parametrize("after_hold", [False, True],
                         ids=["engine_fails_before_hold", "engine_fails_during_apply"])
def test_fallback_hold_denies_and_is_recorded(icp_env, clock, after_hold):
    sup, engine, icp, _ = icp_env
    force_fallback(icp, engine, after_hold=after_hold)
    hold = sup._fallback_hold(AGENT)
    assert hold is not None and hold[0] is AgentState.LOCKED
    assert hold[1] == clock.now and hold[2] == sup._current_containment_seq()
    rec = records(sup, EventType.CONTAINMENT_FALLBACK)[-1]
    assert rec["data"]["state"] == "locked"
    assert rec["data"]["incident_at"] == clock.now.isoformat()
    assert benign(icp).blocked
    assert benign(icp).agent_state == "locked"


def test_fallback_hold_seen_by_every_interceptor(icp_env, clock):
    """Before the fix each Interceptor had its own private fallback dict."""
    sup, engine, icp, _ = icp_env
    other = Interceptor(sup, containment=engine)
    force_fallback(icp, engine)
    assert benign(other).blocked
    assert benign(Interceptor(sup, containment=engine)).blocked   # reconstructed


def test_fallback_hold_created_before_signing_is_released(icp_env, keys, clock):
    sup, engine, icp, manager = icp_env
    force_fallback(icp, engine)
    clock.tick()
    result = manager.recover(AGENT, sign(keys, clock.ms(+1)))
    assert result.to_state == "active"              # the state itself never changed
    assert sup._fallback_hold(AGENT) is None
    assert benign(icp).allowed


def test_fallback_hold_created_after_signing_makes_token_stale(icp_env, keys, clock):
    sup, engine, icp, manager = icp_env
    engine.quarantine(AGENT, "incident 1")
    token = sign(keys, clock.ms(+1))
    clock.tick()
    force_fallback(icp, engine, ContainmentLevel.QUARANTINE)    # same level, new incident
    denied(manager, token)
    assert sup._fallback_hold(AGENT) is not None
    assert benign(icp).blocked


@pytest.mark.parametrize("hook", ["_nonces_in_audit", "_validate_security_configuration"])
def test_fallback_hold_created_after_recovery_starts_refused(icp_env, keys, clock,
                                                             monkeypatch, hook):
    sup, engine, icp, manager = icp_env
    engine.quarantine(AGENT, "incident 1")
    token = sign(keys, clock.ms(+25_000))                       # covers every time
    real = getattr(manager, hook)

    def fallback_mid_recovery(*a, **k):
        force_fallback(icp, engine)
        return real(*a, **k)

    monkeypatch.setattr(manager, hook, fallback_mid_recovery)
    if hook == "_nonces_in_audit":
        denied(manager, token)
    else:   # after the pre-release check: older state released, fallback KEPT
        result = manager.recover(AGENT, token)
        assert result.to_state == "locked"
        assert any("newer containment" in n for n in result.notes)
    assert sup._fallback_hold(AGENT) is not None
    assert benign(icp).blocked


def test_fallback_hold_only_agent_refused_when_newer(icp_env, keys, clock, monkeypatch):
    """The agent's state and engine hold were never set (engine down): the
    fallback hold alone is checked like any other containment."""
    sup, engine, icp, manager = icp_env
    token = sign(keys, clock.ms(+25_000))
    real = manager._nonces_in_audit

    def fallback_mid_recovery(*a, **k):
        force_fallback(icp, engine)
        return real(*a, **k)

    force_fallback(icp, engine)                                  # incident 1 (covered)
    assert sup.get_agent(AGENT).state is AgentState.ACTIVE
    assert engine.hold(AGENT) is None
    monkeypatch.setattr(manager, "_nonces_in_audit", fallback_mid_recovery)
    denied(manager, token)
    assert sup._fallback_hold(AGENT) is not None


def test_fallback_hold_only_agent_can_be_recovered(icp_env, keys, clock):
    sup, engine, icp, manager = icp_env
    force_fallback(icp, engine)
    result = manager.recover(AGENT, sign(keys, clock.ms(+1)))
    assert result.to_state == "active"                          # state was never changed
    assert any("only the containment hold" in n for n in result.notes)
    assert sup._fallback_hold(AGENT) is None


def test_fallback_hold_created_immediately_before_final_release_is_kept(
        icp_env, keys, clock, monkeypatch):
    """The fallback lands after the state release, just before the holds are
    lifted. Before the fix any completed recovery cleared it."""
    sup, engine, icp, manager = icp_env
    engine.quarantine(AGENT, "incident 1")
    token = sign(keys, clock.ms(+25_000))
    real_release = sup._release_agent

    def release_then_fallback(*a, **k):
        record = real_release(*a, **k)
        force_fallback(icp, engine)
        return record

    monkeypatch.setattr(sup, "_release_agent", release_then_fallback)
    result = manager.recover(AGENT, token)
    assert result.to_state == "locked"
    assert any("newer containment" in n for n in result.notes)
    assert sup._fallback_hold(AGENT) is not None
    assert benign(icp).blocked
    completed = records(sup, EventType.RECOVERY_COMPLETED)[-1]["data"]
    assert completed["to_state"] == "locked"          # the audit tells the truth


@pytest.mark.parametrize("point", ["before_precheck", "after_state_release"])
def test_concurrent_fallback_hold_and_recovery(icp_env, keys, clock, monkeypatch, point):
    """A real second thread trips the fallback path at an exact point inside
    recover() (events, no sleeps)."""
    sup, engine, icp, manager = icp_env
    engine.quarantine(AGENT, "incident 1")
    token = sign(keys, clock.ms(+25_000))
    go, done = threading.Event(), threading.Event()
    errors: list[BaseException] = []

    def other_thread():
        try:
            if not go.wait(_WAIT):
                raise TimeoutError("never released")
            sup._set_fallback_hold(AGENT, AgentState.LOCKED, {"reason": "concurrent"})
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)
        finally:
            done.set()

    thread = threading.Thread(target=other_thread, daemon=True)
    thread.start()

    def run_other():
        go.set()
        assert done.wait(_WAIT)

    if point == "after_state_release":
        real_release = sup._release_agent

        def wrapper(*a, **k):
            record = real_release(*a, **k)
            run_other()
            return record

        monkeypatch.setattr(sup, "_release_agent", wrapper)
    else:
        real = manager._nonces_in_audit

        def wrapper(*a, **k):
            run_other()
            return real(*a, **k)

        monkeypatch.setattr(manager, "_nonces_in_audit", wrapper)
    try:
        if point == "after_state_release":
            assert manager.recover(AGENT, token).to_state == "locked"
        else:
            denied(manager, token)
    finally:
        go.set()
        thread.join(_WAIT)
    assert not thread.is_alive() and errors == []
    assert sup._fallback_hold(AGENT) is not None
    assert benign(icp).blocked


@pytest.mark.parametrize("bad", [(AgentState.LOCKED, None, 5),
                                 (AgentState.LOCKED, "set-below", None),
                                 (AgentState.LOCKED, "set-below", 0)])
def test_fallback_hold_with_inconsistent_metadata_is_kept(icp_env, keys, clock, bad):
    sup, _, icp, manager = icp_env
    state, when, seq = bad
    sup._fallback_holds[AGENT] = (state, clock.now if when else None, seq)
    denied(manager, sign(keys, clock.ms(+1)))
    assert sup._fallback_hold(AGENT) is not None
    assert benign(icp).blocked


def test_fallback_hold_release_requires_capability(icp_env, clock):
    from sentinel.exceptions import UnauthorizedRecoveryError
    sup, engine, icp, _ = icp_env
    force_fallback(icp, engine)
    with pytest.raises(UnauthorizedRecoveryError):
        sup._release_fallback_hold(object(), AGENT)
    with pytest.raises(UnauthorizedRecoveryError):
        sup._release_fallback_hold(None, AGENT)
    assert sup._fallback_hold(AGENT) is not None


def test_fallback_hold_survives_unrelated_recovery_event(icp_env, keys, clock):
    """A RECOVERY_COMPLETED for ANOTHER agent, or a completed recovery that did
    not cover the hold, never clears it (the old interceptor handler did)."""
    sup, engine, icp, manager = icp_env
    sup.register_agent(OTHER)
    engine.quarantine(OTHER, "other incident")
    force_fallback(icp, engine)
    assert manager.recover(OTHER, sign(keys, clock.ms(+1), OTHER)).to_state == "monitored"
    assert sup._fallback_hold(AGENT) is not None
    assert benign(icp).blocked


# ============================================================================
# Stage 4: fallback hold persistence and lifecycle
# ============================================================================

def test_fallback_hold_survives_process_restart(shipped_config, tmp_path, keys, clock):
    """A NEW Supervisor on the same audit log restores the fallback hold as a
    contained state (with its incident time), which only an authorized
    recovery that covers it can release."""
    path = tmp_path / "audit.jsonl"
    sup, engine, _ = _start(shipped_config, path, keys)
    icp = Interceptor(sup, containment=engine)
    engine.quarantine(AGENT, "incident 1")
    token = sign(keys, clock.ms(+1))                 # covers incident 1 only
    fallback_at = clock.tick(2)
    force_fallback(icp, engine)                      # engine down: EMERGENCY via fallback
    sup.stop()

    clock.tick(10)
    sup2, engine2, manager2 = _start(shipped_config, path, keys)
    icp2 = Interceptor(sup2, containment=engine2)
    record = sup2.get_agent(AGENT)
    assert record.state is AgentState.LOCKED
    assert record.state_changed_at == fallback_at
    assert benign(icp2).blocked
    denied(manager2, token)
    assert manager2.recover(AGENT, sign(keys, clock.ms(+1))).to_state == "monitored"
    assert benign(icp2).allowed
    sup2.stop()


def test_fallback_hold_kept_by_recovery_is_restored_after_restart(
        shipped_config, tmp_path, keys, clock, monkeypatch):
    path = tmp_path / "audit.jsonl"
    sup, engine, manager = _start(shipped_config, path, keys)
    icp = Interceptor(sup, containment=engine)
    engine.quarantine(AGENT, "incident 1")
    token = sign(keys, clock.ms(+25_000))
    real_release = sup._release_agent

    def release_then_fallback(*a, **k):
        record = real_release(*a, **k)
        force_fallback(icp, engine)
        return record

    monkeypatch.setattr(sup, "_release_agent", release_then_fallback)
    assert manager.recover(AGENT, token).to_state == "locked"
    monkeypatch.undo()
    sup.stop()
    sup2, _, _ = _start(shipped_config, path, keys)
    assert sup2.get_agent(AGENT).state is AgentState.LOCKED
    sup2.stop()


def test_fallback_hold_stays_in_memory_if_it_cannot_be_audited(icp_env, clock,
                                                               monkeypatch):
    """The in-memory hold is set FIRST: an audit failure cannot release the
    agent. (It is then not restored after a restart: documented.)"""
    sup, engine, icp, _ = icp_env
    real = sup._record_internal

    def refuse_fallback_record(event_type, *a, **k):
        if event_type is EventType.CONTAINMENT_FALLBACK:
            raise OSError("disk full")
        return real(event_type, *a, **k)

    monkeypatch.setattr(sup, "_record_internal", refuse_fallback_record)
    assert sup._set_fallback_hold(AGENT, AgentState.LOCKED) is False
    monkeypatch.undo()
    assert sup._fallback_hold(AGENT) is not None
    assert benign(icp).blocked


def test_facade_agent_state_reports_fallback_hold(keys):
    """``Sentinel.agent_state`` is "the state being enforced": it includes a
    fallback hold (before the fix it showed only the state and engine hold)."""
    from sentinel.api import Sentinel
    from tests.conftest import CONFIG_DIR
    with Sentinel(CONFIG_DIR / "settings.yaml", CONFIG_DIR / "policies.yaml",
                  audit=AuditLogger(None), recovery_public_key=keys[1]) as sen:
        assert sen.agent_state(AGENT) is AgentState.ACTIVE
        sen.supervisor._set_fallback_hold(AGENT, AgentState.QUARANTINED)
        assert sen.agent_state(AGENT) is AgentState.QUARANTINED


def test_every_fallback_request_is_a_new_incident(icp_env, clock):
    sup, engine, icp, _ = icp_env
    force_fallback(icp, engine)
    first = sup._fallback_hold(AGENT)
    clock.tick()
    force_fallback(icp, engine, ContainmentLevel.QUARANTINE)     # lower level
    second = sup._fallback_hold(AGENT)
    assert second[0] is AgentState.LOCKED                         # never lowered
    assert second[2] > first[2] and second[1] > first[1]


# ============================================================================
# Stress test (NOT deterministic)
# ============================================================================

def test_STRESS_racing_same_level_recontainment_never_releases(shipped_config, keys,
                                                               clock):
    """STRESS, not a deterministic regression test: the thread interleaving
    varies between runs. 40 times, a same-level quarantine races recover()
    with a token that covers every time; whatever the order, the agent must
    end contained or the recovery must have completed before the incident
    (then the incident contains it again). It never ends released."""
    for i in range(40):
        sup = Supervisor(shipped_config, audit=AuditLogger(None))
        sup.start()
        sup.register_agent(AGENT)
        engine = ContainmentEngine(sup)
        manager = RecoveryManager(sup, public_key=keys[1])
        engine.quarantine(AGENT, "incident 1")
        token = sign(keys, clock.ms(+25_000))
        barrier = threading.Barrier(2)

        def racer():
            barrier.wait()
            engine.quarantine(AGENT, "racing incident")

        t = threading.Thread(target=racer)
        t.start()
        barrier.wait()
        try:
            manager.recover(AGENT, token)
        except RecoveryDeniedError as exc:
            assert exc.code == "recovery.stale_authorization", exc
        t.join(_WAIT)
        final = engine.effective_state(AGENT, sup.get_agent(AGENT).state)
        assert final is AgentState.QUARANTINED, f"iteration {i}: {final}"
        sup.stop()
