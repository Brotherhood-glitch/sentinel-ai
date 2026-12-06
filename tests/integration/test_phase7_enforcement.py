"""Phase 7: every enforcement path honours containment HOLDS, and a restart
never undoes a containment incident recorded during a recovery.

H1 - recovery/replay ordering. ``recover()`` computes the state it reports
(``to_state``) and records it in ``recovery.completed``. An incident whose
in-memory effect came AFTER that computation must be recorded AFTER that
record, or replaying the log at the next start lets the older
``recovery.completed`` overwrite it. These tests force exactly that order:
recovery has computed ``to_state``; a newer containment (an emergency, an
engine hold whose state change failed, a fallback hold) takes effect in
memory; ``recovery.completed`` is written; Sentinel restarts.

H2 - consistent enforcement. A hold can be in force while the agent's
recorded state is not contained (the engine's state change failed, the
engine itself raised, or a recovery released the older state and kept a
newer hold). Starting a supervised process and deregistering the agent must
then be refused, like tool calls; and a process start racing an EMERGENCY is
either refused or terminated with the agent's other processes.

Every test here is DETERMINISTIC: the host clock is frozen (a controlled
clock), and where a second thread is used, the main thread waits on an event
that fires when that thread either finished or is blocked waiting for a lock
the main thread holds - never on a sleep. The same tests decide the order the
same way with or without the fix, so they fail on the previous implementation.
"""

from __future__ import annotations

import copy
import subprocess
import sys
import threading
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from sentinel.audit.logger import AuditLogger
from sentinel.containment import ContainmentEngine, ContainmentLevel
from sentinel.containment.policy import ContainmentVerdict
from sentinel.core.config import DEFAULT_POLICIES, SentinelConfig, parse_policies, parse_settings
from sentinel.core.models import AgentState, EventType
from sentinel.core.supervisor import Supervisor
from sentinel.exceptions import InvalidStateTransitionError, ProcessSpawnError
from sentinel.interceptor import Interceptor
from sentinel.recovery import RecoveryManager, create_recovery_token, generate_recovery_keypair

AGENT = "example-assistant"        # declared in the shipped policy
HOST_CLOCK_MODULES = ("sentinel.core.supervisor", "sentinel.containment.engine",
                      "sentinel.recovery.manager", "sentinel.audit.logger")
TICK = timedelta(microseconds=15_625)
QUICK = [sys.executable, "-c", "pass"]
SLEEPER = [sys.executable, "-c", "import time; time.sleep(60)"]
_WAIT = 10                         # seconds; a safety net, never the synchronization


# --------------------------------------------------------------- helpers ---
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
        return self.now.timestamp() + offset_ms / 1000


class WatchedLock:
    """Wraps a (re-entrant or plain) lock. Sets ``progress`` when ``worker``
    starts waiting for it while ANOTHER thread holds it: the exact moment the
    worker is blocked by the lock (no polling, no sleeps)."""

    def __init__(self, inner, progress: threading.Event) -> None:
        self._inner = inner
        self._owner: threading.Thread | None = None
        self._depth = 0
        self.progress = progress
        self.worker: threading.Thread | None = None

    def acquire(self, blocking: bool = True, timeout: float = -1) -> bool:
        me = threading.current_thread()
        if me is self.worker and self._owner not in (None, me):
            self.progress.set()
        got = self._inner.acquire(blocking, timeout)
        if got:
            self._owner = me
            self._depth += 1
        return got

    def release(self) -> None:
        self._depth -= 1
        if self._depth == 0:
            self._owner = None
        self._inner.release()

    def __enter__(self) -> "WatchedLock":
        self.acquire()
        return self

    def __exit__(self, *exc) -> None:
        self.release()


class Worker:
    """Runs ``action`` in a thread; ``progress`` fires when it finishes OR is
    blocked on the watched lock - whichever the implementation leads to."""

    def __init__(self, action, lock: WatchedLock) -> None:
        self.result = None
        self.errors: list[BaseException] = []
        self._action = action
        self.thread = threading.Thread(target=self._run, name="incident-worker")
        lock.worker = self.thread
        self.progress = lock.progress

    def _run(self) -> None:
        try:
            self.result = self._action()
        except BaseException as exc:  # noqa: BLE001 - reported by finish()
            self.errors.append(exc)
        finally:
            self.progress.set()

    def start_and_wait(self) -> None:
        self.thread.start()
        assert self.progress.wait(_WAIT), "worker neither finished nor blocked"

    def finish(self):
        self.thread.join(_WAIT)
        assert not self.thread.is_alive(), "worker did not finish"
        assert not self.errors, self.errors
        return self.result


@pytest.fixture(scope="module")
def keys():
    return generate_recovery_keypair()


@pytest.fixture
def clock(monkeypatch):
    t = (datetime.now(timezone.utc) - timedelta(seconds=5)).replace(microsecond=123_500)
    return HostClock(monkeypatch, t)


def sign(keys, at: float) -> str:
    return create_recovery_token(keys[0], AGENT, operator="oncall-operator",
                                 reason="incident reviewed", now=at)


def benign(icp):
    return icp.inspect_tool_call(AGENT, "search_knowledge_base", {"query": "refund policy"})


def _start(config, log, keys) -> SimpleNamespace:
    sup = Supervisor(config, audit=AuditLogger(log))
    sup.start()
    sup.register_agent(AGENT)
    engine = ContainmentEngine(sup)
    return SimpleNamespace(config=config, log=log, sup=sup, engine=engine,
                           manager=RecoveryManager(sup, public_key=keys[1]),
                           icp=Interceptor(sup, containment=engine))


@pytest.fixture
def world(shipped_config, tmp_path, keys, clock):
    """A Sentinel with an audit log FILE, so a real restart can replay it."""
    worlds = [_start(shipped_config, tmp_path / "audit.jsonl", keys)]
    yield worlds
    for w in worlds:
        for p in w.engine.processes.processes(AGENT):
            if p.popen.poll() is None:
                p.popen.kill()
                p.popen.wait(timeout=10)
        if w.sup.running:
            w.sup.stop()


def restart(worlds, keys) -> SimpleNamespace:
    """Stop Sentinel and start a NEW one on the same audit log file."""
    old = worlds[-1]
    old.sup.stop()
    new = _start(old.config, old.log, keys)
    worlds.append(new)
    return new


# ============================== H1: recovery / replay ordering ==========
def _incident_during_completion_record(w, action, *, in_memory):
    """Run ``action`` in a worker exactly when ``recover()`` is about to record
    ``recovery.completed`` - after it computed ``to_state``. The main thread
    continues once the incident has taken effect in memory and the worker
    has either finished (it was not held back) or is blocked by the
    supervisor lock (its record must then come after)."""
    progress = threading.Event()
    w.sup._lock = WatchedLock(w.sup._lock, progress)
    worker = Worker(action, w.sup._lock)
    real_record = w.sup._record_internal

    def record(event_type, *args, **kwargs):
        if event_type is EventType.RECOVERY_COMPLETED and not worker.thread.ident:
            worker.start_and_wait()
            assert in_memory(), "the newer incident has not taken effect in memory"
        return real_record(event_type, *args, **kwargs)

    w.sup._record_internal = record
    return worker


def _fail_state_change_in(w, worker):
    """The worker's state change fails (so the engine keeps a hold only)."""
    real = w.sup.escalate_agent

    def escalate(*args, **kwargs):
        if threading.current_thread() is worker.thread:
            raise RuntimeError("injected: state change failed")
        return real(*args, **kwargs)

    w.sup.escalate_agent = escalate


H1_CASES = {
    # kind: (expected state after restart, expected RECORDED state in memory)
    "emergency": (AgentState.LOCKED, AgentState.LOCKED),
    "engine_hold_only": (AgentState.QUARANTINED, AgentState.MONITORED),
    "fallback_hold": (AgentState.LOCKED, AgentState.MONITORED),
}


@pytest.mark.parametrize("kind", sorted(H1_CASES))
def test_newer_incident_during_completion_record_survives_restart(world, keys, clock, kind):
    """recover() computed to_state=monitored; then a newer containment took
    effect; then recovery.completed was written; then Sentinel restarted.
    The restarted agent must be contained and its operations denied."""
    w = world[0]
    w.engine.quarantine(AGENT, "first incident")
    token = sign(keys, clock.ms(+1))

    if kind == "emergency":
        action = lambda: w.engine.emergency(AGENT, "newer incident")  # noqa: E731
        in_memory = lambda: w.engine.hold(AGENT) is ContainmentLevel.EMERGENCY  # noqa: E731
    elif kind == "engine_hold_only":
        action = lambda: w.engine.quarantine(AGENT, "newer incident")  # noqa: E731
        in_memory = lambda: w.engine.hold(AGENT) is ContainmentLevel.QUARANTINE  # noqa: E731
    else:
        # The memory half of an interceptor fallback hold (the engine raised).
        action = lambda: w.sup._set_fallback_hold(  # noqa: E731
            AGENT, AgentState.LOCKED, {"reason": "containment engine failed",
                                       "trigger": "automatic"})
        in_memory = lambda: w.sup._fallback_hold(AGENT) is not None  # noqa: E731
    worker = _incident_during_completion_record(w, action, in_memory=in_memory)
    if kind == "engine_hold_only":
        _fail_state_change_in(w, worker)

    result = w.manager.recover(AGENT, token)
    worker.finish()

    after_restart, recorded = H1_CASES[kind]
    assert result.to_state == "monitored"          # computed before the incident
    assert w.sup.get_agent(AGENT).state is recorded
    assert w.sup._effective_state(AGENT) is after_restart
    assert benign(w.icp).blocked
    kinds = [r["event_type"] for r in w.sup.audit.records()]
    last_completed = max(i for i, k in enumerate(kinds)
                         if k == EventType.RECOVERY_COMPLETED.value)
    newer = (EventType.CONTAINMENT_FALLBACK if kind == "fallback_hold"
             else EventType.CONTAINMENT_APPLIED).value
    assert kinds.index(newer, last_completed) > last_completed   # recorded AFTER

    w2 = restart(world, keys)
    assert w2.sup.get_agent(AGENT).state is after_restart
    assert benign(w2.icp).blocked
    with pytest.raises(ProcessSpawnError):
        w2.engine.processes.spawn(AGENT, QUICK)
    with pytest.raises(InvalidStateTransitionError):
        w2.sup.deregister_agent(AGENT)


def test_recovery_without_newer_incident_survives_restart_released(world, keys, clock):
    """No over-correction: a recovery with no newer incident stays released."""
    w = world[0]
    w.engine.quarantine(AGENT, "incident")
    assert w.manager.recover(AGENT, sign(keys, clock.ms(+1))).to_state == "monitored"
    assert benign(w.icp).allowed
    w2 = restart(world, keys)
    assert w2.sup.get_agent(AGENT).state is AgentState.MONITORED
    assert benign(w2.icp).allowed


def test_hold_kept_by_partial_release_survives_restart(world, keys, clock):
    """A same-level incident after the pre-release check: recovery releases
    the older state, keeps the newer hold and records it; a restart keeps it."""
    w = world[0]
    w.engine.quarantine(AGENT, "first incident")
    token = sign(keys, clock.ms(+1))
    real_release = w.sup._release_agent

    def release(*args, **kwargs):
        w.engine.quarantine(AGENT, "same-level incident during recovery")
        return real_release(*args, **kwargs)

    w.sup._release_agent = release
    result = w.manager.recover(AGENT, token)
    assert result.to_state == "quarantined"
    assert w.sup.get_agent(AGENT).state is AgentState.MONITORED
    w2 = restart(world, keys)
    assert w2.sup.get_agent(AGENT).state is AgentState.QUARANTINED
    assert benign(w2.icp).blocked


# ============================== H2: consistent enforcement ==============
def _hold_engine_only(w, keys, clock):
    real = w.sup.escalate_agent
    w.sup.escalate_agent = lambda *a, **k: (_ for _ in ()).throw(
        RuntimeError("injected: state change failed"))
    try:
        w.engine.emergency(AGENT, "incident; state change fails")
    finally:
        w.sup.escalate_agent = real
    assert w.engine.hold(AGENT) is ContainmentLevel.EMERGENCY


def _hold_fallback(w, keys, clock):
    w.engine.evaluate = lambda kind, risk: ContainmentVerdict(ContainmentLevel.EMERGENCY,
                                                              "injected verdict")
    w.engine.apply = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("engine down"))
    try:
        assert benign(w.icp).blocked              # triggers the fallback hold
    finally:
        del w.engine.evaluate, w.engine.apply
    assert w.sup._fallback_hold(AGENT)[0] is AgentState.LOCKED


def _hold_after_partial_release(w, keys, clock):
    w.engine.quarantine(AGENT, "first incident")
    token = sign(keys, clock.ms(+1))
    real_release = w.sup._release_agent

    def release(*args, **kwargs):
        w.engine.quarantine(AGENT, "same-level incident during recovery")
        return real_release(*args, **kwargs)

    w.sup._release_agent = release
    try:
        assert w.manager.recover(AGENT, token).to_state == "quarantined"
    finally:
        w.sup._release_agent = real_release
    assert w.engine.hold(AGENT) is ContainmentLevel.QUARANTINE


HOLDS = {"engine_hold_only": _hold_engine_only, "fallback_hold": _hold_fallback,
         "partial_release": _hold_after_partial_release}


@pytest.mark.parametrize("kind", sorted(HOLDS))
def test_held_agent_cannot_start_processes_or_be_deregistered(world, keys, clock, kind):
    w = world[0]
    HOLDS[kind](w, keys, clock)
    recorded = w.sup.get_agent(AGENT).state
    assert not recorded.is_contained               # only a hold contains it
    assert w.sup._effective_state(AGENT).is_contained
    assert benign(w.icp).blocked
    with pytest.raises(ProcessSpawnError, match="may not start processes"):
        w.engine.processes.spawn(AGENT, QUICK)
    assert w.engine.processes.processes(AGENT) == []
    with pytest.raises(InvalidStateTransitionError, match="cannot be deregistered"):
        w.sup.deregister_agent(AGENT)
    assert w.sup.get_agent(AGENT).agent_id == AGENT

    # A recovery that covers the hold lifts it; then both are allowed again.
    clock.tick()
    result = w.manager.recover(AGENT, sign(keys, clock.ms(+1)))
    assert not AgentState(result.to_state).is_contained
    assert benign(w.icp).allowed
    w.engine.processes.spawn(AGENT, QUICK).popen.wait(timeout=_WAIT)
    w.sup.deregister_agent(AGENT)


def test_uncontained_agent_can_start_processes_and_be_deregistered(world):
    """No over-correction."""
    w = world[0]
    w.engine.processes.spawn(AGENT, QUICK).popen.wait(timeout=_WAIT)
    w.sup.deregister_agent(AGENT)


def _termination_enabled_supervisor(raw_settings) -> Supervisor:
    raw = copy.deepcopy(raw_settings)
    raw["containment"].update(allow_process_termination=True,
                              process_termination_timeout_seconds=5)
    cfg = SentinelConfig(settings=parse_settings(raw),
                         policies=parse_policies(copy.deepcopy(DEFAULT_POLICIES)),
                         settings_source="<test>", policies_source="<test>",
                         settings_fingerprint="x", policies_fingerprint="y")
    sup = Supervisor(cfg, audit=AuditLogger(None))
    sup.start()
    sup.register_agent("a1")
    return sup


def test_process_start_racing_emergency_is_terminated(raw_settings, monkeypatch):
    """Time of check / time of use: spawn() has checked the agent (not
    contained) and is starting the process when an EMERGENCY begins. The
    emergency must terminate that process too - it may not miss it because
    the process was not registered yet when it listed the agent's processes."""
    sup = _termination_enabled_supervisor(raw_settings)
    engine = ContainmentEngine(sup)
    procs = engine.processes
    progress = threading.Event()
    procs._lock = WatchedLock(procs._lock, progress)
    worker = Worker(lambda: engine.emergency("a1", "incident during process start"),
                    procs._lock)
    real_popen = subprocess.Popen

    def popen(*args, **kwargs):
        if not worker.thread.ident:
            worker.start_and_wait()               # emergency has begun
        return real_popen(*args, **kwargs)

    monkeypatch.setattr(subprocess, "Popen", popen)
    proc = None
    try:
        proc = procs.spawn("a1", SLEEPER, name="worker")
        result = worker.finish()
        terminated = [a.status for a in result.actions if a.action.startswith("terminate")]
        assert terminated == ["done"], result.actions
        assert proc.popen.poll() is not None
        with pytest.raises(ProcessSpawnError):
            procs.spawn("a1", QUICK)
    finally:
        if proc is not None and proc.popen.poll() is None:
            proc.popen.kill()
            proc.popen.wait(timeout=_WAIT)
        sup.stop()
