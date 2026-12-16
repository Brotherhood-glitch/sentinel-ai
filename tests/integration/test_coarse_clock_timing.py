"""Regression tests: test timing on a coarse host clock (CI, Windows, Python 3.10-3.12).

CI failed 1-2 recovery tests on Windows with Python 3.10, 3.11 and 3.12 only.
There the wall clock (``time.time()``, ``datetime.now()``) advances in
15.625 ms ticks. Tests waited a FIXED 2-10 ms (``time.sleep``) to put a token
after a containment, or a containment after a token, so both usually got the
same tick, and recovery was correctly refused as stale (or the newer
containment was covered). Python 3.10's sleep rounds up to a tick, which
mostly hid it; 3.11+ sleeps 2 ms; 3.13+ has a precise clock.

The fix is in the tests only: ``tests.conftest.wait_for_clock()`` waits until
the clock is SEEN to advance, and ``operator_token()`` signs with that
reading. Sentinel's recovery rules are unchanged; these tests also confirm
that a token signed in the containment's tick is still refused.

Every test here is DETERMINISTIC: a fake host whose time moves only when the
code sleeps, with all host clocks reporting whole 15.625 ms ticks.
"""

from __future__ import annotations

import time
from datetime import datetime, timezone

import pytest
from click.testing import CliRunner

from sentinel.cli import cli
from sentinel.containment import ContainmentEngine
from sentinel.core.models import AgentState
from sentinel.exceptions import RecoveryDeniedError
from sentinel.recovery import RecoveryManager, create_recovery_token, generate_recovery_keypair
from sentinel.recovery.tokens import load_public_key, verify_recovery_token
from tests.conftest import operator_token, wait_for_clock

AGENT = "a1"

#: The Windows system clock tick before Python 3.13.
TICK_NS = 15_625_000

#: Modules that read this host's clock for containment and recovery times.
HOST_CLOCK_MODULES = ("sentinel.core.supervisor", "sentinel.containment.engine",
                      "sentinel.recovery.manager")


class SteppingHostClock:
    """A fake host. Real time advances ONLY through ``time.sleep()``;
    ``time.time()``, ``time.monotonic()`` and Sentinel's ``utc_now()`` report
    it rounded down to a 15.625 ms tick.

    ``start_tick`` picks the tick the test starts in, 0.4 ms after its start:
    tick 0 starts on a whole millisecond, tick 1 (at .015625 s) does not.
    The wall clock can be frozen (``freeze_wall()``) to test the timeout.
    """

    def __init__(self, monkeypatch: pytest.MonkeyPatch, start_tick: int = 1) -> None:
        whole_second_ns = (int(time.time()) - 1) * 1_000_000_000   # near now: tokens stay valid
        self.real_ns = whole_second_ns + start_tick * TICK_NS + 400_000
        self.frozen_wall_ns: int | None = None
        self.sleeps = 0
        monkeypatch.setattr(time, "time", self.time)
        monkeypatch.setattr(time, "monotonic", self.monotonic)
        monkeypatch.setattr(time, "sleep", self.sleep)
        for module in HOST_CLOCK_MODULES:
            monkeypatch.setattr(f"{module}.utc_now", self.utc_now)

    def time_ns(self) -> int:
        if self.frozen_wall_ns is not None:
            return self.frozen_wall_ns
        return self.real_ns // TICK_NS * TICK_NS

    def time(self) -> float:
        return self.time_ns() / 1e9            # tick multiples are exact binary fractions

    def monotonic(self) -> float:
        return self.real_ns // TICK_NS * TICK_NS / 1e9

    def sleep(self, seconds: float) -> None:
        self.sleeps += 1
        self.real_ns += round(seconds * 1e9)

    def utc_now(self) -> datetime:
        return datetime.fromtimestamp(self.time(), timezone.utc)

    def freeze_wall(self) -> None:
        self.frozen_wall_ns = self.time_ns()


@pytest.fixture
def clock(monkeypatch):
    return SteppingHostClock(monkeypatch)


@pytest.fixture(params=[0, 1], ids=["tick-on-whole-ms", "tick-off-whole-ms"])
def coarse(monkeypatch, request):
    return SteppingHostClock(monkeypatch, start_tick=request.param)


@pytest.fixture(scope="module")
def keys():
    return generate_recovery_keypair()


@pytest.fixture
def env(coarse, supervisor, keys):
    supervisor.register_agent(AGENT)
    engine = ContainmentEngine(supervisor)
    manager = RecoveryManager(supervisor, public_key=keys[1], clock=coarse.time)
    return supervisor, engine, manager


def contained_us(sup) -> int:
    changed = sup.get_agent(AGENT).state_changed_at
    return round(changed.timestamp() * 1_000_000)


def denied_as_stale(manager, token) -> None:
    with pytest.raises(RecoveryDeniedError) as exc:
        manager.recover(AGENT, token)
    assert exc.value.code == "recovery.stale_authorization", str(exc.value)


# ======================================================== wait_for_clock ===
def test_a_fixed_short_sleep_does_not_move_a_coarse_clock(clock):
    """The root cause, reproduced: the old helpers slept 2 ms and assumed
    the next reading was later."""
    before = time.time()
    time.sleep(0.002)
    assert time.time() == before


def test_wait_for_clock_returns_a_reading_at_least_the_interval_later(clock):
    before = time.time()
    observed = wait_for_clock(0.002)
    assert observed > before
    assert observed - before >= 0.002
    assert observed == time.time()                        # a real reading, not computed
    assert observed - before == pytest.approx(TICK_NS / 1e9)   # the next tick
    assert clock.sleeps > 2                               # it polled past the 2 ms


def test_wait_for_clock_times_out_when_the_wall_clock_stops(clock):
    clock.freeze_wall()
    started = time.monotonic()
    with pytest.raises(AssertionError, match="did not advance"):
        wait_for_clock(0.002, timeout=0.05)
    assert time.monotonic() - started >= 0.05             # measured on the monotonic clock
    assert clock.sleeps <= 0.05 / 0.001 + TICK_NS / 1e6 + 1   # bounded: no endless loop


def test_wait_for_clock_times_out_when_the_wall_clock_steps_back(clock, monkeypatch):
    readings = []

    def stepped_back() -> float:
        now = clock.time()
        if readings:
            now = readings[0] - 1.0                       # clock set back by 1 s
        readings.append(now)
        return now

    monkeypatch.setattr(time, "time", stepped_back)
    with pytest.raises(AssertionError, match="did not advance"):
        wait_for_clock(0.002, timeout=0.05)


@pytest.mark.parametrize("seconds", [0, -0.002])
def test_wait_for_clock_rejects_a_non_positive_interval(clock, seconds):
    with pytest.raises(ValueError):
        wait_for_clock(seconds)


# ============================================== tokens on a coarse clock ===
def test_operator_token_is_issued_after_a_containment_in_the_same_tick(env, keys):
    sup, engine, _ = env
    engine.quarantine(AGENT, "x")
    token = operator_token(keys[0], AGENT)
    auth = verify_recovery_token(
        token, load_public_key(keys[1]), agent_id=AGENT, now=time.time(),
        max_age_seconds=sup.config.settings.recovery.max_authorization_age_seconds)
    assert auth.issued_at_ms * 1000 > contained_us(sup)


def test_recovery_with_an_operator_token_succeeds_on_a_coarse_clock(env, keys):
    """The CI failure mode of e.g. test_in_memory_config_recovery_notes_that_no_file_was_checked
    and test_token_signed_before_newer_emergency_cannot_release."""
    sup, engine, manager = env
    engine.quarantine(AGENT, "x")
    assert manager.recover(AGENT, operator_token(keys[0], AGENT)).to_state == "monitored"
    assert sup.get_agent(AGENT).state is AgentState.MONITORED


def test_containment_after_wait_for_clock_makes_the_token_stale(env, keys):
    """The mirror case (e.g. test_stale_token_stays_refused_on_every_retry):
    an emergency after the token must be newer than it, also on a coarse clock."""
    sup, engine, manager = env
    engine.quarantine(AGENT, "x")
    token = operator_token(keys[0], AGENT)
    wait_for_clock(0.002)
    engine.emergency(AGENT, "y")
    denied_as_stale(manager, token)
    assert sup.get_agent(AGENT).state is AgentState.LOCKED


def test_token_signed_in_the_containment_tick_is_still_refused(monkeypatch, supervisor, keys):
    """Unchanged security behaviour (fail closed): a token whose time is the
    containment's own tick, truncated to an earlier millisecond, is stale.
    This is what the old fixed-sleep helper produced."""
    clock = SteppingHostClock(monkeypatch, start_tick=1)     # tick not on a whole ms
    supervisor.register_agent(AGENT)
    engine = ContainmentEngine(supervisor)
    manager = RecoveryManager(supervisor, public_key=keys[1], clock=clock.time)
    engine.quarantine(AGENT, "x")
    time.sleep(0.002)                                     # the old helper
    signed_at = time.time()
    assert round(signed_at * 1_000_000) == contained_us(supervisor)   # same tick
    token = create_recovery_token(keys[0], AGENT, operator="oncall-operator",
                                  reason="incident reviewed", now=signed_at)
    denied_as_stale(manager, token)
    assert supervisor.get_agent(AGENT).state is AgentState.QUARANTINED


# ============================================ the CLI signing path ===
def cli_sign(tmp_path, private_key: str) -> str:
    """Sign as the operator does, with ``sentinel recovery sign`` (reads the clock)."""
    key_file = tmp_path / "operator.key"
    key_file.write_text(private_key)
    result = CliRunner().invoke(cli, ["recovery", "sign", "--agent", AGENT,
                                      "--operator", "oncall", "--reason", "incident reviewed",
                                      "--private-key-file", str(key_file), "--yes"],
                                catch_exceptions=False)
    assert result.exit_code == 0, result.output
    return result.stdout.strip()


def test_cli_token_signed_after_wait_for_clock_recovers_on_a_coarse_clock(env, keys,
                                                                         tmp_path):
    """CI failure in the coarse-clock job (test_cli.py::
    test_operator_flow_keygen_sign_recover_verify): the CLI signed in the
    containment's tick on a fast runner. Waiting for the clock first fixes it."""
    sup, engine, manager = env
    engine.quarantine(AGENT, "x")
    wait_for_clock(0.002)
    assert manager.recover(AGENT, cli_sign(tmp_path, keys[0])).to_state == "monitored"
    assert sup.get_agent(AGENT).state is AgentState.MONITORED


def test_cli_token_signed_in_the_containment_tick_is_still_refused(monkeypatch, supervisor,
                                                                  keys, tmp_path):
    """Unchanged security behaviour: without the wait, the CLI token carries the
    containment's tick, truncated to an earlier millisecond, and is refused."""
    clock = SteppingHostClock(monkeypatch, start_tick=1)     # tick not on a whole ms
    supervisor.register_agent(AGENT)
    engine = ContainmentEngine(supervisor)
    manager = RecoveryManager(supervisor, public_key=keys[1], clock=clock.time)
    engine.quarantine(AGENT, "x")
    denied_as_stale(manager, cli_sign(tmp_path, keys[0]))
    assert supervisor.get_agent(AGENT).state is AgentState.QUARANTINED
