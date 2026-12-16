"""Regression tests: the built-in self-test's recovery check is deterministic.

Before the fix, ``sentinel.cli.selftest._recovery`` sometimes signed its
token in the same millisecond as the emergency containment. How often
depended on machine timing: 107 of 300 runs in one measurement, 3 of 900 in
another, on the same Windows machine. The Phase 7 stale-token check truncates the
token's ``issued_at_ms`` to whole milliseconds and compares it with the
microsecond containment time, so those tokens were (correctly) refused as
``recovery.stale_authorization`` and ``python -m sentinel test`` reported 7/8.

The fix makes only the self-test wait for the clock; the stale-token
protection itself is unchanged, which the last two tests confirm.
"""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from sentinel.cli import selftest
from sentinel.exceptions import RecoveryDeniedError
from sentinel.recovery import create_recovery_token, generate_recovery_keypair
from tests.conftest import wait_for_clock

ITERATIONS = 150
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _contained_us(s) -> int:
    times = [s.supervisor.get_agent(selftest.AGENT).state_changed_at,
             s.containment.hold_changed_at(selftest.AGENT)]
    latest = max(t for t in times if t is not None)
    return (latest - _EPOCH) // timedelta(microseconds=1)


def test_recovery_self_test_passes_every_time():
    failures = []
    for i in range(ITERATIONS):
        try:
            selftest._recovery()
        except Exception as exc:  # noqa: BLE001 - collect, then report all
            failures.append(f"run {i}: {type(exc).__name__}: {exc}")
    assert failures == [], f"{len(failures)}/{ITERATIONS} failed: {failures[:3]}"


def test_whole_self_test_passes_repeatedly():
    for _ in range(20):
        results = selftest.run_self_test()
        assert len(results) == 8
        assert all(r.passed for r in results), [r for r in results if not r.passed]


def test_helper_waits_while_clock_is_inside_containment_millisecond(monkeypatch):
    """Deterministic: a fake clock that is still before the boundary is not used."""
    with selftest._sentinel() as s:
        s.emergency(selftest.AGENT, "self-test")
        contained_us = _contained_us(s)
        required_ms = -(-contained_us // 1000)
        readings = [(required_ms - 1 + 0.5) / 1000, (required_ms - 1 + 0.9) / 1000,
                    (required_ms + 0.2) / 1000]
        calls = []

        def fake_time() -> float:
            calls.append(1)
            return readings[min(len(calls), len(readings)) - 1]

        monkeypatch.setattr(selftest, "time", SimpleNamespace(
            time=fake_time, monotonic=time.monotonic, sleep=lambda _s: None))
        now = selftest._issue_time_after_containment(s)
    assert len(calls) == 3 and now == readings[-1]
    assert int(now * 1000) * 1000 >= contained_us


def test_self_test_passes_when_operator_signs_in_containment_millisecond(monkeypatch):
    """Deterministic reproduction of the old flake.

    Simulates a machine fast enough that the self-test signs its token in the
    same millisecond as the containment: any token signed WITHOUT an explicit
    issue time gets the containment instant itself. The original self-test
    signed that way and was refused as stale; the fixed one passes an issue
    time it has checked. Repeated so that the 1-in-1000 case of a containment
    exactly on a millisecond boundary (where no race exists) cannot hide it.
    """
    import sentinel.recovery as recovery_pkg

    instances = []
    real_sentinel = selftest._sentinel
    real_create = recovery_pkg.create_recovery_token

    def recording_sentinel(**kw):
        instances.append(real_sentinel(**kw))
        return instances[-1]

    def same_millisecond_signer(*args, now=None, **kw):
        if now is None:
            now = _contained_us(instances[-1]) / 1_000_000
        return real_create(*args, now=now, **kw)

    monkeypatch.setattr(selftest, "_sentinel", recording_sentinel)
    monkeypatch.setattr(recovery_pkg, "create_recovery_token", same_millisecond_signer)
    for _ in range(5):
        assert selftest._recovery().endswith("-> monitored")


def test_issue_time_is_not_earlier_than_containment():
    for _ in range(50):
        with selftest._sentinel() as s:
            s.emergency(selftest.AGENT, "self-test")
            now = selftest._issue_time_after_containment(s)
            assert int(now * 1000) * 1000 >= _contained_us(s)


def test_token_signed_before_containment_millisecond_is_still_refused():
    """The exact race the self-test used to hit: still refused (protection intact)."""
    private, public = generate_recovery_keypair()
    for _ in range(20):
        with selftest._sentinel(recovery_public_key=public) as s:
            s.emergency(selftest.AGENT, "self-test")
            contained_us = _contained_us(s)
            # issued_at_ms truncates to a millisecond strictly before the containment
            token = create_recovery_token(private, selftest.AGENT, operator="selftest",
                                          reason="race", now=(contained_us - 1) / 1_000_000)
            with pytest.raises(RecoveryDeniedError) as exc:
                s.recover(selftest.AGENT, token)
            assert exc.value.code == "recovery.stale_authorization"
            assert s.agent_state(selftest.AGENT).value == "locked"


def test_token_signed_before_a_newer_containment_is_still_refused():
    private, public = generate_recovery_keypair()
    with selftest._sentinel(recovery_public_key=public) as s:
        s.quarantine(selftest.AGENT, "first incident")
        token = create_recovery_token(private, selftest.AGENT, operator="selftest",
                                      reason="reviewed first incident",
                                      now=selftest._issue_time_after_containment(s))
        # The emergency must really be newer than the token; on a coarse clock
        # it could otherwise land in the signing tick and be covered.
        wait_for_clock(0.002)
        s.emergency(selftest.AGENT, "newer incident after signing")
        with pytest.raises(RecoveryDeniedError) as exc:
            s.recover(selftest.AGENT, token)
        assert exc.value.code == "recovery.stale_authorization"
        assert s.agent_state(selftest.AGENT).value == "locked"
