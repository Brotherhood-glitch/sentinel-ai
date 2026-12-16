"""pytest plugin: simulate the coarse host clock of Windows with Python 3.10-3.12.

Load it explicitly; it is never active otherwise::

    python -m pytest -p tests.coarse_clock

On Windows before Python 3.13, ``time.time()``, ``time.monotonic()`` and
``datetime.now()`` advance in ticks of 15.625 ms (GetSystemTimeAsFileTime /
GetTickCount64), so readings taken microseconds apart are EQUAL. Tests that
assumed a short ``time.sleep()`` moves the clock failed there, intermittently,
in CI. This plugin makes every platform behave that way: all three clocks
report the start of the current 15.625 ms tick. ``time.sleep()`` and
``time.perf_counter()`` are not changed.

The clocks are replaced when this module is imported, which pytest does for
``-p`` plugins before it loads ``conftest.py`` and imports Sentinel, so
defaults such as ``clock=time.monotonic`` bind to the coarse versions.
``pytest_configure`` refuses to run if the simulation is not in effect.
"""

from __future__ import annotations

import datetime as _datetime
import time

import pytest

#: The Windows system clock tick before Python 3.13: 15.625 ms.
TICK_NS = 15_625_000

_precise_time_ns = time.time_ns
_precise_monotonic_ns = time.monotonic_ns


def _coarse_time_ns() -> int:
    return _precise_time_ns() // TICK_NS * TICK_NS


def _coarse_monotonic_ns() -> int:
    return _precise_monotonic_ns() // TICK_NS * TICK_NS


def _coarse_time() -> float:
    return _coarse_time_ns() / 1e9


def _coarse_monotonic() -> float:
    return _coarse_monotonic_ns() / 1e9


class CoarseDateTime(_datetime.datetime):
    """``datetime`` whose ``now()``/``utcnow()`` read the coarse wall clock."""

    @classmethod
    def now(cls, tz=None):
        return cls.fromtimestamp(_coarse_time(), tz)

    @classmethod
    def utcnow(cls):
        return cls.now(_datetime.timezone.utc).replace(tzinfo=None)


time.time_ns = _coarse_time_ns
time.monotonic_ns = _coarse_monotonic_ns
time.time = _coarse_time
time.monotonic = _coarse_monotonic
_datetime.datetime = CoarseDateTime


def pytest_configure(config: pytest.Config) -> None:
    from sentinel.core.models import utc_now

    readings = {"time.time_ns": time.time_ns() % TICK_NS,
                "time.monotonic_ns": time.monotonic_ns() % TICK_NS,
                "sentinel utc_now": (utc_now().microsecond * 1000) % TICK_NS}
    off_tick = {name: rest for name, rest in readings.items() if rest}
    if off_tick:
        raise pytest.UsageError(f"coarse clock simulation is not in effect: {off_tick}")


def pytest_report_header(config: pytest.Config) -> str:
    return (f"coarse clock simulation: time.time, time.monotonic and datetime.now "
            f"advance in {TICK_NS / 1e6} ms ticks")
