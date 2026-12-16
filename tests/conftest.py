"""Shared pytest fixtures."""

from __future__ import annotations

import copy
import time
from pathlib import Path

import pytest

from sentinel.audit.logger import AuditLogger
from sentinel.core.config import DEFAULT_SETTINGS, load_config
from sentinel.core.supervisor import Supervisor

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIG_DIR = REPO_ROOT / "config"

#: How long wait_for_clock() waits, by default, before giving up.
CLOCK_WAIT_TIMEOUT_SECONDS = 2.0


def wait_for_clock(seconds: float, *, timeout: float = CLOCK_WAIT_TIMEOUT_SECONDS) -> float:
    """Wait until the wall clock (``time.time()``) is SEEN to advance by ``seconds``.

    Use this, not ``time.sleep(seconds)``, wherever a test needs a later
    timestamp. The wall clock only advances in ticks of its resolution: up to
    15.6 ms on Windows with Python 3.10-3.12. A 2 ms sleep there usually
    leaves it unchanged, so two "ordered" events get the same time.
    (Python 3.10's sleep rounds up to the tick and mostly hid this; 3.11+
    sleeps 2 ms. That caused the Windows-only CI failures.)

    Returns the first reading that is at least ``seconds`` later than the
    reading taken on entry, so it is strictly later than every timestamp
    recorded before the call. The timeout is measured with
    ``time.monotonic()`` (unaffected by wall-clock steps); if the wall clock
    has not advanced enough by then (stopped, or stepped back), this raises
    ``AssertionError`` instead of waiting forever.
    """
    if not seconds > 0:
        raise ValueError(f"seconds must be positive, got {seconds!r}")
    start = time.time()
    target = start + seconds
    deadline = time.monotonic() + timeout
    while True:
        now = time.time()
        if now >= target:
            return now
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"wall clock did not advance by {seconds} s within {timeout} s "
                f"(first reading {start!r}, last reading {now!r})")
        time.sleep(0.001)


def operator_token(private_key: str, agent_id: str, **kwargs) -> str:
    """Sign a recovery token the way an operator does: AFTER the containment.

    Tokens carry a millisecond issue time, and a containment recorded later
    than that (even within the same millisecond) is treated as newer than the
    token, so recovery is refused as stale (fail closed, Phase 7 F5). A test
    that contains an agent and signs on the next line can land in the same
    millisecond (or, on a coarse clock, the same 15.6 ms tick), so wait until
    the clock is seen to be 2 ms past every earlier timestamp, and sign with
    exactly that reading. Do NOT use this helper in tests about stale tokens;
    those set ``now=`` explicitly.
    """
    from sentinel.recovery import create_recovery_token

    issued_at = wait_for_clock(0.002)
    kwargs.setdefault("now", issued_at)
    kwargs.setdefault("operator", "oncall-operator")
    kwargs.setdefault("reason", "incident reviewed")
    return create_recovery_token(private_key, agent_id, **kwargs)


@pytest.fixture(autouse=True)
def _isolate_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ensure developer environment variables never leak into tests."""
    for var in ("SENTINEL_SETTINGS_FILE", "SENTINEL_POLICIES_FILE",
                "SENTINEL_AUDIT_HMAC_KEY", "SENTINEL_RECOVERY_KEY",
                "SENTINEL_RECOVERY_PUBLIC_KEY"):
        monkeypatch.delenv(var, raising=False)


@pytest.fixture
def raw_settings() -> dict:
    """A mutable deep copy of the default settings."""
    return copy.deepcopy(DEFAULT_SETTINGS)


@pytest.fixture
def shipped_config():
    """The configuration shipped in config/."""
    return load_config(CONFIG_DIR / "settings.yaml", CONFIG_DIR / "policies.yaml")


@pytest.fixture
def audit() -> AuditLogger:
    """In-memory audit logger."""
    return AuditLogger(None)


@pytest.fixture
def supervisor(shipped_config, audit):
    """A started supervisor using the shipped config and an in-memory audit log."""
    sup = Supervisor(shipped_config, audit=audit)
    sup.start()
    yield sup
    sup.stop()
