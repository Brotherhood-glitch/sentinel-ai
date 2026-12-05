"""Shared pytest fixtures."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest

from sentinel.audit.logger import AuditLogger
from sentinel.core.config import DEFAULT_SETTINGS, load_config
from sentinel.core.supervisor import Supervisor

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIG_DIR = REPO_ROOT / "config"


def operator_token(private_key: str, agent_id: str, **kwargs) -> str:
    """Sign a recovery token the way an operator does: AFTER the containment.

    Tokens carry a millisecond issue time, and a containment recorded later
    than that (even within the same millisecond) is treated as newer than the
    token, so recovery is refused as stale (fail closed, Phase 7 F5). A test
    that contains an agent and signs on the next line can land in the same
    millisecond, so wait 2 ms first. Do NOT use this helper in tests about
    stale tokens; those set ``now=`` explicitly.
    """
    import time

    from sentinel.recovery import create_recovery_token

    time.sleep(0.002)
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
