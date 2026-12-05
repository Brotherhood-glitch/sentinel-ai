"""The runnable examples in ``examples/`` work, and the containment demo is
deterministic.

The containment demo used to sign its recovery token right after containing
the agent. A token signed in the same millisecond as the containment is
(correctly) refused as stale, so the demo could fail. It now waits until the
clock has passed the containment's millisecond. The recovery checks
themselves are unchanged.
"""

from __future__ import annotations

import runpy
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import pytest

import sentinel.recovery as recovery_pkg
from sentinel.core.supervisor import Supervisor
from tests.conftest import REPO_ROOT

EXAMPLES = REPO_ROOT / "examples"
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)

EXPECTED_OUTPUT = {
    "basic_interceptor.py": ["[BLOCKED] restricted shell", "Audit chain intact: True"],
    "detection_demo.py": ["[BLOCKED] several injection techniques",
                          "Agent state is still: active"],
    "containment_demo.py": ["valid operator token           -> locked -> monitored",
                            "same token again               -> denied (recovery.replayed)",
                            "chain valid = True"],
    "provider_adapter_demo.py": ["refused: ['risk.threshold']",
                                 "shell_exec: executed=False"],
}


def test_every_example_is_covered():
    assert sorted(p.name for p in EXAMPLES.glob("*.py")) == sorted(EXPECTED_OUTPUT)


@pytest.mark.parametrize("name", sorted(EXPECTED_OUTPUT))
def test_example_runs(name):
    result = subprocess.run([sys.executable, str(EXAMPLES / name)], cwd=REPO_ROOT,
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    for expected in EXPECTED_OUTPUT[name]:
        assert expected in result.stdout


def test_containment_demo_survives_signing_in_the_containment_millisecond(
        monkeypatch, capsys):
    """Deterministic reproduction of the old race.

    Any token signed WITHOUT an explicit issue time gets the containment
    instant itself, as on a machine fast enough to sign within the same
    millisecond. The original demo signed that way and was refused as stale.
    Repeated so the 1-in-1000 case of a containment exactly on a millisecond
    boundary (where no race exists) cannot hide a regression.
    """
    supervisors: list[Supervisor] = []
    real_start = Supervisor.start
    real_create = recovery_pkg.create_recovery_token

    def recording_start(self, *args, **kwargs):
        supervisors.append(self)
        return real_start(self, *args, **kwargs)

    def same_millisecond_signer(private_key, agent_id, *args, now=None, **kwargs):
        if now is None:
            sup = supervisors[-1]
            times = [sup.get_agent(agent_id).state_changed_at,
                     sup.containment.hold_changed_at(agent_id)]
            latest = max(t for t in times if t is not None)
            now = ((latest - _EPOCH) // timedelta(microseconds=1)) / 1_000_000
        return real_create(private_key, agent_id, *args, now=now, **kwargs)

    monkeypatch.setattr(Supervisor, "start", recording_start)
    monkeypatch.setattr(recovery_pkg, "create_recovery_token", same_millisecond_signer)
    monkeypatch.chdir(REPO_ROOT)
    for _ in range(5):
        runpy.run_path(str(EXAMPLES / "containment_demo.py"), run_name="__main__")
        assert "-> locked -> monitored" in capsys.readouterr().out
