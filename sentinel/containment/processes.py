"""Supervised child processes: start them through Sentinel, so Sentinel can stop them.

Guarantees:

* Sentinel only ever signals processes **it started itself** via
  :meth:`ProcessSupervisor.spawn` (it keeps the ``Popen`` object, so a
  recycled PID can never redirect a kill to an unrelated process). It never
  looks up or kills processes by name or PID.
* Termination happens only during EMERGENCY containment and only if
  ``containment.allow_process_termination`` is true.
* Contained agents cannot start new processes (no unauthorized restart).
  "Contained" is the ENFORCED state: the recorded state, the containment
  engine's hold and any fallback hold (Phase 7), so an agent held while its
  recorded state is not contained cannot start one either. The check, the
  start and the registration of the process are one step under the
  ``ProcessSupervisor`` lock, which EMERGENCY termination also takes to list the
  agent's processes: a process is either refused or terminated with the
  others, never missed. Nothing is restarted automatically after termination
  or recovery.

Limitations: only the direct child is terminated. Grandchildren the child
spawned itself (e.g. a shell's children) may survive, depending on the OS.
``shell=True`` is refused to avoid exactly that indirection.
"""

from __future__ import annotations

import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Any, Sequence

from sentinel.core.models import EventType
from sentinel.core.supervisor import Supervisor
from sentinel.exceptions import ProcessSpawnError


@dataclass
class SupervisedProcess:
    agent_id: str
    name: str
    popen: subprocess.Popen
    started_at: float

    @property
    def pid(self) -> int:
        return self.popen.pid

    @property
    def running(self) -> bool:
        return self.popen.poll() is None


@dataclass(frozen=True)
class TerminationResult:
    pid: int
    name: str
    status: str  # "terminated", "killed", "already_exited", "failed"
    detail: str = ""


class ProcessSupervisor:
    """Starts and (when authorized) terminates an agent's child processes."""

    def __init__(self, supervisor: Supervisor) -> None:
        self._sup = supervisor
        self._procs: dict[str, list[SupervisedProcess]] = {}
        self._lock = threading.Lock()

    def spawn(self, agent_id: str, args: Sequence[str], *, name: str | None = None,
              **popen_kwargs: Any) -> SupervisedProcess:
        """Start a child process on behalf of an agent.

        Raises:
            ProcessSpawnError: agent unknown or contained, ``shell=True``
                requested, or args not a list of strings.
        """
        if popen_kwargs.get("shell"):
            raise ProcessSpawnError("shell=True is not allowed for supervised processes")
        if isinstance(args, (str, bytes)) or not all(isinstance(a, str) for a in args):
            raise ProcessSpawnError("args must be a list of strings")
        # Check, start and register as ONE step under the lock that EMERGENCY
        # termination takes to list processes (Phase 7: no time-of-check /
        # time-of-use gap). A containment hold is set before termination
        # starts, so either this sees the hold and refuses, or the process is
        # registered before termination lists it and is terminated with it.
        with self._lock:
            try:
                state = self._sup._effective_state(agent_id)
            except Exception as exc:  # noqa: BLE001
                raise ProcessSpawnError(f"cannot start process: {exc}") from exc
            if state.is_contained:
                raise ProcessSpawnError(
                    f"agent {agent_id!r} is {state.value}; it may not start processes")
            popen = subprocess.Popen(list(args), **popen_kwargs)
            proc = SupervisedProcess(agent_id, name or args[0], popen, time.monotonic())
            self._procs.setdefault(agent_id, []).append(proc)
        try:
            self._sup._record_internal(EventType.PROCESS_STARTED, agent_id,
                                       {"pid": popen.pid, "name": proc.name})
        except Exception:  # noqa: BLE001
            # Cannot audit -> do not leave an unaudited process running.
            popen.kill()
            popen.wait(timeout=5)
            raise ProcessSpawnError("process start could not be audited; process killed")
        return proc

    def processes(self, agent_id: str) -> list[SupervisedProcess]:
        with self._lock:
            return list(self._procs.get(agent_id, []))

    def terminate_agent(self, agent_id: str, timeout: float) -> list[TerminationResult]:
        """Terminate every supervised process of an agent (idempotent).

        Graceful terminate, wait ``timeout`` seconds, then force-kill. Status
        is reported per process; ``failed`` means it may still be running.
        """
        results: list[TerminationResult] = []
        for proc in self.processes(agent_id):
            p = proc.popen
            if p.poll() is not None:
                results.append(TerminationResult(p.pid, proc.name, "already_exited"))
                continue
            try:
                p.terminate()
                try:
                    p.wait(timeout=timeout)
                    status = "terminated"
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait(timeout=timeout)
                    status = "killed"
            except Exception as exc:  # noqa: BLE001
                status = "failed" if p.poll() is None else "terminated"
                results.append(TerminationResult(p.pid, proc.name, status,
                                                 f"{type(exc).__name__}: {exc}"))
                continue
            # Verify instead of assuming.
            results.append(TerminationResult(p.pid, proc.name,
                                             status if p.poll() is not None else "failed"))
        return results
