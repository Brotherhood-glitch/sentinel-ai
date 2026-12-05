"""Per-agent activity history, used by stateful detectors (abnormal activity).

The tracker stores only decision metadata (time, kind, tool name, outcome,
risk severity, rule ids) - never content or arguments. Memory is bounded:
records older than the retention window are discarded and each agent keeps
at most ``max_records`` entries.
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from typing import Callable

from sentinel.detection.base import ActivityRecord


class ActivityTracker:
    """Thread-safe, bounded, in-memory history of decisions per agent."""

    def __init__(self, *, window_seconds: float = 300.0, max_records: int = 1000,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._window = window_seconds
        self._clock = clock
        self._max = max_records
        self._records: dict[str, deque[ActivityRecord]] = defaultdict(
            lambda: deque(maxlen=self._max))
        self._lock = threading.Lock()

    @property
    def window_seconds(self) -> float:
        return self._window

    def now(self) -> float:
        return self._clock()

    def record(self, agent_id: str, record: ActivityRecord) -> None:
        with self._lock:
            self._records[agent_id].append(record)

    def clear(self, agent_id: str) -> None:
        """Forget an agent's in-memory history (used after authorized recovery).

        The audit log is not affected; it keeps the complete record.
        """
        with self._lock:
            self._records.pop(agent_id, None)

    def history(self, agent_id: str) -> tuple[ActivityRecord, ...]:
        """Records for ``agent_id`` within the window, oldest first."""
        cutoff = self._clock() - self._window
        with self._lock:
            q = self._records.get(agent_id)
            if not q:
                return ()
            while q and q[0].timestamp < cutoff:
                q.popleft()
            return tuple(q)
