"""Tracking and cancelling in-flight protected operations.

What "cancel" can and cannot do (Python has no safe way to kill a running
function in another thread):

* Operations not yet started are prevented by the agent's contained state:
  the policy engine denies them before execution.
* Operations **in flight** get their :class:`CancellationToken` cancelled.
  Cooperative tools can check :func:`current_cancellation_token` and stop
  early. When the tool returns, the interceptor withholds the result
  (``OperationCancelledError``). A tool that ignores the token still runs to
  completion - its side effects are **not** prevented.
"""

from __future__ import annotations

import contextvars
import threading
from dataclasses import dataclass, field

from sentinel.exceptions import OperationCancelledError


class CancellationToken:
    """Thread-safe cancellation flag for one in-flight operation."""

    def __init__(self, operation_id: str, agent_id: str) -> None:
        self.operation_id = operation_id
        self.agent_id = agent_id
        self._event = threading.Event()
        self._reason = ""

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    @property
    def reason(self) -> str:
        return self._reason

    def cancel(self, reason: str) -> bool:
        """Cancel; returns False if it was already cancelled (idempotent)."""
        if self._event.is_set():
            return False
        self._reason = reason
        self._event.set()
        return True

    def raise_if_cancelled(self) -> None:
        """For cooperative tools: stop work if Sentinel cancelled the operation."""
        if self._event.is_set():
            raise OperationCancelledError(self.operation_id, self._reason)


_current: contextvars.ContextVar[CancellationToken | None] = contextvars.ContextVar(
    "sentinel_cancellation_token", default=None)


def current_cancellation_token() -> CancellationToken | None:
    """The token of the guarded tool call currently executing (if any)."""
    return _current.get()


@dataclass
class _Entry:
    token: CancellationToken
    tool_name: str
    done: bool = field(default=False)


class PendingOperations:
    """Registry of in-flight guarded tool calls, per agent."""

    def __init__(self) -> None:
        self._ops: dict[str, _Entry] = {}
        self._lock = threading.Lock()

    def start(self, agent_id: str, operation_id: str, tool_name: str
              ) -> tuple[CancellationToken, contextvars.Token]:
        token = CancellationToken(operation_id, agent_id)
        with self._lock:
            self._ops[operation_id] = _Entry(token, tool_name)
        return token, _current.set(token)

    def finish(self, operation_id: str, ctx_token: contextvars.Token) -> None:
        with self._lock:
            self._ops.pop(operation_id, None)
        _current.reset(ctx_token)

    def in_flight(self, agent_id: str) -> list[CancellationToken]:
        with self._lock:
            return [e.token for e in self._ops.values() if e.token.agent_id == agent_id]

    def cancel_agent(self, agent_id: str, reason: str) -> tuple[int, int]:
        """Cancel every in-flight operation of an agent.

        Returns ``(newly_cancelled, already_cancelled)`` - repeated calls are
        harmless (idempotent).
        """
        new = already = 0
        for token in self.in_flight(agent_id):
            if token.cancel(reason):
                new += 1
            else:
                already += 1
        return new, already
