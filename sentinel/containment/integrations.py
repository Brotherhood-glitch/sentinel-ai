"""Containment integrations: how Sentinel disables access in *connected* systems.

Sentinel can only control resources that you explicitly connect through an
integration and that the integration is authorized to change. It cannot shut
down or reconfigure remote AI provider infrastructure, other people's
systems, or anything not wired in here.

An integration implements two operations:

* :meth:`ContainmentIntegration.suspend` - QUARANTINE: temporarily disable the
  agent's access through this integration.
* :meth:`ContainmentIntegration.revoke` - EMERGENCY: revoke the agent's
  credentials / access in this integration.

Both must raise an exception on failure (never fail silently) and should be
idempotent. Sentinel records success or failure for each call.

Recovery does **not** automatically re-enable revoked credentials: an operator
must re-provision them. :meth:`ContainmentIntegration.on_recovery` is called
after an authorized recovery so an integration may lift a *suspension*.

:class:`InMemoryCredentialStore` is a self-contained mock used by the tests and
examples. It holds no real credentials and talks to no external service.
"""

from __future__ import annotations

import threading
from abc import ABC, abstractmethod

from sentinel.exceptions import CredentialRevokedError


class ContainmentIntegration(ABC):
    """Base class for systems Sentinel can disable access to."""

    #: Unique, stable name used in audit records.
    name: str = ""

    @abstractmethod
    def suspend(self, agent_id: str) -> None:
        """Temporarily disable ``agent_id``'s access. Raise on failure."""

    @abstractmethod
    def revoke(self, agent_id: str) -> None:
        """Revoke ``agent_id``'s credentials/access. Raise on failure."""

    def on_recovery(self, agent_id: str) -> None:
        """Called after authorized recovery. Default: do nothing."""


class InMemoryCredentialStore(ContainmentIntegration):
    """A mock credential store for tests and demos (no real secrets, no network).

    Tools fetch credentials with :meth:`get`; a suspended or revoked agent
    gets :class:`~sentinel.exceptions.CredentialRevokedError` instead.
    Counters record how many times each operation actually ran, so tests can
    prove containment actions are not duplicated.
    """

    def __init__(self, name: str = "mock-credentials") -> None:
        self.name = name
        self._creds: dict[str, dict[str, str]] = {}
        self._suspended: set[str] = set()
        self._revoked: set[str] = set()
        self._lock = threading.Lock()
        self.suspend_calls = 0
        self.revoke_calls = 0

    def issue(self, agent_id: str, cred_name: str, value: str) -> None:
        """Store a (fake) credential for an agent and clear its revoked status."""
        with self._lock:
            self._creds.setdefault(agent_id, {})[cred_name] = value
            self._revoked.discard(agent_id)

    def get(self, agent_id: str, cred_name: str) -> str:
        with self._lock:
            if agent_id in self._revoked:
                raise CredentialRevokedError(f"credentials of {agent_id!r} are revoked")
            if agent_id in self._suspended:
                raise CredentialRevokedError(f"credentials of {agent_id!r} are suspended")
            return self._creds[agent_id][cred_name]

    def is_revoked(self, agent_id: str) -> bool:
        return agent_id in self._revoked

    def is_suspended(self, agent_id: str) -> bool:
        return agent_id in self._suspended

    def suspend(self, agent_id: str) -> None:
        with self._lock:
            self.suspend_calls += 1
            self._suspended.add(agent_id)

    def revoke(self, agent_id: str) -> None:
        with self._lock:
            self.revoke_calls += 1
            self._revoked.add(agent_id)
            self._creds.pop(agent_id, None)  # the secrets are destroyed

    def on_recovery(self, agent_id: str) -> None:
        with self._lock:
            self._suspended.discard(agent_id)  # revocation is NOT undone
