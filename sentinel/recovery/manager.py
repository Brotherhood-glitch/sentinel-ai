"""The Recovery Manager: the only way to release a quarantined or locked agent.

Every recovery must pass ALL of these checks, in order. The first failure
denies the recovery, is recorded as ``recovery.denied`` in the audit log, and
raises :class:`~sentinel.exceptions.RecoveryDeniedError` with a specific code.

1. **External caller.** Refused if called from inside a guarded tool call
   (i.e. by code the supervised agent is running).
2. **Recovery is configured.** The operator's Ed25519 public key must be set.
3. **Explicit authorization.** A valid, unexpired recovery token signed by the
   operator's private key, issued for *this* agent.
4. **Single use.** The token's nonce has never been used (checked against
   this session and the audit log, so it also holds across restarts).
5. **The agent is actually contained.**
6. **Not stale** (Phase 7). The token only covers containment recorded no
   later than the token's ``issued_at_ms`` (operator's clock) and no later
   than the moment this recovery started (this machine's clock, plus this
   supervisor's strictly increasing containment sequence number, so a
   containment in the same clock tick as the start is still ordered
   correctly); anything newer is refused as
   ``recovery.stale_authorization``. "Containment" means every containment
   incident: each ``ContainmentEngine.apply()`` (also a repeat at the same or
   a lower level), each ``escalate_agent`` to a contained state (also again
   to the same one) and each interceptor fallback hold; one with a missing
   time or sequence number counts as newer (fail closed). Checked here, again
   by the supervisor under its lock at the moment of release, and for the
   containment engine's hold and any fallback hold under that hold's lock
   when it is lifted (a newer hold is kept). The ``issued_at_ms``
   bound is a wall-clock comparison of recorded times: a containment
   recorded at or before ``issued_at_ms`` is covered. ``issued_at_ms`` is
   truncated to whole milliseconds, so a token signed in the same
   millisecond as the containment, after it, usually reads as older and is
   refused; but this host's clock records a containment at the start of its
   clock tick (up to ~15.6 ms early on Windows with Python 3.10-3.12), so a
   containment within one tick after the signing can be covered. See
   SECURITY.md, Recovery step 6, "Precision of the first bound".
7. **Security configuration validated.** The audit log (chain and anchor)
   verifies and is not sealed, and the configuration files on disk still
   load, validate, and match the running configuration's fingerprints.
8. **Recorded.** The release is written to the audit log *before* it takes
   effect; if it cannot be recorded, it does not happen.

What recovery does NOT do: re-issue revoked credentials (re-provision them
yourself) or restart terminated processes. By default the agent returns to
MONITORED, not ACTIVE.
"""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import os
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from sentinel.containment.pending import current_cancellation_token
from sentinel.core.config import (
    BUILTIN_SOURCE,
    DEFAULT_POLICIES,
    DEFAULT_SETTINGS,
    fingerprint,
    parse_policies,
    parse_settings,
    read_yaml,
)
from sentinel.core.models import AgentState, EventType, utc_now, validate_agent_id
from sentinel.core.supervisor import Supervisor, newer_than_authorization
from sentinel.exceptions import (
    RecoveryDeniedError,
    SentinelError,
    StaleRecoveryAuthorizationError,
)
from sentinel.recovery.tokens import (
    RecoveryAuthorization,
    load_public_key,
    verify_recovery_token,
)

_STATE_ORDER = {"monitored": AgentState.MONITORED, "active": AgentState.ACTIVE}


@dataclass(frozen=True)
class RecoveryResult:
    agent_id: str
    from_state: str
    to_state: str
    operator: str
    nonce: str
    notes: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {"agent_id": self.agent_id, "from_state": self.from_state,
                "to_state": self.to_state, "operator": self.operator,
                "nonce": self.nonce, "notes": list(self.notes)}


class RecoveryManager:
    """Authorized recovery of contained agents. One per supervisor.

    Args:
        supervisor: the started supervisor.
        public_key: base64 Ed25519 public key. If omitted, read from the
            environment variable named in ``recovery.authorization_public_key_env``
            (at construction time, so later environment changes have no effect).
        clock: time source (Unix seconds), for tests.
        config_reader: reads a configuration file (for re-validation).

    Raises:
        ConfigError: the public key is malformed.
        InvalidStateTransitionError: a Recovery Manager already exists.
    """

    def __init__(self, supervisor: Supervisor, *, public_key: str | bytes | None = None,
                 clock: Callable[[], float] = time.time,
                 config_reader: Callable[[Path], Any] = read_yaml) -> None:
        self._sup = supervisor
        self._settings = supervisor.config.settings.recovery
        if public_key is None:
            public_key = os.environ.get(self._settings.authorization_public_key_env) or None
        self._public_key = load_public_key(public_key) if public_key is not None else None
        self._clock = clock
        self._read_source = config_reader
        self._used_nonces: set[str] = set()
        self._lock = threading.Lock()
        self._capability = supervisor._issue_recovery_capability()

    @property
    def configured(self) -> bool:
        """True if a recovery public key is configured."""
        return self._public_key is not None

    # ------------------------------------------------------------------ #
    def recover(self, agent_id: str, token: str) -> RecoveryResult:
        """Release a contained agent after verifying an operator's recovery token.

        Raises:
            RecoveryDeniedError: any check failed (see the module docstring).
        """
        token_id = (hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()[:16]
                    if isinstance(token, str) else None)
        with self._lock:
            try:
                return self._recover(agent_id, token, token_id)
            except RecoveryDeniedError as exc:
                self._record_denial(agent_id, exc.code, str(exc), token_id)
                raise

    def _recover(self, agent_id: str, token: str, token_id: str | None) -> RecoveryResult:
        def deny(code: str, msg: str) -> RecoveryDeniedError:
            return RecoveryDeniedError(f"recovery.{code}", msg)

        # The containment sequence is read BEFORE the clock: any containment
        # recorded after this point gets a larger number, so it is refused
        # even when its wall-clock time equals ``started`` (coarse clocks,
        # e.g. ~15.6 ms on Windows before Python 3.13) or reads earlier.
        started_seq = self._sup._current_containment_seq()
        started = utc_now()

        # 1. Not from inside a supervised tool call.
        if current_cancellation_token() is not None:
            raise deny("from_supervised_context",
                       "recovery cannot be requested from inside a supervised tool call")
        if not self._sup.running:
            raise deny("supervisor_not_running", "the supervisor is not running")
        # 2. Configured.
        if self._public_key is None:
            raise deny("not_configured",
                       f"no recovery public key: set "
                       f"{self._settings.authorization_public_key_env}")
        # 3. Explicit, valid authorization.
        auth = verify_recovery_token(token, self._public_key, agent_id=agent_id,
                                     now=self._clock(),
                                     max_age_seconds=self._settings.max_authorization_age_seconds)
        # 4. Single use.
        if auth.nonce in self._used_nonces or auth.nonce in self._nonces_in_audit():
            raise deny("replayed", "this recovery token was already used")
        # 5. The agent is contained.
        try:
            record = self._sup.get_agent(agent_id)
        except SentinelError:
            raise deny("unknown_agent", "agent is not registered") from None
        engine = self._sup.containment
        held = engine.hold(agent_id) if engine is not None else None
        fallback = self._sup._fallback_hold(agent_id)
        if not record.state.is_contained and held is None and fallback is None:
            raise deny("not_contained", f"agent is {record.state.value}; nothing to recover")
        # 6. The authorization only covers containment the operator could have
        #     reviewed: applied before the token was issued (millisecond
        #     precision; depends on the operator's clock) and before this
        #     recovery started - by time AND by containment sequence number,
        #     which orders containments exactly where times tie. (Phase 7 fix:
        #     a token must not release a NEWER, e.g. emergency, containment.)
        #     Every containment incident counts, including a repeat at the same
        #     or a lower level and an interceptor fallback hold; missing time or
        #     sequence metadata counts as newer (fail closed).
        not_after = min(datetime.fromtimestamp(auth.issued_at_ms / 1000, timezone.utc),
                        started)
        bounds = {"not_after": not_after, "seq_not_after": started_seq}
        if ((record.state.is_contained
                and newer_than_authorization(record.state_changed_at,
                                             record.containment_seq, **bounds))
                or (held is not None
                    and newer_than_authorization(engine.hold_changed_at(agent_id),
                                                 engine.hold_changed_seq(agent_id), **bounds))
                or (fallback is not None
                    and newer_than_authorization(fallback[1], fallback[2], **bounds))):
            raise deny("stale_authorization",
                       "the agent was contained again after this recovery token was "
                       "issued; review the new incident and sign a new token")
        # 7. Security configuration.
        config_notes = self._validate_security_configuration()
        target = self._target_state(auth)

        # 8. Record, then release. The nonce is consumed before the release so
        # a concurrent duplicate cannot succeed.
        self._used_nonces.add(auth.nonce)
        notes: list[str] = list(config_notes)
        data = {"recovery_nonce": auth.nonce, "operator": auth.operator,
                "request_fingerprint": token_id, "authorized_reason": auth.reason}
        from_state = record.state.value
        if record.state.is_contained:
            try:
                self._sup._release_agent(self._capability, agent_id, target,
                                         f"authorized recovery by {auth.operator}", data,
                                         contained_not_after=not_after,
                                         contained_seq_not_after=started_seq)
            except StaleRecoveryAuthorizationError as exc:
                raise deny("stale_authorization", str(exc)) from None
            except Exception as exc:  # noqa: BLE001 - not recorded -> not released
                raise deny("not_recorded",
                           f"release could not be recorded ({type(exc).__name__}: {exc})"
                           ) from None
        else:
            notes.append("agent state was not contained; only the containment hold "
                         "was lifted")
        # Each hold is checked again, under its own lock, at the moment it is
        # lifted: one set or renewed after recovery started is KEPT.
        kept = False
        if engine is not None:
            if not engine._release_hold(self._capability, agent_id, **bounds):
                kept = True
        if not self._sup._release_fallback_hold(self._capability, agent_id, **bounds):
            kept = True
        if kept:
            notes.append("a newer containment was applied during recovery and "
                         "remains in force")
        if engine is not None:
            for integ in engine.integrations:
                try:
                    integ.on_recovery(agent_id)
                except Exception as exc:  # noqa: BLE001
                    notes.append(f"{integ.name}.on_recovery failed: {type(exc).__name__}")
            if engine.integrations:
                notes.append("revoked credentials are not restored; re-provision them")
        # 9. Compute the state to report AND record it as one step, under the
        #    supervisor lock (H1 fix). Every state change and audit record
        #    needs that lock, so a containment incident that is not reflected
        #    in ``to_state`` is recorded AFTER ``recovery.completed``, and a
        #    restart that replays the log keeps it. (Before, an emergency
        #    recorded between computing and recording ``to_state`` was undone
        #    on restart: the older ``recovery.completed`` came later in the log.)
        with self._sup._exclusive():
            result = RecoveryResult(agent_id=agent_id, from_state=from_state,
                                    to_state=self._sup._effective_state(agent_id).value,
                                    operator=auth.operator, nonce=auth.nonce,
                                    notes=tuple(notes))
            try:
                self._sup._record_internal(EventType.RECOVERY_COMPLETED, agent_id,
                                           {**result.to_dict(), "request_fingerprint": token_id},
                                           "high")
            except Exception:  # noqa: BLE001 - the state change itself was already recorded
                notes.append("recovery.completed event could not be recorded")
                result = dataclasses.replace(result, notes=tuple(notes))
        return result

    # ------------------------------------------------------------------ #
    def _target_state(self, auth: RecoveryAuthorization) -> AgentState:
        configured = _STATE_ORDER[self._settings.restore_state]
        if auth.restore_state is None:
            return configured
        requested = _STATE_ORDER[auth.restore_state]
        # A token may ask for a MORE restrictive state, never a less restrictive one.
        return requested if requested.level >= configured.level else configured

    def _validate_security_configuration(self) -> list[str]:
        def deny(code: str, msg: str) -> RecoveryDeniedError:
            return RecoveryDeniedError(f"recovery.{code}", msg)

        audit = self._sup.audit
        if audit.sealed:
            raise deny("audit_sealed", f"audit log is sealed: {audit.sealed_reason}")
        verification = audit.verify()
        if not verification.ok:
            raise deny("audit_invalid", f"audit log failed verification at seq "
                                        f"{verification.error_seq}: {verification.reason}")
        cfg = self._sup.config
        notes: list[str] = []
        for label, source, running, default, parse in (
                ("settings", cfg.settings_source, cfg.settings_fingerprint,
                 DEFAULT_SETTINGS, parse_settings),
                ("policies", cfg.policies_source, cfg.policies_fingerprint,
                 DEFAULT_POLICIES, parse_policies)):
            if source == BUILTIN_SOURCE:
                raw: Any = copy.deepcopy(default)
            elif source.startswith("<"):
                # Supplied in memory (no file). It was validated when it was
                # built and is immutable; there is nothing on disk to re-check.
                notes.append(f"{label} were supplied in memory ({source}); no file to "
                             f"re-validate")
                continue
            else:
                try:
                    raw = self._read_source(Path(source))
                    parse(copy.deepcopy(raw))
                except Exception as exc:  # noqa: BLE001
                    raise deny("config_invalid", f"{label} failed validation: "
                                                 f"{type(exc).__name__}: {exc}") from None
            if fingerprint(raw) != running:
                raise deny("config_changed",
                           f"{label} at {source} differ from the running configuration; "
                           f"restart Sentinel with the reviewed configuration before "
                           f"recovering agents")
        return notes

    def _nonces_in_audit(self) -> set[str]:
        used: set[str] = set()
        for rec in self._sup.audit.records():
            if rec.get("event_type") == EventType.AGENT_STATE_CHANGED.value:
                nonce = (rec.get("data") or {}).get("recovery_nonce")
                if isinstance(nonce, str):
                    used.add(nonce)
        return used

    def _record_denial(self, agent_id: object, code: str, message: str,
                       token_id: str | None) -> None:
        try:
            validate_agent_id(agent_id)  # type: ignore[arg-type]
            subject: str | None = agent_id  # type: ignore[assignment]
        except Exception:  # noqa: BLE001 - malformed id: record without it
            subject = None
        try:
            self._sup._record_internal(
                EventType.RECOVERY_DENIED, subject,
                {"code": code, "message": message[:500], "request_fingerprint": token_id}, "high")
        except Exception:  # noqa: BLE001 - denial stands even if it cannot be recorded
            pass
