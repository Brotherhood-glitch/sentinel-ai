"""Signed, short-lived recovery tokens (Ed25519).

Why public-key signatures: Sentinel runs inside the host application's
process. A shared secret used to *check* recovery would have to be in that
process too, where a shell-capable agent might read it. With Ed25519 the
supervised machine only needs the operator's **public** key, which cannot be
used to create tokens. The private key stays with the operator.

Token format (ASCII, one line)::

    srt1.<base64url(payload JSON)>.<base64url(signature)>

The signature covers ``b"sentinel-recovery-v1\\n" + payload_bytes`` (domain
separation: a signature made for anything else is not a valid token).

Payload fields - all required; a payload with any field missing or extra is
rejected as ``malformed_token``:

* ``v`` (1) and ``action`` ("recover");
* ``agent_id``; ``nonce`` (32 hex characters, single use);
* ``issued_at`` and ``expires_at`` (Unix seconds, operator's clock);
* ``issued_at_ms``: the same issue time in milliseconds
  (``issued_at_ms // 1000`` must equal ``issued_at``);
* ``operator``, ``reason``;
* ``restore_state``: ``null``, ``"monitored"`` or ``"active"``.

``issued_at_ms`` was added in Phase 7. The Recovery Manager uses it to refuse
a token signed before the agent's most recent containment
(``recovery.stale_authorization``). Tokens from earlier versions lack it and
are rejected as ``malformed_token``.

Time checks done here: ``expires_at - issued_at`` must be positive and at
most ``max_authorization_age_seconds``; ``issued_at`` may be at most
``CLOCK_SKEW_SECONDS`` ahead of this machine's clock; the token is expired
from ``expires_at`` on.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import secrets
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from sentinel.core.models import validate_agent_id
from sentinel.exceptions import AgentError, ConfigError, RecoveryDeniedError

PREFIX = "srt1"
DOMAIN = b"sentinel-recovery-v1\n"
MAX_TOKEN_CHARS = 4096
#: Tolerated clock difference between the operator's machine and this one.
CLOCK_SKEW_SECONDS = 30
_OPERATOR_RE = re.compile(r"^[A-Za-z0-9_.@\-]{1,64}$")
_NONCE_RE = re.compile(r"^[0-9a-f]{32}$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_\-]+$")
_RESTORE_STATES = ("monitored", "active")


@dataclass(frozen=True)
class RecoveryAuthorization:
    """A verified recovery token's contents."""

    agent_id: str
    nonce: str
    operator: str
    reason: str
    issued_at: int
    expires_at: int
    restore_state: str | None
    #: Millisecond issue time (Phase 7): lets Sentinel refuse a token that was
    #: signed before a NEWER containment of the agent.
    issued_at_ms: int = 0


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# ---------------------------------------------------------------- keys -----
def generate_recovery_keypair() -> tuple[str, str]:
    """Create a new operator key pair. Returns ``(private_b64, public_b64)``.

    Keep the private key OFF the supervised machine. Put the public key in
    the environment variable named by ``recovery.authorization_public_key_env``.
    """
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return base64.b64encode(private).decode(), base64.b64encode(public).decode()


def load_public_key(value: str | bytes) -> Ed25519PublicKey:
    """Parse a base64 raw 32-byte Ed25519 public key.

    Raises:
        ConfigError: malformed key.
    """
    try:
        raw = base64.b64decode(value, validate=True)
        if len(raw) != 32:
            raise ValueError(f"expected 32 bytes, got {len(raw)}")
        return Ed25519PublicKey.from_public_bytes(raw)
    except (ValueError, TypeError, binascii.Error) as exc:
        raise ConfigError(f"invalid recovery public key: {exc}") from None


def _load_private_key(value: str | bytes) -> Ed25519PrivateKey:
    try:
        raw = base64.b64decode(value, validate=True)
        if len(raw) != 32:
            raise ValueError(f"expected 32 bytes, got {len(raw)}")
        return Ed25519PrivateKey.from_private_bytes(raw)
    except (ValueError, TypeError, binascii.Error) as exc:
        raise ConfigError(f"invalid recovery private key: {exc}") from None


# -------------------------------------------------------------- tokens -----
def create_recovery_token(private_key_b64: str | bytes, agent_id: str, *, operator: str,
                          reason: str, ttl_seconds: int = 300,
                          restore_state: str | None = None,
                          now: float | None = None) -> str:
    """Sign a single-use recovery token (run this on the operator's machine).

    Raises:
        ConfigError: malformed key or arguments.
    """
    try:
        validate_agent_id(agent_id)
    except AgentError as exc:
        raise ConfigError(str(exc)) from None
    if not isinstance(operator, str) or not _OPERATOR_RE.match(operator):
        raise ConfigError("operator must be 1-64 chars of letters, digits, _ . @ -")
    if not isinstance(reason, str) or not reason.strip() or len(reason) > 500:
        raise ConfigError("reason must be 1-500 characters")
    if not isinstance(ttl_seconds, int) or not 10 <= ttl_seconds <= 86400:
        raise ConfigError("ttl_seconds must be between 10 and 86400")
    if restore_state is not None and restore_state not in _RESTORE_STATES:
        raise ConfigError(f"restore_state must be one of {_RESTORE_STATES}")
    key = _load_private_key(private_key_b64)
    now_f = float(now if now is not None else time.time())
    issued = int(now_f)
    payload = {"v": 1, "action": "recover", "agent_id": agent_id,
               "nonce": secrets.token_hex(16), "issued_at": issued,
               "issued_at_ms": int(now_f * 1000),
               "expires_at": issued + ttl_seconds, "operator": operator,
               "reason": reason.strip(), "restore_state": restore_state}
    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"{PREFIX}.{_b64e(body)}.{_b64e(key.sign(DOMAIN + body))}"


def verify_recovery_token(token: object, public_key: Ed25519PublicKey, *, agent_id: str,
                          now: float, max_age_seconds: int) -> RecoveryAuthorization:
    """Verify signature, structure, target agent and time window.

    Replay (nonce reuse) is checked by the Recovery Manager, which knows
    which nonces were already used.

    Raises:
        RecoveryDeniedError: with a specific ``code`` for each failure.
    """
    def deny(code: str, msg: str) -> RecoveryDeniedError:
        return RecoveryDeniedError(f"recovery.{code}", msg)

    if not isinstance(token, str) or not token:
        raise deny("missing_authorization", "a recovery token is required")
    if len(token) > MAX_TOKEN_CHARS:
        raise deny("malformed_token", "token too long")
    parts = token.strip().split(".")
    if len(parts) != 3 or parts[0] != PREFIX:
        raise deny("malformed_token", "not a Sentinel recovery token")
    if not all(_B64URL_RE.match(p) for p in parts[1:]):
        raise deny("malformed_token", "token is not valid base64url")
    try:
        body = _b64d(parts[1])
        signature = _b64d(parts[2])
    except (ValueError, binascii.Error):
        raise deny("malformed_token", "token is not valid base64url") from None
    try:
        public_key.verify(signature, DOMAIN + body)
    except InvalidSignature:
        raise deny("bad_signature", "signature does not match the configured "
                                    "recovery public key") from None
    # Only parse what the operator actually signed.
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise deny("malformed_token", "payload is not JSON") from None
    expected = {"v", "action", "agent_id", "nonce", "issued_at", "issued_at_ms",
                "expires_at", "operator", "reason", "restore_state"}
    if not isinstance(payload, dict) or set(payload) != expected:
        raise deny("malformed_token", "unexpected payload fields")
    if payload["v"] != 1 or payload["action"] != "recover":
        raise deny("malformed_token", "unsupported token version or action")
    if payload["agent_id"] != agent_id:
        raise deny("wrong_agent", "token was issued for a different agent")
    if not isinstance(payload["nonce"], str) or not _NONCE_RE.match(payload["nonce"]):
        raise deny("malformed_token", "bad nonce")
    issued, expires = payload["issued_at"], payload["expires_at"]
    if (not isinstance(issued, int) or not isinstance(expires, int)
            or isinstance(issued, bool) or isinstance(expires, bool)):
        raise deny("malformed_token", "bad timestamps")
    issued_ms = payload["issued_at_ms"]
    if (not isinstance(issued_ms, int) or isinstance(issued_ms, bool)
            or issued_ms // 1000 != issued):
        raise deny("malformed_token", "bad timestamps")
    if expires <= issued or expires - issued > max_age_seconds:
        raise deny("token_lifetime", f"token lifetime exceeds {max_age_seconds} seconds")
    if issued > now + CLOCK_SKEW_SECONDS:
        raise deny("not_yet_valid", "token is issued in the future")
    if now >= expires:
        raise deny("expired", "token has expired")
    if not isinstance(payload["operator"], str) or not _OPERATOR_RE.match(payload["operator"]):
        raise deny("malformed_token", "bad operator")
    if not isinstance(payload["reason"], str) or not payload["reason"].strip():
        raise deny("malformed_token", "bad reason")
    if payload["restore_state"] not in (None, *_RESTORE_STATES):
        raise deny("malformed_token", "bad restore_state")
    return RecoveryAuthorization(agent_id=agent_id, nonce=payload["nonce"],
                                 operator=payload["operator"], reason=payload["reason"],
                                 issued_at=issued, expires_at=expires,
                                 issued_at_ms=issued_ms,
                                 restore_state=payload["restore_state"])
