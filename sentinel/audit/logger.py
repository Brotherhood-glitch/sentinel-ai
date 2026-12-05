"""Tamper-evident, append-only audit log.

Each record is one JSON line. Records are linked in a **hash chain**: every
record stores the hash of the previous record, and its own hash covers its
full content plus that link::

    hash_n = H(seq, timestamp, event_type, agent_id, severity, data, prev_hash=hash_{n-1})

Editing, deleting, inserting or re-ordering any record breaks the chain, which
:meth:`AuditLogger.verify` detects.

``H`` is SHA-256, or HMAC-SHA256 when a secret key is supplied (via the
environment variable named by ``audit.hmac_key_env``).

Limitations (also in SECURITY.md):

* **Plain SHA-256 mode** detects accidental corruption and naive edits, but an
  attacker with write access can recompute the whole chain. Use HMAC mode
  and keep the key away from the supervised agent to prevent that.
* **Truncation / deletion** is detected at start through a local anchor file
  (``<log>.anchor``, see below), but NOT if the log and its anchor are both
  deleted, or rolled back together to an earlier copy, or (without an HMAC
  key) rewritten together. Closing that needs an external anchor (e.g.
  shipping the latest hash to another system). Not implemented yet.
* A same-length edit in the middle of the file while Sentinel is running is
  not noticed until the chain is next verified (at start, at recovery, or by
  ``python -m sentinel audit``). Size changes seal the logger immediately.
* Tamper *evidence* is not tamper *prevention*: the file can still be deleted.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Mapping

from sentinel.audit.redaction import redact
from sentinel.core.models import utc_now
from sentinel.exceptions import AuditIntegrityError

GENESIS_HASH = "0" * 64
MIN_HMAC_KEY_LENGTH = 32
_HASHED_FIELDS = ("seq", "timestamp", "event_type", "agent_id", "severity", "data",
                  "prev_hash", "alg")


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, default=str).encode("utf-8")


@dataclass(frozen=True)
class VerificationResult:
    """Outcome of verifying an audit chain."""

    ok: bool
    records_checked: int
    error_seq: int | None = None
    reason: str = ""


class AuditLogger:
    """Append-only, hash-chained audit logger.

    Args:
        path: JSONL file to append to. ``None`` keeps records in memory only
            (useful for tests and short-lived embedded use).
        hmac_key: optional secret key (>= 32 bytes) enabling HMAC-SHA256 mode.
        redact_secrets: redact secrets/personal data before writing (default on).
        verify_on_open: verify an existing file's chain before appending to it.

    Raises:
        AuditIntegrityError: if an existing log fails verification, so new
            records are never appended to a tampered chain.
    """

    def __init__(self, path: str | os.PathLike[str] | None = None, *,
                 hmac_key: bytes | None = None, redact_secrets: bool = True,
                 verify_on_open: bool = True) -> None:
        if hmac_key is not None and len(hmac_key) < MIN_HMAC_KEY_LENGTH:
            raise AuditIntegrityError(
                f"audit HMAC key must be at least {MIN_HMAC_KEY_LENGTH} bytes")
        self._path = Path(path) if path is not None else None
        self._key = hmac_key
        self._redact = redact_secrets
        self._lock = threading.RLock()
        self._memory: list[dict[str, Any]] = []
        self._seq = 0
        self._last_hash = GENESIS_HASH
        # The chain tip of an existing file is loaded lazily on first append, so
        # a damaged log can still be opened with verify_on_open=False to inspect it.
        self._tip_loaded = False
        # File size we expect on disk; a mismatch means someone else wrote to it.
        self._expected_size = 0
        # Once sealed, the logger refuses every append for the rest of its life.
        # Unsealing requires a verified recovery process (not yet implemented).
        self._sealed_reason: str | None = None

        if self._path is not None and self._path.exists() and not self._path.is_file():
            raise AuditIntegrityError(f"audit log path {self._path} is not a regular file")
        anchored = self.anchor_path is not None and self.anchor_path.exists()
        if verify_on_open and (self._has_existing_file() or anchored):
            self._load_tip()

    def _has_existing_file(self) -> bool:
        return (self._path is not None and self._path.exists()
                and self._path.stat().st_size > 0)

    # ------------------------------------------------------- anchor ---- #
    # The anchor is a small "high-water mark" file written next to the log
    # after every append: the newest seq and hash (HMAC-authenticated when a
    # key is configured). It makes deletion, emptying or truncation of the log
    # detectable at start, so contained agents cannot silently become trusted
    # by removing their history. (Phase 7 fix.) It does NOT help if both files
    # are deleted or rolled back together, or (without an HMAC key) if both are
    # rewritten consistently.
    #
    # A new log gets a seq-0 ("genesis") anchor BEFORE its first record, so a
    # non-empty log never legitimately lacks an anchor: a missing anchor next
    # to a non-empty log is tampering (Phase 7 fix F2b: deleting the anchor and
    # truncating the log used to restart contained agents as ACTIVE).
    @property
    def anchor_path(self) -> Path | None:
        return None if self._path is None else self._path.with_name(
            self._path.name + ".anchor")

    def _anchor_mac(self, seq: int, digest: str) -> str | None:
        if not self._key:
            return None
        msg = _canonical({"seq": seq, "hash": digest, "alg": self.algorithm})
        return hmac.new(self._key, b"sentinel-audit-anchor-v1\n" + msg,
                        hashlib.sha256).hexdigest()

    def _read_anchor(self) -> tuple[int, str] | str | None:
        """(seq, hash), None if there is no anchor, or an error message."""
        ap = self.anchor_path
        if ap is None or not ap.exists():
            return None
        try:
            data = json.loads(ap.read_text(encoding="utf-8"))
            seq, digest = data["seq"], data["hash"]
            if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0 \
                    or not isinstance(digest, str) \
                    or (seq == 0 and digest != GENESIS_HASH):
                return "audit anchor is malformed"
            if data.get("alg") != self.algorithm:
                return (f"audit anchor uses {data.get('alg')!r} but verifier uses "
                        f"{self.algorithm!r}")
            expected = self._anchor_mac(seq, digest)
            if expected is not None and not hmac.compare_digest(
                    str(data.get("mac")), expected):
                return "audit anchor authentication failed"
            return seq, digest
        except (OSError, ValueError, KeyError, TypeError):
            return "audit anchor is unreadable"

    def _write_anchor(self, seq: int, digest: str) -> None:
        ap = self.anchor_path
        assert ap is not None
        tmp = ap.with_name(ap.name + ".tmp")
        body = json.dumps({"version": 1, "seq": seq, "hash": digest, "alg": self.algorithm,
                           "mac": self._anchor_mac(seq, digest)}, sort_keys=True)
        with tmp.open("w", encoding="utf-8", newline="") as fh:
            fh.write(body)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, ap)

    def _seal(self, reason: str) -> AuditIntegrityError:
        """Permanently disable appending and return the error to raise."""
        if self._sealed_reason is None:
            self._sealed_reason = reason
        return AuditIntegrityError(f"audit log sealed, appending disabled: {reason}")

    def _load_tip(self) -> None:
        """Verify the whole existing chain, then resume from its last record.

        Always runs before the first append, even with ``verify_on_open=False``,
        so a damaged log can be inspected but never extended.
        """
        if self._tip_loaded:
            return
        anchored = self.anchor_path is not None and self.anchor_path.exists()
        if anchored or self._has_existing_file():
            # Also covers a missing/empty log whose anchor records history.
            result = self.verify()
            if not result.ok:
                raise self._seal(
                    f"existing audit log {self._path} failed verification at "
                    f"seq {result.error_seq}: {result.reason}")
        if self._has_existing_file():
            last = self._read_last_record()
            self._seq = int(last["seq"])
            self._last_hash = str(last["hash"])
            assert self._path is not None
            self._expected_size = self._path.stat().st_size
        self._tip_loaded = True

    @property
    def sealed(self) -> bool:
        """True once tampering or a write failure has disabled appending."""
        return self._sealed_reason is not None

    @property
    def sealed_reason(self) -> str | None:
        return self._sealed_reason

    # ------------------------------------------------------------------ #
    @property
    def algorithm(self) -> str:
        """``hmac-sha256`` when keyed, otherwise ``sha256``."""
        return "hmac-sha256" if self._key else "sha256"

    @property
    def path(self) -> Path | None:
        return self._path

    def _digest(self, record: Mapping[str, Any]) -> str:
        payload = _canonical({k: record.get(k) for k in _HASHED_FIELDS})
        if self._key:
            return hmac.new(self._key, payload, hashlib.sha256).hexdigest()
        return hashlib.sha256(payload).hexdigest()

    # ------------------------------------------------------------------ #
    def record(self, event_type: str, *, agent_id: str | None = None,
               data: Mapping[str, Any] | None = None,
               severity: str | None = None) -> dict[str, Any]:
        """Append one audit record and return it (as written).

        ``data`` is redacted before hashing and writing, so secrets never
        reach the file.
        """
        payload = dict(data or {})
        if self._redact:
            payload = redact(payload)
        with self._lock:
            if self._sealed_reason is not None:
                raise AuditIntegrityError(
                    f"audit log sealed, appending disabled: {self._sealed_reason}")
            self._load_tip()  # verifies; raises and seals if the file is damaged
            rec: dict[str, Any] = {
                "seq": self._seq + 1,
                "timestamp": utc_now().isoformat(),
                "event_type": str(event_type),
                "agent_id": agent_id,
                "severity": severity,
                "data": payload,
                "prev_hash": self._last_hash,
                "alg": self.algorithm,
            }
            # Round-trip through JSON so the stored form is exactly what is hashed.
            rec = json.loads(_canonical(rec))
            rec["hash"] = self._digest(rec)
            line = json.dumps(rec, sort_keys=True, ensure_ascii=False)

            if self._path is not None:
                current = self._path.stat().st_size if self._path.exists() else 0
                if current != self._expected_size:
                    raise self._seal(
                        f"audit file changed outside Sentinel (expected "
                        f"{self._expected_size} bytes, found {current})")
                try:
                    self._path.parent.mkdir(parents=True, exist_ok=True)
                    if self._seq == 0 and not self.anchor_path.exists():
                        # New log: anchor it before its first record exists.
                        self._write_anchor(0, GENESIS_HASH)
                    # newline="" -> identical bytes on every OS.
                    with self._path.open("a", encoding="utf-8", newline="") as fh:
                        fh.write(line + "\n")
                        fh.flush()
                        os.fsync(fh.fileno())
                        self._expected_size = os.fstat(fh.fileno()).st_size
                    self._write_anchor(rec["seq"], rec["hash"])
                except OSError as exc:
                    # A partial write may have corrupted the tail: stop appending.
                    raise self._seal(f"write failed: {exc}") from exc
            else:
                self._memory.append(rec)

            self._seq = rec["seq"]
            self._last_hash = rec["hash"]
            return dict(rec)

    # ------------------------------------------------------------------ #
    def _iter_lines(self) -> Iterator[tuple[int, str]]:
        if self._path is None:
            for i, rec in enumerate(self._memory, 1):
                yield i, json.dumps(rec, sort_keys=True, ensure_ascii=False)
            return
        if not self._path.exists():
            return
        with self._path.open("r", encoding="utf-8") as fh:
            for i, line in enumerate(fh, 1):
                if line.strip():
                    yield i, line

    def _read_last_record(self) -> dict[str, Any]:
        last: str | None = None
        for _, line in self._iter_lines():
            last = line
        if last is None:
            raise AuditIntegrityError("audit log is empty")
        try:
            return json.loads(last)
        except json.JSONDecodeError as exc:
            raise AuditIntegrityError(f"last audit record is not valid JSON: {exc}") from exc

    def records(self) -> list[dict[str, Any]]:
        """Return all records (parsed). Raises on malformed lines."""
        out = []
        for lineno, line in self._iter_lines():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise AuditIntegrityError(f"line {lineno} is not valid JSON") from exc
        return out

    def verify(self) -> VerificationResult:
        """Recompute the hash chain and report the first inconsistency, if any."""
        with self._lock:
            result = self._verify_chain()
            if not result.ok or self._path is None:
                return result
            anchor = self._read_anchor()
            if anchor is None:
                if result.records_checked == 0:
                    return result               # no log yet: nothing to protect
                return VerificationResult(
                    False, result.records_checked, result.records_checked + 1,
                    f"audit anchor {self.anchor_path.name} is missing for a log with "
                    f"{result.records_checked} record(s) (anchor deleted, or a log "
                    f"written before Phase 7; see SECURITY.md)")
            if isinstance(anchor, str):
                return VerificationResult(False, result.records_checked,
                                          result.records_checked + 1, anchor)
            seq, digest = anchor
            if result.records_checked < seq:
                return VerificationResult(
                    False, result.records_checked, result.records_checked + 1,
                    f"audit log ends at seq {result.records_checked} but its anchor "
                    f"records seq {seq} (records deleted or log truncated/replaced)")
            if not hmac.compare_digest(self._hash_at(seq), digest):
                return VerificationResult(False, seq - 1, seq,
                                          f"record {seq} does not match the audit anchor "
                                          f"(log rewritten)")
            return result

    def _hash_at(self, seq: int) -> str:
        if seq == 0:
            return GENESIS_HASH
        for i, (_, line) in enumerate(self._iter_lines(), 1):
            if i == seq:
                return str(json.loads(line).get("hash"))
        return ""

    def _verify_chain(self) -> VerificationResult:
        with self._lock:
            prev = GENESIS_HASH
            expected_seq = 1
            count = 0
            for lineno, line in self._iter_lines():
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    return VerificationResult(False, count, expected_seq,
                                              f"line {lineno} is not valid JSON")
                if not isinstance(rec, dict) or "hash" not in rec:
                    return VerificationResult(False, count, expected_seq,
                                              f"line {lineno} is not an audit record")
                if rec.get("seq") != expected_seq:
                    return VerificationResult(
                        False, count, expected_seq,
                        f"sequence gap or reorder: expected {expected_seq}, "
                        f"found {rec.get('seq')!r}")
                if rec.get("alg") != self.algorithm:
                    return VerificationResult(
                        False, count, expected_seq,
                        f"record uses {rec.get('alg')!r} but verifier uses "
                        f"{self.algorithm!r} (wrong or missing HMAC key?)")
                if rec.get("prev_hash") != prev:
                    return VerificationResult(False, count, expected_seq,
                                              "prev_hash does not match previous record")
                if not hmac.compare_digest(str(rec["hash"]), self._digest(rec)):
                    return VerificationResult(False, count, expected_seq,
                                              "record hash mismatch (content modified)")
                prev = rec["hash"]
                expected_seq += 1
                count += 1
            return VerificationResult(True, count)
