"""Tests for the tamper-evident audit logger and redaction."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sentinel.audit.logger import AuditLogger
from sentinel.audit.redaction import redact, redact_text
from sentinel.exceptions import AuditIntegrityError

KEY = b"k" * 32


def _write_lines(path: Path, records: list[dict]) -> None:
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")


def _filled_log(path: Path, n: int = 5, key: bytes | None = None) -> AuditLogger:
    log = AuditLogger(path, hmac_key=key)
    for i in range(n):
        log.record("test.event", agent_id="agent-1", data={"i": i})
    return log


# ---------------------------------------------------------------- chain ----
def test_records_are_chained_and_verify(tmp_path: Path):
    log = _filled_log(tmp_path / "a.jsonl")
    recs = log.records()
    assert [r["seq"] for r in recs] == [1, 2, 3, 4, 5]
    assert recs[0]["prev_hash"] == "0" * 64
    for prev, cur in zip(recs, recs[1:]):
        assert cur["prev_hash"] == prev["hash"]
    result = log.verify()
    assert result.ok and result.records_checked == 5


def test_every_record_has_timestamp_and_agent(audit):
    rec = audit.record("x", agent_id="agent-9", data={}, severity="low")
    assert rec["timestamp"].endswith("+00:00")  # UTC
    assert rec["agent_id"] == "agent-9" and rec["severity"] == "low"


def test_modified_record_detected(tmp_path: Path):
    path = tmp_path / "a.jsonl"
    _filled_log(path)
    recs = [json.loads(l) for l in path.read_text().splitlines()]
    recs[2]["data"]["i"] = 999
    _write_lines(path, recs)
    result = AuditLogger(path, verify_on_open=False).verify()
    assert not result.ok and result.error_seq == 3 and "modified" in result.reason


def test_deleted_record_detected(tmp_path: Path):
    path = tmp_path / "a.jsonl"
    _filled_log(path)
    recs = [json.loads(l) for l in path.read_text().splitlines()]
    del recs[1]
    _write_lines(path, recs)
    result = AuditLogger(path, verify_on_open=False).verify()
    assert not result.ok and result.error_seq == 2


def test_reordered_records_detected(tmp_path: Path):
    path = tmp_path / "a.jsonl"
    _filled_log(path)
    recs = [json.loads(l) for l in path.read_text().splitlines()]
    recs[1], recs[2] = recs[2], recs[1]
    _write_lines(path, recs)
    assert not AuditLogger(path, verify_on_open=False).verify().ok


def test_garbage_line_detected(tmp_path: Path):
    path = tmp_path / "a.jsonl"
    _filled_log(path)
    with path.open("a") as fh:
        fh.write("not json\n")
    assert not AuditLogger(path, verify_on_open=False).verify().ok


def test_refuses_to_append_to_tampered_log(tmp_path: Path):
    path = tmp_path / "a.jsonl"
    _filled_log(path)
    recs = [json.loads(l) for l in path.read_text().splitlines()]
    recs[0]["agent_id"] = "someone-else"
    _write_lines(path, recs)
    with pytest.raises(AuditIntegrityError, match="failed verification"):
        AuditLogger(path)


def test_reopen_continues_chain(tmp_path: Path):
    path = tmp_path / "a.jsonl"
    _filled_log(path, 3)
    log2 = AuditLogger(path)
    rec = log2.record("after.reopen")
    assert rec["seq"] == 4
    assert log2.verify().ok and log2.verify().records_checked == 4


# ----------------------------------------------------------------- hmac ----
def test_hmac_mode_verifies_with_key(tmp_path: Path):
    path = tmp_path / "a.jsonl"
    log = _filled_log(path, key=KEY)
    assert log.algorithm == "hmac-sha256"
    assert log.verify().ok


def test_hmac_chain_fails_without_or_with_wrong_key(tmp_path: Path):
    path = tmp_path / "a.jsonl"
    _filled_log(path, key=KEY)
    assert not AuditLogger(path, verify_on_open=False).verify().ok
    assert not AuditLogger(path, hmac_key=b"x" * 32, verify_on_open=False).verify().ok


def test_attacker_recomputed_sha256_chain_fails_hmac_verification(tmp_path: Path):
    """An attacker without the key who rewrites and re-hashes the log is caught."""
    path = tmp_path / "a.jsonl"
    _filled_log(path, key=KEY)
    forged = AuditLogger(tmp_path / "forged.jsonl")  # attacker: no key
    for i in range(5):
        forged.record("test.event", agent_id="agent-1", data={"i": i})
    assert not AuditLogger(tmp_path / "forged.jsonl", hmac_key=KEY,
                           verify_on_open=False).verify().ok


def test_short_hmac_key_rejected():
    with pytest.raises(AuditIntegrityError, match="at least 32"):
        AuditLogger(None, hmac_key=b"short")


# ------------------------------------------------------------ redaction ----
@pytest.mark.parametrize("secret", [
    # The fake Anthropic and Google keys are assembled at runtime so this
    # file never contains a literal matching a real key pattern (secret
    # scanners flag those). The assembled strings still have the shape the
    # redaction rules match; they are not keys.
    "sk-" + "ant-api03-" + "FAKE_TEST_KEY_NOT_REAL_" + "0" * 12,
    "sk-proj-abcdefghijklmnopqrstuvwxyz",
    "AKIAIOSFODNN7EXAMPLE",
    "AIza" + "FAKE_TEST_KEY_NOT_REAL_" + "0" * 12,
    "ghp_" + "a" * 36,
    "Bearer abc.def.ghijklmnop",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.signaturepart",
    "jane.doe@example.org",
    "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----",
])
def test_known_secret_formats_are_redacted(secret):
    out = redact_text(f"before {secret} after")
    assert secret not in out
    assert "[REDACTED:" in out
    assert out.startswith("before ") and out.endswith(" after")


def test_sensitive_keys_redacted_recursively():
    data = {"user": "bob", "api_key": "plain-value", "nested": [{"Password": "x"}],
            "headers": {"Authorization": "whatever"}, "count": 3}
    out = redact(data)
    assert out["api_key"] == "[REDACTED]"
    assert out["nested"][0]["Password"] == "[REDACTED]"
    assert out["headers"]["Authorization"] == "[REDACTED]"
    assert out["user"] == "bob" and out["count"] == 3


def test_secrets_never_reach_the_file(tmp_path: Path):
    path = tmp_path / "a.jsonl"
    log = AuditLogger(path)
    log.record("leak.attempt", data={"note": "key is AKIAIOSFODNN7EXAMPLE",
                                     "token": "tok_live_123"})
    text = path.read_text(encoding="utf-8")
    assert "AKIAIOSFODNN7EXAMPLE" not in text and "tok_live_123" not in text
    assert log.verify().ok


def test_deeply_nested_input_does_not_crash():
    deep: dict = {}
    cur = deep
    for _ in range(500):
        cur["x"] = {}
        cur = cur["x"]
    redact(deep)  # must not raise RecursionError


def test_damaged_log_can_be_inspected_but_not_appended(tmp_path: Path):
    path = tmp_path / "a.jsonl"
    _filled_log(path, 2)
    with path.open("a") as fh:
        fh.write("not json\n")
    log = AuditLogger(path, verify_on_open=False)  # inspection mode
    assert not log.verify().ok
    with pytest.raises(AuditIntegrityError):
        log.record("should.not.be.written")
    assert path.read_text().splitlines()[-1] == "not json"


# ------------------------------------------------- Phase 2: sealing ----
def test_damage_in_middle_blocks_append_even_without_verify_on_open(tmp_path: Path):
    """Previously only the last line was checked before appending."""
    path = tmp_path / "a.jsonl"
    _filled_log(path, 4)
    recs = [json.loads(l) for l in path.read_text().splitlines()]
    recs[1]["data"]["i"] = 42  # damage a middle record, tail still valid
    _write_lines(path, recs)
    log = AuditLogger(path, verify_on_open=False)
    with pytest.raises(AuditIntegrityError, match="sealed"):
        log.record("x")
    assert log.sealed


def test_external_write_while_running_seals_logger(tmp_path: Path):
    path = tmp_path / "a.jsonl"
    log = _filled_log(path, 2)
    with path.open("a") as fh:
        fh.write('{"forged": true}\n')
    with pytest.raises(AuditIntegrityError, match="changed outside Sentinel"):
        log.record("x")
    # Sealed permanently: even after the file is "repaired", appending stays off.
    lines = path.read_text().splitlines()[:-1]
    path.write_text("\n".join(lines) + "\n")
    with pytest.raises(AuditIntegrityError, match="sealed"):
        log.record("y")
    assert log.verify().ok  # inspection still works


def test_external_truncation_while_running_seals_logger(tmp_path: Path):
    path = tmp_path / "a.jsonl"
    log = _filled_log(path, 3)
    path.write_text(path.read_text().splitlines()[0] + "\n")
    with pytest.raises(AuditIntegrityError):
        log.record("x")
    assert log.sealed


def test_new_file_starts_unsealed(tmp_path: Path):
    log = AuditLogger(tmp_path / "new.jsonl")
    assert not log.sealed
    log.record("first")
    assert log.verify().ok
