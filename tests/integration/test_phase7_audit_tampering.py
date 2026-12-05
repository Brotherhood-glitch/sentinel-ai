"""Phase 7: audit-log tampering (F2 anchor, F3 runtime blind spot, HMAC key).

Scenario used throughout: agent ``a1`` is QUARANTINED and recorded in a
file-backed audit log; the attacker's goal is a restart where ``a1`` comes
back ACTIVE. "Refused" means Sentinel does not start (``AuditIntegrityError``).

Known, documented gaps are strict ``xfail`` tests: they assert the SECURE
outcome, so if a gap gets closed the suite fails and SECURITY.md must change.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sentinel.audit.logger import AuditLogger
from sentinel.core.models import AgentState
from sentinel.core.supervisor import Supervisor, build_audit_logger
from sentinel.exceptions import AuditIntegrityError, RecoveryDeniedError
from sentinel.recovery import RecoveryManager, generate_recovery_keypair
from tests.conftest import operator_token

KEY = b"k" * 40
OTHER_KEY = b"x" * 40


def boot(cfg, path: Path, key: bytes | None = None) -> Supervisor:
    """Start Sentinel's supervisor on ``path`` like the host application does."""
    sup = Supervisor(cfg, audit=AuditLogger(path, hmac_key=key))
    sup.start()
    return sup


def refused(cfg, path: Path, key: bytes | None = None) -> str:
    with pytest.raises(AuditIntegrityError) as exc:
        boot(cfg, path, key)
    return str(exc.value)


def restored_state(cfg, path: Path, key: bytes | None = None) -> AgentState:
    sup = boot(cfg, path, key)
    try:
        return sup.register_agent("a1").state
    finally:
        sup.stop()


@pytest.fixture
def log(shipped_config, tmp_path) -> Path:
    path = tmp_path / "audit.jsonl"
    _contained_log(shipped_config, path)
    return path


def _contained_log(cfg, path: Path, key: bytes | None = None) -> None:
    sup = boot(cfg, path, key)
    sup.register_agent("a1")
    sup.register_agent("a2")
    sup.escalate_agent("a1", AgentState.QUARANTINED, "incident")
    for i in range(3):                       # records AFTER the containment
        sup.register_agent(f"later{i}")
    sup.stop()


def lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines(keepends=True)


def write(path: Path, content: list[str]) -> None:
    path.write_text("".join(content), encoding="utf-8", newline="")


def same_length_edit(path: Path, seq: int) -> None:
    """Change one character inside record ``seq`` without changing its length."""
    content = lines(path)
    rec = content[seq - 1]
    i = rec.index('"event_type": "') + len('"event_type": "')
    content[seq - 1] = rec[:i] + ("X" if rec[i] != "X" else "Y") + rec[i + 1:]
    assert len(content[seq - 1]) == len(rec)
    write(path, content)


def quarantine_seq(path: Path) -> int:
    for rec in map(json.loads, lines(path)):
        if rec["event_type"] == "agent.state_changed" and rec["agent_id"] == "a1":
            return rec["seq"]
    raise AssertionError("no quarantine record")


# ===================================================== baseline (no attack) ==
def test_baseline_untampered_log_keeps_agent_contained(shipped_config, log):
    assert (log.parent / "audit.jsonl.anchor").exists()
    assert restored_state(shipped_config, log) is AgentState.QUARANTINED


# ============================================ F3: middle edit, restart ======
def test_middle_same_length_edit_refused_on_restart(shipped_config, log):
    seq = quarantine_seq(log)
    same_length_edit(log, seq)
    msg = refused(shipped_config, log)
    assert f"seq {seq}" in msg


def test_middle_same_length_edit_refused_on_restart_hmac(shipped_config, tmp_path):
    path = tmp_path / "audit.jsonl"
    _contained_log(shipped_config, path, KEY)
    same_length_edit(path, 2)
    refused(shipped_config, path, KEY)


def test_middle_edit_while_running_is_caught_at_restart_even_after_more_appends(
        shipped_config, tmp_path):
    """F3: the running logger does not notice the edit, but the chain stays
    broken at the edited record, so the next start refuses."""
    path = tmp_path / "audit.jsonl"
    sup = boot(shipped_config, path)
    sup.register_agent("a1")
    sup.escalate_agent("a1", AgentState.QUARANTINED, "incident")
    same_length_edit(path, quarantine_seq(path))
    sup.register_agent("a3")                  # appended after the edit
    sup.stop()
    refused(shipped_config, path)


def test_middle_edit_while_running_blocks_recovery(shipped_config, tmp_path):
    """F3 mitigation: recovery re-verifies the whole chain, so an edited log
    cannot be used to release an agent while Sentinel keeps running."""
    private, public = generate_recovery_keypair()
    path = tmp_path / "audit.jsonl"
    sup = boot(shipped_config, path)
    manager = RecoveryManager(sup, public_key=public)
    sup.register_agent("a1")
    sup.escalate_agent("a1", AgentState.QUARANTINED, "incident")
    same_length_edit(path, 1)
    with pytest.raises(RecoveryDeniedError) as exc:
        manager.recover("a1", operator_token(private, "a1"))
    assert exc.value.code == "recovery.audit_invalid"
    assert sup.get_agent("a1").state is AgentState.QUARANTINED
    sup.stop()


@pytest.mark.xfail(strict=True, reason="F3 known limitation: a same-length edit in the "
                                       "middle of the log is not noticed while running")
def test_KNOWN_LIMITATION_middle_edit_seals_running_logger(shipped_config, tmp_path):
    path = tmp_path / "audit.jsonl"
    sup = boot(shipped_config, path)
    sup.register_agent("a1")
    same_length_edit(path, 1)
    with pytest.raises(AuditIntegrityError):
        sup.register_agent("a2")


def test_different_length_edit_while_running_seals(shipped_config, tmp_path):
    path = tmp_path / "audit.jsonl"
    sup = boot(shipped_config, path)
    sup.register_agent("a1")
    content = lines(path)
    content[0] = content[0].rstrip("\n") + " \n"      # one byte longer, still JSON
    write(path, content)
    with pytest.raises(AuditIntegrityError):
        sup.register_agent("a2")
    assert sup.audit.sealed


# ============================================ F2: truncation / deletion =====
def test_truncation_of_newest_records_refused(shipped_config, log):
    write(log, lines(log)[:-1])
    assert "anchor" in refused(shipped_config, log)


def test_truncation_before_the_containment_record_refused(shipped_config, log):
    """The attack F2 was about: cut the log so a1's quarantine never happened."""
    write(log, lines(log)[:quarantine_seq(log) - 1])
    refused(shipped_config, log)


def test_emptied_log_refused(shipped_config, log):
    write(log, [])
    refused(shipped_config, log)


def test_deleted_log_refused(shipped_config, log):
    log.unlink()
    refused(shipped_config, log)


def test_anchor_deletion_alone_refused(shipped_config, log):
    (log.parent / "audit.jsonl.anchor").unlink()
    assert "anchor" in refused(shipped_config, log)


def test_anchor_deletion_plus_truncation_refused(shipped_config, log):
    (log.parent / "audit.jsonl.anchor").unlink()
    write(log, lines(log)[:quarantine_seq(log) - 1])
    refused(shipped_config, log)


def test_corrupt_anchor_refused(shipped_config, log):
    (log.parent / "audit.jsonl.anchor").write_text("{not json", encoding="utf-8")
    refused(shipped_config, log)


def test_new_log_is_anchored_before_its_first_record(tmp_path):
    """F2b: the genesis anchor exists before any record, so there is no moment
    at which a non-empty log legitimately has no anchor."""
    path = tmp_path / "audit.jsonl"
    logger = AuditLogger(path)
    seen = {}
    real_open = Path.open

    def spy(self, *a, **k):
        if self == path and a and a[0] == "a":
            seen["anchor_before_first_write"] = (tmp_path / "audit.jsonl.anchor").exists()
        return real_open(self, *a, **k)

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(Path, "open", spy)
        logger.record("test.event")
    assert seen == {"anchor_before_first_write": True}


def test_crash_between_first_record_and_anchor_update_still_starts(shipped_config, tmp_path):
    """The anchor lags one record behind if the process dies between the two
    writes; that must not be mistaken for tampering."""
    path = tmp_path / "audit.jsonl"
    logger = AuditLogger(path)
    original = AuditLogger._write_anchor

    def only_genesis(self, seq, digest):       # "crash" before the seq-1 update
        if seq == 0:
            original(self, seq, digest)

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(AuditLogger, "_write_anchor", only_genesis)
        logger.record("test.event")            # record written, anchor still at seq 0
    assert json.loads((tmp_path / "audit.jsonl.anchor").read_text())["seq"] == 0
    boot(shipped_config, path).stop()


def test_genesis_anchor_with_wrong_hash_refused(shipped_config, tmp_path):
    path = tmp_path / "audit.jsonl"
    AuditLogger(path).record("test.event")
    anchor = tmp_path / "audit.jsonl.anchor"
    anchor.write_text(json.dumps({"version": 1, "seq": 0, "hash": "f" * 64,
                                  "alg": "sha256", "mac": None}), encoding="utf-8")
    refused(shipped_config, path)


@pytest.mark.xfail(strict=True, reason="residual: rolling the log AND its anchor back to "
                                       "an earlier saved copy is not detected (HMAC mode "
                                       "too); needs external anchoring")
def test_KNOWN_LIMITATION_rollback_of_log_and_anchor_detected(shipped_config, tmp_path):
    path = tmp_path / "audit.jsonl"
    anchor = tmp_path / "audit.jsonl.anchor"
    sup = boot(shipped_config, path, KEY)
    sup.register_agent("a1")
    saved_log, saved_anchor = path.read_bytes(), anchor.read_bytes()   # attacker's copy
    sup.escalate_agent("a1", AgentState.LOCKED, "incident")
    sup.stop()
    path.write_bytes(saved_log)
    anchor.write_bytes(saved_anchor)
    refused(shipped_config, path, KEY)


@pytest.mark.xfail(strict=True, reason="F2 residual: deleting BOTH the log and its anchor "
                                       "looks like a fresh install (needs external anchoring)")
def test_KNOWN_LIMITATION_deleting_log_and_anchor_detected(shipped_config, log):
    log.unlink()
    (log.parent / "audit.jsonl.anchor").unlink()
    refused(shipped_config, log)


# ============================================ F2: replacement ===============
def _other_chain(cfg, tmp_path: Path, key: bytes | None) -> Path:
    """An attacker-made, internally valid log in which a1 was never contained."""
    other = tmp_path / "forged" / "audit.jsonl"
    other.parent.mkdir()
    sup = boot(cfg, other, key)
    sup.register_agent("a1")
    sup.register_agent("a2")
    for _ in range(6):
        sup.register_agent(f"pad{_}")
    sup.stop()
    return other


def test_log_replaced_with_other_valid_chain_refused(shipped_config, log, tmp_path):
    forged = _other_chain(shipped_config, tmp_path, None)
    log.write_bytes(forged.read_bytes())             # anchor left in place
    refused(shipped_config, log)


def test_log_and_anchor_replaced_without_key_refused_in_hmac_mode(shipped_config, tmp_path):
    path = tmp_path / "audit.jsonl"
    _contained_log(shipped_config, path, KEY)
    forged = _other_chain(shipped_config, tmp_path, None)       # attacker has no key
    path.write_bytes(forged.read_bytes())
    (tmp_path / "audit.jsonl.anchor").write_bytes(
        (forged.parent / "audit.jsonl.anchor").read_bytes())
    refused(shipped_config, path, KEY)


def test_log_and_anchor_replaced_with_attacker_key_refused_in_hmac_mode(shipped_config,
                                                                         tmp_path):
    path = tmp_path / "audit.jsonl"
    _contained_log(shipped_config, path, KEY)
    forged = _other_chain(shipped_config, tmp_path, OTHER_KEY)
    path.write_bytes(forged.read_bytes())
    (tmp_path / "audit.jsonl.anchor").write_bytes(
        (forged.parent / "audit.jsonl.anchor").read_bytes())
    refused(shipped_config, path, KEY)


def test_forged_anchor_for_truncated_log_refused_in_hmac_mode(shipped_config, tmp_path):
    path = tmp_path / "audit.jsonl"
    _contained_log(shipped_config, path, KEY)
    keep = quarantine_seq(path) - 1
    content = lines(path)[:keep]
    write(path, content)
    last = json.loads(content[-1])
    anchor = tmp_path / "audit.jsonl.anchor"
    data = json.loads(anchor.read_text(encoding="utf-8"))
    data.update(seq=last["seq"], hash=last["hash"])              # MAC cannot be redone
    anchor.write_text(json.dumps(data), encoding="utf-8")
    assert "authentication" in refused(shipped_config, path, KEY)


@pytest.mark.xfail(strict=True, reason="documented residual: in SHA-256 mode an attacker "
                                       "with write access can rewrite log AND anchor")
def test_KNOWN_LIMITATION_sha256_log_and_anchor_replaced_detected(shipped_config, log,
                                                                   tmp_path):
    forged = _other_chain(shipped_config, tmp_path, None)
    log.write_bytes(forged.read_bytes())
    (log.parent / "audit.jsonl.anchor").write_bytes(
        (forged.parent / "audit.jsonl.anchor").read_bytes())
    refused(shipped_config, log)


# ============================================ missing / wrong HMAC key =====
def test_hmac_log_refused_when_key_missing(shipped_config, tmp_path):
    path = tmp_path / "audit.jsonl"
    _contained_log(shipped_config, path, KEY)
    msg = refused(shipped_config, path, None)
    assert "hmac" in msg.lower() or "key" in msg.lower()


def test_hmac_log_refused_with_wrong_key(shipped_config, tmp_path):
    path = tmp_path / "audit.jsonl"
    _contained_log(shipped_config, path, KEY)
    refused(shipped_config, path, OTHER_KEY)


def test_hmac_log_accepted_with_correct_key(shipped_config, tmp_path):
    path = tmp_path / "audit.jsonl"
    _contained_log(shipped_config, path, KEY)
    assert restored_state(shipped_config, path, KEY) is AgentState.QUARANTINED


def test_unset_hmac_env_var_does_not_silently_downgrade_an_hmac_log(
        shipped_config, tmp_path, monkeypatch):
    """The production path: the key comes from SENTINEL_AUDIT_HMAC_KEY. If the
    variable disappears, Sentinel falls back to SHA-256 for a NEW log, but an
    existing HMAC log is refused rather than continued without its key."""
    import dataclasses
    path = tmp_path / "audit.jsonl"
    audit_settings = dataclasses.replace(shipped_config.settings.audit, path=str(path))
    cfg = dataclasses.replace(shipped_config, settings=dataclasses.replace(
        shipped_config.settings, audit=audit_settings))
    monkeypatch.setenv(audit_settings.hmac_key_env, KEY.decode())
    sup = Supervisor(cfg, audit=build_audit_logger(cfg))
    sup.start()
    sup.register_agent("a1")
    sup.escalate_agent("a1", AgentState.LOCKED, "incident")
    sup.stop()
    assert sup.audit.algorithm == "hmac-sha256"

    monkeypatch.delenv(audit_settings.hmac_key_env)
    with pytest.raises(AuditIntegrityError):
        Supervisor(cfg, audit=build_audit_logger(cfg)).start()


def test_anchor_alone_cannot_be_downgraded_to_sha256(shipped_config, tmp_path):
    """Strip the MAC and relabel the anchor as SHA-256: refused in HMAC mode."""
    path = tmp_path / "audit.jsonl"
    _contained_log(shipped_config, path, KEY)
    anchor = tmp_path / "audit.jsonl.anchor"
    data = json.loads(anchor.read_text(encoding="utf-8"))
    data.update(alg="sha256", mac=None)
    anchor.write_text(json.dumps(data), encoding="utf-8")
    refused(shipped_config, path, KEY)
