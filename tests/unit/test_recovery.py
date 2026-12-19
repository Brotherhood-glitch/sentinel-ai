"""Unit tests for recovery tokens and the Recovery Manager.

All keys are generated per test run; no real credentials are used.
"""

from __future__ import annotations

import json
import shutil

import pytest

from sentinel.audit.logger import AuditLogger
from sentinel.containment import ContainmentEngine, InMemoryCredentialStore
from sentinel.containment.pending import PendingOperations
from sentinel.core.config import load_config
from sentinel.core.models import AgentState, EventType
from sentinel.core.supervisor import Supervisor
from sentinel.exceptions import ConfigError, InvalidStateTransitionError, RecoveryDeniedError
from sentinel.recovery import (
    RecoveryManager,
    create_recovery_token,
    generate_recovery_keypair,
    load_public_key,
    verify_recovery_token,
)
from sentinel.recovery.tokens import _b64d, _b64e
from tests.conftest import CONFIG_DIR

NOW = 1_800_000_000


class Clock:
    def __init__(self, t: float = NOW) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


@pytest.fixture(scope="module")
def keys() -> tuple[str, str]:
    return generate_recovery_keypair()


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def setup(supervisor, keys, clock):
    supervisor.register_agent("a1")
    store = InMemoryCredentialStore()
    engine = ContainmentEngine(supervisor, integrations=[store])
    manager = RecoveryManager(supervisor, public_key=keys[1], clock=clock)
    return supervisor, engine, manager, store


def token(keys, agent="a1", now=NOW, **kw) -> str:
    kw.setdefault("operator", "oncall-operator")
    kw.setdefault("reason", "incident reviewed")
    return create_recovery_token(keys[0], agent, now=now, **kw)


def denied(manager, agent, tok, code):
    with pytest.raises(RecoveryDeniedError) as exc:
        manager.recover(agent, tok)
    assert exc.value.code == f"recovery.{code}", str(exc.value)
    return exc.value


def denial_records(sup):
    return [r for r in sup.audit.records() if r["event_type"] == "recovery.denied"]


# ================================================================ tokens ===
def test_keypair_and_roundtrip(keys):
    pub = load_public_key(keys[1])
    auth = verify_recovery_token(token(keys), pub, agent_id="a1", now=NOW + 10,
                                 max_age_seconds=300)
    assert auth.agent_id == "a1" and auth.operator == "oncall-operator"
    assert len(auth.nonce) == 32


def test_each_token_has_a_unique_nonce(keys):
    pub = load_public_key(keys[1])
    nonces = {verify_recovery_token(token(keys), pub, agent_id="a1", now=NOW,
                                    max_age_seconds=300).nonce for _ in range(20)}
    assert len(nonces) == 20


@pytest.mark.parametrize("bad", ["", "abc", "A" * 40, "A" * 48, "not base64!!"])
def test_bad_public_keys_rejected(bad):
    with pytest.raises(ConfigError):
        load_public_key(bad)


@pytest.mark.parametrize("kwargs", [
    {"operator": "bad operator!"}, {"reason": ""}, {"reason": "x" * 501},
    {"ttl_seconds": 5}, {"ttl_seconds": 10 ** 6}, {"restore_state": "locked"},
])
def test_create_token_validates_arguments(keys, kwargs):
    with pytest.raises(ConfigError):
        token(keys, **kwargs)


def test_create_token_rejects_bad_agent_id(keys):
    with pytest.raises(ConfigError):
        token(keys, agent="../etc")


def _tamper(tok: str, **changes) -> str:
    prefix, body, sig = tok.split(".")
    payload = json.loads(_b64d(body))
    payload.update(changes)
    new_body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return f"{prefix}.{_b64e(new_body)}.{sig}"


# ============================================== manager: denials (req. 9) ===
def test_recovery_without_authorization_denied(setup):
    sup, engine, manager, _ = setup
    engine.emergency("a1", "x")
    for missing in (None, "", 123):
        denied(manager, "a1", missing, "missing_authorization")
    assert sup.get_agent("a1").state is AgentState.LOCKED


@pytest.mark.parametrize("tok", ["garbage", "srt1.a.b.c", "srt2.e30.AA", "srt1.!!!.???",
                                 "srt1." + "A" * 5000 + ".x"])
def test_malformed_tokens_denied(setup, tok):
    sup, engine, manager, _ = setup
    engine.quarantine("a1", "x")
    denied(manager, "a1", tok, "malformed_token")
    assert sup.get_agent("a1").state is AgentState.QUARANTINED


def test_token_signed_by_another_key_denied(setup):
    sup, engine, manager, _ = setup
    engine.emergency("a1", "x")
    attacker_keys = generate_recovery_keypair()
    denied(manager, "a1", token(attacker_keys), "bad_signature")
    assert sup.get_agent("a1").state is AgentState.LOCKED


@pytest.mark.parametrize("change", [
    {"agent_id": "a2"}, {"expires_at": NOW + 86000}, {"restore_state": "active"},
    {"operator": "someone-else"},
])
def test_tampered_tokens_denied(setup, keys, change):
    _, engine, manager, _ = setup
    engine.emergency("a1", "x")
    denied(manager, "a1", _tamper(token(keys), **change), "bad_signature")


def test_token_for_other_agent_denied(setup, keys):
    sup, engine, manager, _ = setup
    sup.register_agent("a2")
    engine.emergency("a1", "x")
    denied(manager, "a1", token(keys, agent="a2"), "wrong_agent")


def test_expired_token_denied(setup, keys, clock):
    _, engine, manager, _ = setup
    engine.emergency("a1", "x")
    tok = token(keys, ttl_seconds=60)
    clock.t = NOW + 61
    denied(manager, "a1", tok, "expired")


def test_future_token_denied(setup, keys):
    _, engine, manager, _ = setup
    engine.emergency("a1", "x")
    denied(manager, "a1", token(keys, now=NOW + 3600), "not_yet_valid")


def test_overlong_token_lifetime_denied(setup, keys):
    _, engine, manager, _ = setup
    engine.emergency("a1", "x")
    denied(manager, "a1", token(keys, ttl_seconds=3600), "token_lifetime")  # max 300


def test_recovery_not_configured_denies_everything(supervisor, keys, clock):
    supervisor.register_agent("a1")
    engine = ContainmentEngine(supervisor)
    manager = RecoveryManager(supervisor, clock=clock)   # env var not set
    assert not manager.configured
    engine.emergency("a1", "x")
    denied(manager, "a1", token(keys), "not_configured")


def test_public_key_read_from_configured_env_var(supervisor, keys, clock, monkeypatch):
    monkeypatch.setenv("SENTINEL_RECOVERY_PUBLIC_KEY", keys[1])
    supervisor.register_agent("a1")
    engine = ContainmentEngine(supervisor)
    manager = RecoveryManager(supervisor, clock=clock)
    engine.emergency("a1", "x")
    assert manager.recover("a1", token(keys)).to_state == "monitored"


def test_malformed_env_public_key_is_config_error(supervisor, monkeypatch):
    monkeypatch.setenv("SENTINEL_RECOVERY_PUBLIC_KEY", "not-a-key")
    with pytest.raises(ConfigError):
        RecoveryManager(supervisor)


def test_only_one_recovery_manager(setup, keys):
    sup = setup[0]
    with pytest.raises(InvalidStateTransitionError):
        RecoveryManager(sup, public_key=keys[1])


def test_not_contained_agent_denied(setup, keys):
    _, _, manager, _ = setup
    denied(manager, "a1", token(keys), "not_contained")


def test_unknown_agent_denied(setup, keys):
    _, _, manager, _ = setup
    denied(manager, "ghost", token(keys, agent="ghost"), "unknown_agent")


def test_replayed_token_denied(setup, keys):
    sup, engine, manager, _ = setup
    engine.emergency("a1", "x")
    tok = token(keys)
    manager.recover("a1", tok)
    engine.emergency("a1", "second incident")
    denied(manager, "a1", tok, "replayed")
    assert sup.get_agent("a1").state is AgentState.LOCKED


def test_recovery_from_inside_supervised_tool_call_denied(setup, keys):
    """An agent's tool code runs with a cancellation token set; recovery from there
    is refused even with a valid token (e.g. one it found in a file)."""
    sup, engine, manager, _ = setup
    engine.quarantine("a1", "x")
    pending = PendingOperations()
    _, ctx = pending.start("a1", "op", "some_tool")
    try:
        denied(manager, "a1", token(keys), "from_supervised_context")
    finally:
        pending.finish("op", ctx)
    assert sup.get_agent("a1").state is AgentState.QUARANTINED


def test_every_denial_is_audited_without_the_token(setup, keys):
    sup, engine, manager, _ = setup
    engine.emergency("a1", "x")
    tok = token(generate_recovery_keypair())
    denied(manager, "a1", tok, "bad_signature")
    rec = denial_records(sup)[-1]
    assert rec["agent_id"] == "a1" and rec["data"]["code"] == "recovery.bad_signature"
    assert tok not in json.dumps(rec)
    assert len(rec["data"]["request_fingerprint"]) == 16   # hash prefix, not the token


def test_denial_with_malformed_agent_id_still_audited(setup):
    sup, _, manager, _ = setup
    with pytest.raises(RecoveryDeniedError):
        manager.recover("../../evil", "x")
    assert denial_records(sup)[-1]["agent_id"] is None


# ======================================== security configuration checks ===
@pytest.fixture
def disk_setup(tmp_path, keys, clock):
    """A supervisor whose config comes from a private copy of config/."""
    cfg_dir = tmp_path / "config"
    shutil.copytree(CONFIG_DIR, cfg_dir)
    cfg = load_config(cfg_dir / "settings.yaml", cfg_dir / "policies.yaml")
    sup = Supervisor(cfg, audit=AuditLogger(tmp_path / "audit.jsonl"))
    sup.start()
    sup.register_agent("a1")
    engine = ContainmentEngine(sup)
    manager = RecoveryManager(sup, public_key=keys[1], clock=clock)
    engine.emergency("a1", "x")
    return sup, manager, cfg_dir


def test_recovery_denied_if_config_changed_on_disk(disk_setup, keys):
    sup, manager, cfg_dir = disk_setup
    p = cfg_dir / "settings.yaml"
    p.write_text(p.read_text().replace("auto_quarantine_at: high",
                                       "auto_quarantine_at: critical"))
    denied(manager, "a1", token(keys), "config_changed")
    assert sup.get_agent("a1").state is AgentState.LOCKED


def test_recovery_denied_if_config_invalid_on_disk(disk_setup, keys):
    sup, manager, cfg_dir = disk_setup
    (cfg_dir / "policies.yaml").write_text("version: 1\nunknown_key: true\n")
    denied(manager, "a1", token(keys), "config_invalid")
    assert sup.get_agent("a1").state is AgentState.LOCKED


def test_recovery_denied_if_duplicate_key_added_on_disk(disk_setup, keys):
    """Fail closed: the last value equals the running config, so the parsed data
    and fingerprint are unchanged, but the file is ambiguous and is refused."""
    sup, manager, cfg_dir = disk_setup
    p = cfg_dir / "policies.yaml"
    text = p.read_text(encoding="utf-8")
    assert text.count("default_action: deny\n") == 1
    p.write_text(text.replace("default_action: deny\n",
                              "default_action: allow\ndefault_action: deny\n"),
                 encoding="utf-8")
    err = denied(manager, "a1", token(keys), "config_invalid")
    assert "duplicate key 'default_action'" in str(err)
    assert sup.get_agent("a1").state is AgentState.LOCKED


def test_recovery_denied_if_audit_log_tampered(disk_setup, keys, tmp_path):
    sup, manager, _ = disk_setup
    log = tmp_path / "audit.jsonl"
    data = log.read_bytes()
    assert b'"reason": "x"' in data
    # Same length, different content: only the hash chain can notice.
    log.write_bytes(data.replace(b'"reason": "x"', b'"reason": "y"', 1))
    denied(manager, "a1", token(keys), "audit_invalid")
    assert sup.get_agent("a1").state is AgentState.LOCKED


def test_recovery_succeeds_with_unchanged_disk_config(disk_setup, keys):
    sup, manager, _ = disk_setup
    assert manager.recover("a1", token(keys)).to_state == "monitored"
    assert sup.audit.verify().ok


# ================================================ successful recovery =====
def test_successful_recovery_after_verification(setup, keys):
    sup, engine, manager, store = setup
    store.issue("a1", "api", "fake-test-credential")
    engine.emergency("a1", "incident")
    assert store.is_revoked("a1")
    result = manager.recover("a1", token(keys))
    assert result.from_state == "locked" and result.to_state == "monitored"
    assert sup.get_agent("a1").state is AgentState.MONITORED   # not straight to ACTIVE
    assert engine.hold("a1") is None
    assert store.is_revoked("a1")                               # not auto-restored
    assert any("re-provision" in n for n in result.notes)
    recs = sup.audit.records()
    change = [r for r in recs if r["event_type"] == "agent.state_changed"][-1]
    assert change["data"]["authorized_recovery"] is True
    assert change["data"]["operator"] == "oncall-operator"
    completed = [r for r in recs if r["event_type"] == EventType.RECOVERY_COMPLETED.value]
    assert len(completed) == 1 and completed[0]["data"]["nonce"] == result.nonce
    assert sup.audit.verify().ok


def test_recovery_from_quarantine_lifts_suspension(setup, keys):
    sup, engine, manager, store = setup
    store.issue("a1", "api", "fake-test-credential")
    engine.quarantine("a1", "x")
    manager.recover("a1", token(keys))
    assert store.get("a1", "api") == "fake-test-credential"


def test_token_cannot_request_less_restrictive_state(setup, keys):
    sup, engine, manager, _ = setup
    engine.emergency("a1", "x")
    manager.recover("a1", token(keys, restore_state="active"))
    assert sup.get_agent("a1").state is AgentState.MONITORED   # config says monitored


def test_recovery_not_applied_if_it_cannot_be_recorded(setup, keys, audit, monkeypatch):
    sup, engine, manager, _ = setup
    engine.emergency("a1", "x")

    def broken(*a, **k):
        raise OSError("disk full")

    with monkeypatch.context() as m:
        m.setattr(audit, "record", broken)
        m.setattr(audit, "verify", lambda: type("R", (), {"ok": True})())
        with pytest.raises(RecoveryDeniedError) as exc:
            manager.recover("a1", token(keys))
    assert exc.value.code == "recovery.not_recorded"
    assert sup.get_agent("a1").state is AgentState.LOCKED


def test_recovered_agent_can_be_contained_again(setup, keys):
    sup, engine, manager, store = setup
    engine.emergency("a1", "first")
    manager.recover("a1", token(keys))
    res = engine.emergency("a1", "second")
    assert res.success and sup.get_agent("a1").state is AgentState.LOCKED
    assert store.revoke_calls == 2        # a NEW incident runs the actions again
