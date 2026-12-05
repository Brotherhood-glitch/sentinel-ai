"""``python -m sentinel`` - the Sentinel command line.

Two kinds of commands, clearly separated:

READ-ONLY (never write the audit log or configuration, never create files):
    status, agents list, incidents list, audit, config validate, test,
    restoration-plan, recovery verify

SECURITY ACTIONS (create key material or an authorization; ask for
confirmation):
    recovery keygen, recovery sign

The CLI is a separate process from your application. No CLI command changes
the state of an agent in a running Sentinel. A signed recovery token only
takes effect when your application passes it to ``Sentinel.recover()`` /
``RecoveryManager.recover()``, which runs every recovery check.

Exit codes: see :class:`ExitCode`.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import time
from enum import IntEnum
from pathlib import Path
from typing import Any, NoReturn

import click

import sentinel
from sentinel.core.config import SentinelConfig, load_config
from sentinel.core.models import AgentState
from sentinel.exceptions import ConfigError, RecoveryDeniedError


class ExitCode(IntEnum):
    OK = 0
    FAILED = 1            # a check failed / action refused
    USAGE = 2             # bad command-line usage (click's convention)
    CONFIG_INVALID = 3
    AUDIT_DAMAGED = 4     # audit log missing integrity / unverifiable
    KEY_ERROR = 5         # key missing, unreadable or malformed


READ_ONLY = "[read-only]"
SECURITY_ACTION = "[SECURITY ACTION]"


# ------------------------------------------------------------------ helpers --
def _fail(message: str, code: ExitCode) -> NoReturn:
    click.echo(f"error: {message}", err=True)
    raise click.exceptions.Exit(int(code))


def _config(ctx: click.Context) -> SentinelConfig:
    opts = ctx.obj
    try:
        return load_config(opts["settings"], opts["policies"])
    except ConfigError as exc:
        _fail(f"configuration is invalid: {exc}", ExitCode.CONFIG_INVALID)


def _audit_view(ctx: click.Context, config: SentinelConfig):
    from sentinel.cli.audit_view import open_audit_view
    try:
        return open_audit_view(config, ctx.obj["audit_log"])
    except (ValueError, OSError) as exc:
        _fail(str(exc), ExitCode.AUDIT_DAMAGED)


def _warn_damaged(view) -> None:
    v = view.verification
    click.echo(f"WARNING: audit log failed verification at seq {v.error_seq}: {v.reason}. "
               f"Only the {len(view.verified_records)} verified record(s) are used; "
               f"{view.unverified_lines} line(s) after that are ignored. Sentinel will "
               f"refuse to start on this log and agent recovery is denied.", err=True)


def _emit_json(data: Any) -> None:
    click.echo(json.dumps(data, indent=2, sort_keys=True, default=str))


def _write_new_secret_file(path: Path, text: str) -> None:
    """Create a NEW file readable only by the owner (never overwrite)."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        _fail(f"{path} already exists; refusing to overwrite", ExitCode.FAILED)
    except OSError as exc:
        _fail(f"cannot create {path}: {exc.strerror}", ExitCode.FAILED)
    with os.fdopen(fd, "wb") as fh:
        fh.write((text + "\n").encode("ascii"))


def _read_secret(file_opt: str | None, use_stdin: bool, what: str) -> str:
    """Read a key/token from a file or stdin. The value is never echoed."""
    if bool(file_opt) == bool(use_stdin):
        _fail(f"give exactly one of --{what}-file or --{what}-stdin", ExitCode.USAGE)
    if use_stdin:
        value = sys.stdin.readline().strip()
    else:
        path = Path(file_opt)  # type: ignore[arg-type]
        try:
            value = path.read_text(encoding="ascii").strip()
        except (OSError, UnicodeDecodeError) as exc:
            reason = exc.strerror if isinstance(exc, OSError) else "not ASCII text"
            _fail(f"cannot read {what} file {path}: {reason}",
                  ExitCode.KEY_ERROR if "key" in what else ExitCode.FAILED)
        if what == "private-key" and os.name == "posix":
            mode = path.stat().st_mode
            if mode & (stat.S_IRWXG | stat.S_IRWXO):
                click.echo(f"WARNING: {path} is accessible by other users "
                           f"(chmod 600 recommended)", err=True)
    if not value:
        _fail(f"{what} is empty", ExitCode.KEY_ERROR if "key" in what else ExitCode.FAILED)
    return value


# --------------------------------------------------------------------- root --
@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(sentinel.__version__, prog_name="sentinel")
@click.option("--settings", "settings", type=click.Path(dir_okay=False), default=None,
              help="settings.yaml (default: $SENTINEL_SETTINGS_FILE, then built-in defaults).")
@click.option("--policies", "policies", type=click.Path(dir_okay=False), default=None,
              help="policies.yaml (default: $SENTINEL_POLICIES_FILE, then built-in defaults).")
@click.option("--audit-log", "audit_log", type=click.Path(dir_okay=False), default=None,
              help="Audit log to read (default: settings.audit.path).")
@click.pass_context
def cli(ctx: click.Context, settings: str | None, policies: str | None,
        audit_log: str | None) -> None:
    """Sentinel AI - deterministic security supervisor for AI agents.

    \b
    Read-only commands never modify the audit log or configuration:
      status, agents list, incidents list, audit, config validate, test,
      restoration-plan, recovery verify
    Security actions create key material or recovery authorizations and
    ask for confirmation:
      recovery keygen, recovery sign

    \b
    Exit codes: 0 ok, 1 check failed / refused, 2 usage error,
                3 invalid configuration, 4 damaged audit log, 5 key error.
    """
    ctx.obj = {"settings": settings, "policies": policies, "audit_log": audit_log}


# -------------------------------------------------------------- read-only --
@cli.command(help=f"{READ_ONLY} Configuration, audit-log integrity and agent summary.")
@click.option("--json", "as_json", is_flag=True, help="Machine-readable output.")
@click.pass_context
def status(ctx: click.Context, as_json: bool) -> None:
    config = _config(ctx)
    view = _audit_view(ctx, config)
    agents = view.agents()
    counts = {s.value: 0 for s in AgentState}
    for h in agents.values():
        counts[h.state.value] += 1
    key_env = config.settings.recovery.authorization_public_key_env
    recovery = "not configured"
    if os.environ.get(key_env):
        from sentinel.recovery.tokens import load_public_key
        try:
            load_public_key(os.environ[key_env])
            recovery = "public key configured"
        except ConfigError:
            recovery = f"INVALID public key in {key_env}"
    data = {
        "version": sentinel.__version__,
        "config": {"valid": True, "settings_source": config.settings_source,
                   "policies_source": config.policies_source,
                   "settings_fingerprint": config.settings_fingerprint,
                   "policies_fingerprint": config.policies_fingerprint},
        "audit": {"path": str(view.path), "exists": view.exists, "algorithm": view.algorithm,
                  "verified": view.ok, "records_verified": len(view.verified_records),
                  "unverified_lines": view.unverified_lines,
                  "error": None if view.ok else {"seq": view.verification.error_seq,
                                                 "reason": view.verification.reason}},
        "agents": counts,
        "contained_agents": sorted(a for a, h in agents.items() if h.state.is_contained),
        "recovery": recovery,
        "note": "status reflects the audit log; a running application may be ahead of "
                "the last record it wrote",
    }
    if as_json:
        _emit_json(data)
    else:
        click.echo(f"Sentinel AI {sentinel.__version__}")
        click.echo(f"Configuration : valid ({config.settings_source}, "
                   f"{config.policies_source})")
        if not view.exists:
            click.echo(f"Audit log     : {view.path} (does not exist yet)")
        else:
            state = "VERIFIED" if view.ok else "FAILED VERIFICATION"
            click.echo(f"Audit log     : {view.path} [{view.algorithm}] {state}, "
                       f"{len(view.verified_records)} verified record(s)")
        click.echo("Agents        : " + ", ".join(f"{k} {v}" for k, v in counts.items()))
        if data["contained_agents"]:
            click.echo("Contained     : " + ", ".join(data["contained_agents"]))
        click.echo(f"Recovery      : {recovery}")
    if not view.ok:
        _warn_damaged(view)
        raise click.exceptions.Exit(int(ExitCode.AUDIT_DAMAGED))


@cli.group(help="Agents recorded in the audit log.")
def agents() -> None:
    pass


@agents.command("list", help=f"{READ_ONLY} Agents and their last recorded state.")
@click.option("--state", type=click.Choice([s.value for s in AgentState]), default=None,
              help="Only agents in this state.")
@click.option("--json", "as_json", is_flag=True, help="Machine-readable output.")
@click.pass_context
def agents_list(ctx: click.Context, state: str | None, as_json: bool) -> None:
    config = _config(ctx)
    view = _audit_view(ctx, config)
    rows = [h for h in sorted(view.agents().values(), key=lambda h: h.agent_id)
            if state is None or h.state.value == state]
    if as_json:
        _emit_json([h.to_dict() for h in rows])
    elif not rows:
        click.echo("No agents recorded.")
    else:
        click.echo(f"{'AGENT':<32} {'STATE':<12} {'BLOCKED':>7} {'INCIDENTS':>9}  REASON")
        for h in rows:
            click.echo(f"{h.agent_id:<32} {h.state.value:<12} {h.blocked_operations:>7} "
                       f"{h.incidents:>9}  {h.reason[:60]}")
    if not view.ok:
        _warn_damaged(view)
        raise click.exceptions.Exit(int(ExitCode.AUDIT_DAMAGED))


@cli.group(help="Security incidents recorded in the audit log.")
def incidents() -> None:
    pass


@incidents.command("list", help=f"{READ_ONLY} Containment, recovery, alerts, cancelled "
                                f"operations and blocked operations at/above a severity.")
@click.option("--agent", default=None, help="Only this agent.")
@click.option("--min-severity", type=click.Choice(["low", "moderate", "high", "critical"]),
              default="high", show_default=True,
              help="Minimum severity for blocked-operation incidents.")
@click.option("--limit", type=click.IntRange(1, 10000), default=50, show_default=True,
              help="Show the most recent N.")
@click.option("--json", "as_json", is_flag=True, help="Machine-readable output.")
@click.pass_context
def incidents_list(ctx: click.Context, agent: str | None, min_severity: str, limit: int,
                   as_json: bool) -> None:
    config = _config(ctx)
    view = _audit_view(ctx, config)
    found = view.incidents(min_severity=min_severity, agent=agent)[-limit:]
    if as_json:
        _emit_json(found)
    elif not found:
        click.echo("No incidents recorded.")
    else:
        for rec in found:
            click.echo(_summarize(rec))
    if not view.ok:
        _warn_damaged(view)
        raise click.exceptions.Exit(int(ExitCode.AUDIT_DAMAGED))


def _summarize(rec: dict[str, Any]) -> str:
    data = rec.get("data") or {}
    et = rec.get("event_type")
    if et == "containment.applied":
        detail = (f"{data.get('level')} ({data.get('trigger')}) "
                  f"success={data.get('success')}: {data.get('reason')}")
    elif et == "security.decision":
        rules = ",".join(r.get("rule_id", "?") for r in data.get("reasons", []))
        detail = f"blocked {data.get('kind')} {data.get('tool_name') or ''} [{rules}]"
    elif et == "recovery.denied":
        detail = str(data.get("code"))
    elif et == "recovery.completed":
        detail = (f"{data.get('from_state')} -> {data.get('to_state')} "
                  f"by {data.get('operator')}")
    elif et == "operation.cancelled":
        detail = f"{data.get('tool_name')} executed={data.get('tool_executed')}"
    else:
        detail = str(data.get("rule_id") or data.get("reason") or "")
    return (f"#{rec.get('seq'):<6} {str(rec.get('timestamp'))[:19]}  {et:<20} "
            f"{str(rec.get('agent_id') or '-'):<24} {str(rec.get('severity') or '-'):<9} "
            f"{detail}")


@cli.command(help=f"{READ_ONLY} Verify the audit log's hash chain and show recent records.")
@click.option("--tail", type=click.IntRange(0, 10000), default=20, show_default=True,
              help="Number of most recent verified records to show.")
@click.option("--json", "as_json", is_flag=True, help="Machine-readable output.")
@click.pass_context
def audit(ctx: click.Context, tail: int, as_json: bool) -> None:
    config = _config(ctx)
    view = _audit_view(ctx, config)
    recent = list(view.verified_records[-tail:]) if tail else []
    if as_json:
        _emit_json({"path": str(view.path), "exists": view.exists, "verified": view.ok,
                    "algorithm": view.algorithm,
                    "records_verified": len(view.verified_records),
                    "unverified_lines": view.unverified_lines,
                    "error": None if view.ok else {"seq": view.verification.error_seq,
                                                   "reason": view.verification.reason},
                    "records": recent})
    else:
        if not view.exists:
            click.echo(f"{view.path}: does not exist (nothing recorded yet)")
        else:
            click.echo(f"{view.path} [{view.algorithm}]: "
                       + (f"OK, {len(view.verified_records)} record(s) verified" if view.ok
                          else "FAILED VERIFICATION"))
        for rec in recent:
            click.echo(_summarize(rec))
    if not view.ok:
        _warn_damaged(view)
        raise click.exceptions.Exit(int(ExitCode.AUDIT_DAMAGED))


@cli.command("restoration-plan", help=f"{READ_ONLY} Which agents must be contained again "
             "when moving to a NEW audit log (e.g. after the old one was damaged). Prints a "
             "plan and a Python snippet to apply it; changes nothing.")
@click.option("--json", "as_json", is_flag=True, help="Machine-readable output.")
@click.pass_context
def restoration_plan(ctx: click.Context, as_json: bool) -> None:
    from sentinel.cli.restoration import build_plan, python_snippet
    config = _config(ctx)
    view = _audit_view(ctx, config)
    plan = build_plan(view, config.policies.agents)
    if as_json:
        _emit_json({"old_log": view.path.name, "verified": view.ok,
                    "records_verified": len(view.verified_records),
                    "unverified_lines": view.unverified_lines,
                    "plan": [e.to_dict() for e in plan]})
    else:
        if not view.exists:
            click.echo(f"{view.path}: does not exist - nothing to restore.")
        else:
            click.echo(f"Old log {view.path.name}: " + (
                "verified" if view.ok else
                f"DAMAGED - {len(view.verified_records)} verified record(s), "
                f"{view.unverified_lines} unverified line(s)"))
        if not plan:
            click.echo("No agent needs to be contained again.")
        else:
            click.echo(f"\n{'AGENT':<32} {'ACTION':<11} BASIS")
            for e in plan:
                shown = e.agent_id if e.agent_id.isprintable() else repr(e.agent_id)
                click.echo(f"{shown[:32]:<32} {e.action:<11} {e.basis}")
            click.echo("\n" + python_snippet(plan, view.path.name))
            click.echo("Afterwards, release each agent only after review, with a signed "
                       "recovery token (python -m sentinel recovery sign ...).")
    if view.exists and not view.ok:
        _warn_damaged(view)
        raise click.exceptions.Exit(int(ExitCode.AUDIT_DAMAGED))


@cli.group(help="Configuration commands.")
def config() -> None:
    pass


@config.command("validate", help=f"{READ_ONLY} Load and strictly validate settings and "
                                 f"policies. Exit code 3 if invalid.")
@click.option("--json", "as_json", is_flag=True, help="Machine-readable output.")
@click.pass_context
def config_validate(ctx: click.Context, as_json: bool) -> None:
    cfg = _config(ctx)
    c = cfg.settings.containment
    data = {"valid": True, "settings_source": cfg.settings_source,
            "policies_source": cfg.policies_source,
            "settings_fingerprint": cfg.settings_fingerprint,
            "policies_fingerprint": cfg.policies_fingerprint,
            "declared_agents": sorted(cfg.policies.agents),
            "containment": {"automatic": c.automatic,
                            "auto_quarantine_at": c.auto_quarantine_at,
                            "auto_emergency_at": c.auto_emergency_at,
                            "emergency_min_independent_signals":
                                c.emergency_min_independent_signals,
                            "trigger_on": list(c.trigger_on),
                            "allow_process_termination": c.allow_process_termination}}
    if as_json:
        _emit_json(data)
        return
    click.echo("Configuration is valid.")
    click.echo(f"  settings : {cfg.settings_source}  sha256 {cfg.settings_fingerprint[:16]}")
    click.echo(f"  policies : {cfg.policies_source}  sha256 {cfg.policies_fingerprint[:16]}")
    click.echo(f"  agents   : {', '.join(data['declared_agents']) or '(none declared)'}")
    click.echo(f"  containment: automatic={c.automatic}, quarantine at {c.auto_quarantine_at}, "
               f"emergency at {c.auto_emergency_at} with >= "
               f"{c.emergency_min_independent_signals} independent signals, "
               f"process termination {'ALLOWED' if c.allow_process_termination else 'off'}")


@cli.command("test", help=f"{READ_ONLY} Built-in self-test of Sentinel's enforcement, run "
                          f"in memory with simulated agents. Touches no files. Exit 1 if "
                          f"any check fails.")
@click.option("--json", "as_json", is_flag=True, help="Machine-readable output.")
def self_test(as_json: bool) -> None:
    from sentinel.cli.selftest import run_self_test
    results = run_self_test()
    failed = [r for r in results if not r.passed]
    if as_json:
        _emit_json([{"check": r.name, "passed": r.passed, "detail": r.detail}
                    for r in results])
    else:
        for r in results:
            click.echo(f"{'PASS' if r.passed else 'FAIL'}  {r.name:<24} {r.detail}")
        click.echo(f"\n{len(results) - len(failed)}/{len(results)} checks passed. "
                   f"(Uses built-in settings and a built-in test policy; check your own "
                   f"configuration with 'config validate'.)")
    if failed:
        raise click.exceptions.Exit(int(ExitCode.FAILED))


# --------------------------------------------------------------- recovery --
@cli.group(help="Recovery keys and tokens. A token only takes effect when your "
                "application passes it to Sentinel.recover(); the CLI never unlocks "
                "an agent itself.")
def recovery() -> None:
    pass


@recovery.command("keygen", help=f"{SECURITY_ACTION} Create an operator key pair. Run on "
                                 f"the OPERATOR's machine, not the supervised one.")
@click.option("--private-key-out", required=True, type=click.Path(dir_okay=False),
              help="NEW file for the private key (must end in .key; never overwritten; "
                   "owner-only permissions where supported).")
@click.option("--public-key-out", type=click.Path(dir_okay=False), default=None,
              help="Optional NEW file for the public key (it is also printed).")
def recovery_keygen(private_key_out: str, public_key_out: str | None) -> None:
    from sentinel.recovery.tokens import generate_recovery_keypair
    path = Path(private_key_out)
    if path.suffix != ".key":
        _fail("--private-key-out must end in .key (kept out of git by .gitignore)",
              ExitCode.USAGE)
    private_b64, public_b64 = generate_recovery_keypair()
    _write_new_secret_file(path, private_b64)
    del private_b64
    if public_key_out:
        _write_new_secret_file(Path(public_key_out), public_b64)
    click.echo(f"Private key written to {path}. Keep it on the operator's machine only; "
               f"never commit it or copy it to the supervised machine.", err=True)
    click.echo("Public key (set SENTINEL_RECOVERY_PUBLIC_KEY to this on the supervised "
               "machine):", err=True)
    click.echo(public_b64)


@recovery.command("sign", help=f"{SECURITY_ACTION} Sign a single-use recovery token for "
                               f"one agent. The private key is read from a file or "
                               f"stdin, never from the command line.")
@click.option("--agent", "agent_id", required=True, help="Agent to authorize recovery for.")
@click.option("--operator", required=True, help="Who authorizes (recorded in the audit log).")
@click.option("--reason", required=True, help="Why (recorded in the audit log).")
@click.option("--ttl", type=click.IntRange(10, 86400), default=300, show_default=True,
              help="Token lifetime in seconds (Sentinel also enforces its own maximum).")
@click.option("--restore-state", type=click.Choice(["monitored", "active"]), default=None,
              help="Request a state; Sentinel never restores to a looser state than "
                   "configured.")
@click.option("--private-key-file", type=click.Path(dir_okay=False), default=None,
              help="File containing the operator's private key.")
@click.option("--private-key-stdin", is_flag=True,
              help="Read the private key from the first line of stdin (requires --yes).")
@click.option("--out", "out_path", type=click.Path(dir_okay=False), default=None,
              help="Write the token to this NEW file instead of stdout.")
@click.option("--yes", is_flag=True, help="Confirm without prompting.")
def recovery_sign(agent_id: str, operator: str, reason: str, ttl: int,
                  restore_state: str | None, private_key_file: str | None,
                  private_key_stdin: bool, out_path: str | None, yes: bool) -> None:
    from sentinel.recovery.tokens import create_recovery_token
    if private_key_stdin and not yes:
        _fail("--private-key-stdin requires --yes (stdin cannot also answer the "
              "confirmation prompt)", ExitCode.USAGE)
    private_key = _read_secret(private_key_file, private_key_stdin, "private-key")
    if not yes:
        click.echo(f"You are authorizing recovery of agent '{agent_id}' "
                   f"(valid {ttl} s, single use). It takes effect only if presented to "
                   f"Sentinel's Recovery Manager, which re-checks everything.", err=True)
        if not click.confirm("Sign this recovery token?", default=False, err=True):
            _fail("not confirmed; no token created", ExitCode.FAILED)
    try:
        token = create_recovery_token(private_key, agent_id, operator=operator,
                                      reason=reason, ttl_seconds=ttl,
                                      restore_state=restore_state)
    except ConfigError as exc:
        # Messages from create_recovery_token never contain key material.
        code = ExitCode.KEY_ERROR if "private key" in str(exc) else ExitCode.USAGE
        _fail(str(exc), code)
    finally:
        del private_key
    if out_path:
        _write_new_secret_file(Path(out_path), token)
        click.echo(f"Recovery token written to {out_path}.", err=True)
    else:
        click.echo(token)
    click.echo("Deliver it over a trusted channel; anyone holding it can use it once "
               "until it expires.", err=True)


@recovery.command("verify", help=f"{READ_ONLY} Check a recovery token's signature, agent "
                                 f"and expiry against the public key. Does NOT unlock "
                                 f"anything.")
@click.option("--agent", "agent_id", required=True, help="Agent the token must be for.")
@click.option("--token-file", type=click.Path(dir_okay=False), default=None,
              help="File containing the token.")
@click.option("--token-stdin", is_flag=True, help="Read the token from stdin.")
@click.option("--public-key-file", type=click.Path(dir_okay=False), default=None,
              help="Public key file (default: the env var named in "
                   "recovery.authorization_public_key_env).")
@click.option("--check-audit", is_flag=True,
              help="Also report whether the token was already used (verified audit log).")
@click.option("--json", "as_json", is_flag=True, help="Machine-readable output.")
@click.pass_context
def recovery_verify(ctx: click.Context, agent_id: str, token_file: str | None,
                    token_stdin: bool, public_key_file: str | None, check_audit: bool,
                    as_json: bool) -> None:
    from sentinel.recovery.tokens import load_public_key, verify_recovery_token
    config = _config(ctx)
    rec_settings = config.settings.recovery
    if public_key_file:
        try:
            public_text = Path(public_key_file).read_text(encoding="ascii").strip()
        except (OSError, UnicodeDecodeError):
            _fail(f"cannot read public key file {public_key_file}", ExitCode.KEY_ERROR)
    else:
        public_text = os.environ.get(rec_settings.authorization_public_key_env, "")
        if not public_text:
            _fail(f"no public key: use --public-key-file or set "
                  f"{rec_settings.authorization_public_key_env}", ExitCode.KEY_ERROR)
    try:
        public_key = load_public_key(public_text)
    except ConfigError as exc:
        _fail(str(exc), ExitCode.KEY_ERROR)
    token = _read_secret(token_file, token_stdin, "token")
    result: dict[str, Any] = {"agent_id": agent_id}
    try:
        auth = verify_recovery_token(
            token, public_key, agent_id=agent_id, now=time.time(),
            max_age_seconds=rec_settings.max_authorization_age_seconds)
    except RecoveryDeniedError as exc:
        result.update(valid=False, code=exc.code, message=str(exc))
    else:
        result.update(valid=True, operator=auth.operator, reason=auth.reason,
                      expires_in_seconds=int(auth.expires_at - time.time()),
                      nonce_prefix=auth.nonce[:8], restore_state=auth.restore_state)
        if check_audit:
            view = _audit_view(ctx, config)
            used = any((r.get("data") or {}).get("recovery_nonce") == auth.nonce
                       for r in view.verified_records)
            result["already_used"] = used
            if not view.ok:
                result["audit_verified"] = False
            if used:
                result.update(valid=False, code="recovery.replayed",
                              message="token was already used")
    if as_json:
        _emit_json(result)
    elif result["valid"]:
        click.echo(f"VALID for agent '{agent_id}': operator {result['operator']}, "
                   f"expires in {result['expires_in_seconds']} s. Verification does not "
                   f"unlock the agent; the application must call Sentinel.recover().")
    else:
        click.echo(f"INVALID: {result['message']}")
    if check_audit and result.get("audit_verified") is False:
        _fail("audit log failed verification; replay status unknown",
              ExitCode.AUDIT_DAMAGED)
    if not result["valid"]:
        raise click.exceptions.Exit(int(ExitCode.FAILED))


# ------------------------------------------------------------- entry point --
def main(argv: list[str] | None = None) -> int:
    """Run the CLI and return its exit code (used by ``python -m sentinel``)."""
    try:
        rv = cli.main(args=argv, prog_name="python -m sentinel", standalone_mode=False)
    except click.exceptions.Abort:
        click.echo("aborted", err=True)
        return int(ExitCode.FAILED)
    except click.ClickException as exc:
        exc.show()
        return int(exc.exit_code)
    except Exception as exc:  # noqa: BLE001 - never a traceback with internals
        click.echo(f"error: unexpected {type(exc).__name__}: {exc}", err=True)
        return int(ExitCode.FAILED)
    return int(rv) if isinstance(rv, int) else int(ExitCode.OK)
