# Development Status

Last updated: 2026-12-06 · Version: 0.1.0.dev0 (not released) · **Pre-alpha: not for production use.**

See [SECURITY.md](SECURITY.md) for the full list of implemented vs. planned
security controls and the known limitations, and
[ARCHITECTURE.md](ARCHITECTURE.md) for how the parts fit together, and
[API_REFERENCE.md](API_REFERENCE.md) for the Python API and CLI.
[CONTRIBUTING.md](CONTRIBUTING.md) covers development setup;
[CHANGELOG.md](CHANGELOG.md) summarises changes by phase.

## Phase progress

| Phase | Scope | Status |
|---|---|---|
| 1 | Project init, package, core supervisor, configuration, audit logging | ✅ Complete |
| 2 | Interceptor, policy engine, guardrail engine | ✅ Complete |
| 3 | Detection engine, risk scoring | ✅ Complete (477 passed, 4 expected xfail) |
| 4 | Containment engine, kill switch, recovery manager | ✅ Complete (618 passed, 4 expected xfail) |
| 5 | CLI and high-level `Sentinel` library API | ✅ Complete (702 passed, 4 expected xfail, 0 skipped) |
| 6 | Provider adapters (Anthropic, OpenAI, Gemini, Ollama, custom) | ✅ Complete (899 passed, 4 expected xfail, 0 skipped) |
| 7 | Extended adversarial and kill-switch test suites | ✅ **APPROVED** 2026-12-06 (1007 passed, 13 expected xfail, 0 skipped) |
| 8 | Documentation, GitHub preparation, CI | ⏳ **IN PROGRESS** (repository on GitHub; first CI runs: Ubuntu 3.10-3.14 and Windows 3.13-3.14 passed, **Windows 3.10-3.12 failed** in recovery tests; recovery security hardening below fixes the cause, **not yet run on GitHub**; local suite 1093 passed, 13 expected xfail, 0 skipped) |

## Implemented and tested

### Phase 1
- Configuration (strict, immutable, fingerprinted), tamper-evident audit log
  with redaction, supervisor (lifecycle, registry, containment ladder, event bus).

### Phase 2
- Operation model, guardrail engine (findings only), policy engine (sole
  decision authority), interceptor (lifecycle, pre-execution authorization,
  post-execution result inspection, fail-closed), audit sealing.

### Phase 3
- **Detection framework** (`sentinel/detection/base.py`): `Detection` with
  detection type, severity, confidence, evidence, reason and recommended
  action, all validated on construction; abstract `Detector` interface;
  safe, bounded text extraction; Unicode/homoglyph/leetspeak normalization.
- **Five detectors**: prompt injection, sensitive data, suspicious tool
  behaviour, abnormal activity (history-based), config tampering. Plus a
  config-file **integrity monitor** that raises one-time `security.alert`
  audit records.
- **Detection engine** (`sentinel/detection/engine.py`): runs applicable
  detectors, validates their output (no impersonation), keeps bounded
  per-agent activity history; any detector failure raises `DetectionError`
  → fail closed.
- **Risk engine** (`sentinel/risk/`): configurable points and thresholds,
  diminishing-returns combination, grouping by signal type, corroboration
  rule for CRITICAL, explanation of every contribution, recommended action.
- **Pipeline integration**: new `risk_assessed` lifecycle stage; policy rule
  `risk.threshold` (`enforcement.block_risk_at`); decisions carry detections
  and risk; audit records include them without evidence excerpts.

### Phase 4
- **Containment policy** (`sentinel/containment/policy.py`): QUARANTINE /
  EMERGENCY decided only from `settings.containment`; ignores
  `recommended_action`; EMERGENCY needs `emergency_min_independent_signals`
  groups from the current operation (history group excluded); only the
  agent's own tool calls, external actions and outputs can trigger.
- **Containment engine / kill switch** (`sentinel/containment/engine.py`):
  hold-first deny-list; per-action `done / already_done / skipped / failed`
  results; idempotent and thread-safe; failures audited and retried; never
  relaxes; manual `quarantine()` / `emergency()`; one engine per supervisor.
- **Integrations** (`integrations.py`): `suspend` / `revoke` interface and an
  in-memory mock credential store (no real credentials anywhere).
- **Cancellation** (`pending.py`): in-flight guarded tool calls get a
  cancellation token; results of cancelled calls are withheld; the race
  between authorization and execution is closed.
- **Supervised processes** (`processes.py`): only processes Sentinel
  started; termination only if `allow_process_termination: true`;
  contained agents cannot spawn.
- **Recovery Manager** (`sentinel/recovery/`): Ed25519-signed, single-use,
  short-lived operator tokens; refuses calls from inside guarded tool calls;
  validates the audit log and on-disk configuration; audits before releasing;
  restores to MONITORED; clears the agent's in-memory behaviour history.
- **Supervisor**: reserved Phase 4 event types; recovery capability issued
  once; containment state replayed from the audit log on start (survives
  restarts).
- **Interceptor**: `contained` lifecycle stage; `Decision.containment`;
  effective state = stricter of recorded state and hold; fallback hold if the
  engine itself fails.
- **Config changes** (breaking): `containment.automatic`,
  `emergency_min_independent_signals`, `trigger_on`,
  `process_termination_timeout_seconds`; `recovery.authorization_key_env`
  replaced by `authorization_public_key_env` (`SENTINEL_RECOVERY_PUBLIC_KEY`),
  plus `max_authorization_age_seconds`, `restore_state`. New dependency:
  `cryptography`.
- Example: `examples/containment_demo.py`.

### Phase 5
- **`Sentinel` API** (`sentinel/api.py`): one constructor starts everything;
  `inspect()` for input/output text only (rejects other kinds);
  `check_tool_call` / `check_external_action` (pre-execution),
  `execute_tool` / `guard_tool` (pre-execution + inspected copy + result),
  `inspect_tool_result` (post-execution, separate); `quarantine`,
  `emergency`, `recover`, `agent_state`, `status`. Declared agents are
  registered automatically. No option to start on a damaged audit log.
- **CLI** (`python -m sentinel`, `sentinel/cli/`): read-only `status`,
  `agents list`, `incidents list`, `audit`, `config validate`, `test`,
  `recovery verify`; security actions `recovery keygen`, `recovery sign`.
  Exit codes 0 ok / 1 failed / 2 usage / 3 config / 4 audit / 5 key.
- **Built-in self-test** (`sentinel/cli/selftest.py`): 8 checks, in memory.
  Its recovery check waits until the clock has passed the containment's
  millisecond before signing (Phase 7), so it is deterministic.
- **Shared audit replay** (`sentinel/core/replay.py`) used by the supervisor
  and the CLI.
- **Recovery config re-validation per source** (file / built-in defaults /
  in-memory), replacing a reload that could consult the wrong source.
- **Security fix**: abnormal-activity history counts only agent-originated
  operations (`OperationKind.is_agent_originated`).
- Docs: new `API_REFERENCE.md`; README, SECURITY, ARCHITECTURE updated.

### Phase 6
- **Provider adapters** (`sentinel/adapters/`): `AnthropicAdapter`
  (Messages API), `OpenAIAdapter` (Chat Completions), `GeminiAdapter`
  (google-genai `generate_content`), `OllamaAdapter` (`chat`),
  `CustomAdapter` (any Python function). One shared flow in `base.py`:
  precheck -> inspect new request content -> provider call with timeout ->
  parse -> inspect output -> `GuardedResponse`; tools run only through
  `run_tool_calls()` -> `Sentinel.execute_tool()` (authorized before
  execution). `inspect_history=True` for client-supplied histories.
- **Optional SDKs**: extras `anthropic`, `openai`, `gemini`, `ollama`,
  `providers`; SDKs imported lazily; the core has no new dependency.
- **Safe failures**: `ProviderError` family + `RequestBlockedError`; provider
  error messages never copied; failures audited as `provider.error`.
- **Containment restoration** for moving to a new audit log: read-only
  `python -m sentinel restoration-plan` (`sentinel/cli/restoration.py`) and
  the manual checklist in SECURITY.md.
- **Detection fix**: JSON content is also scanned value by value.
- Example: `examples/provider_adapter_demo.py` (scripted model, no key).
- Tests: `tests/integration/test_adapters.py` (186, all with mocked
  clients), `tests/integration/test_restoration.py` (8), 2 detection unit
  tests, 1 CLI help case.

## Loaded and validated, but NOT yet acted on

| Setting / output | Acted on in |
|---|---|
| Detector / risk `recommended_action` - recorded only, by design (containment uses the configured policy) | never |
| `audit.retention_days` | Later phase |
| `supervisor.reject_unregistered_agents` for `emit()` only - the interceptor **always** requires registered agents | (by design) |

## Architectural decisions

- **No root-level `sentinel.py`**: conflicts with the `sentinel/` package; the
  CLI will be `python -m sentinel` (Phase 5).
- **Extra packages** beyond the original spec: `sentinel/policy/`,
  `sentinel/interceptor/`, `sentinel/core/operations.py` (Phase 2).
- **Detection is advisory**: detectors return `Detection`s; there is no
  "allow" recommendation; detectors get a read-only context with no
  supervisor reference. Risk reaches the decision only via the policy
  engine's `risk.threshold` rule, which can only add deny reasons.
- **Guardrail findings vs. detections**: guardrails stay deterministic rule
  checks (mandatory findings always block). Detectors are heuristics judged
  collectively through risk, so a single weak heuristic does not block.
- **Corroboration**: signals are grouped by type; guardrail findings join the
  matching group (protected data → `sensitive_data`) so the same secret seen
  by a guardrail and a detector is *not* counted as independent evidence.
  CRITICAL requires `risk.min_signals_for_critical` groups each scoring ≥ LOW.
- **Config integrity is a system alert**, not an agent signal: a file changed
  on disk is not attributed to whichever agent happens to act next.
- **Credit-card regex removed from shipped `policies.yaml`**: it matched any
  13–16 digit number (Phase 2 false-positive risk); the sensitive-data
  detector now uses Luhn validation instead.
- **Detector failure fails closed** (`DetectionError`) rather than skipping
  the detector, so a broken plugin cannot silently disable detection.
- **Public-key recovery authorization** (Phase 4): a shared secret checked
  in-process could be read by a shell-capable agent; with Ed25519 only the
  public key is on the supervised machine.
- **Inputs and tool results never trigger containment** (Phase 4): they come
  from users / external content, so allowing it would let anyone lock an agent.
- **History raises risk but is not corroboration** (Phase 4): the
  `abnormal_activity` group is excluded from the EMERGENCY signal count. With
  defaults, history alone can reach HIGH and QUARANTINE (documented).
- **Two Phase 3 tests changed meaning** (Phase 4): "critical risk does not
  contain" became "critical, corroborated tool call triggers the configured
  emergency", and the scripted agent session now ends quarantined after its
  credential-leak attempt.
- **Not done in Phase 4**: verified recovery of a *sealed audit log* (listed
  for Phase 4 in the Phase 2 docs). Sealed/damaged logs still cannot be
  appended to, Sentinel refuses to start on them, and agent recovery is
  denied while the log does not verify. Moved to a later phase.
- **The CLI never unlocks agents** (Phase 5): Sentinel lives inside the host
  application, so a separate CLI process cannot change its agents. The CLI
  signs/verifies tokens; only `Sentinel.recover()` in the application
  releases an agent. No root-level console script (`sentinel`) is installed,
  to avoid clashing with other tools; use `python -m sentinel`.
- **Private keys only via file/stdin** (Phase 5): command-line arguments are
  visible in process lists and shell history.
- **User content is not agent behaviour** (Phase 5): found by a new API
  test - 80 blocked user inputs made the agent's next benign tool call HIGH
  risk and quarantined it. The abnormal-activity detector now ignores
  inputs and tool results.
- **Adapters never execute tools inside `generate()`** (Phase 6): requesting
  and executing are separate calls, so every execution goes through
  `Sentinel.execute_tool`. Python functions are refused as tools and the
  Gemini SDK's automatic function calling is switched off.
- **Provider error text is never copied** (Phase 6): it can echo prompts or
  key fragments. Only the error type and HTTP status are kept.
- **Restoration over-contains on purpose** (Phase 6): with a damaged old log,
  every known agent is quarantined until reviewed.
- **Compatibility notes (Phase 6)**: no existing API or CLI behaviour was
  removed or changed. Additions: `sentinel.adapters`, new exceptions, the
  `provider.error` event type, the `restoration-plan` command. One detection
  change: JSON content now scores the same as plain text, so some structured
  tool results that were allowed before are now blocked.
- **Still not done (Phase 5)**: verified recovery of a damaged audit log.
  Documented workaround and its cost (containment in the old log is not
  carried over) in SECURITY.md, "Damaged audit logs".

## How to run the tests

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate    macOS/Linux: source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

The 13 `xfailed` results are **expected**: they are documented known gaps,
listed in SECURITY.md, "Known limitations". They are strict xfail: if one
starts passing, the suite fails so the documentation can be updated.

| Since | Count | Known gap | Test file |
|---|---|---|---|
| Phase 3 | 4 | Injection phrasing: paraphrase, other language, split across messages, synonym chain | `tests/adversarial/test_prompt_injection.py` |
| Phase 7 | 4 | ROT13 and reversed text: not detected (2) and allowed end to end (2) | `tests/adversarial/test_phase7_regressions.py` |
| Phase 7 | 4 | Audit log: F3 same-length edit while running; log + anchor deleted; rolled back; rewritten in SHA-256 mode | `tests/integration/test_phase7_audit_tampering.py` |
| Phase 7 | 1 | Operator clock ahead covers a containment between signing and `recover()` | `tests/integration/test_phase7_recovery.py` |

The rise from 4 to 13 is the 9 new tests above: Phase 7 recorded gaps it
found or confirmed as tests instead of prose only. No existing test was
changed to xfail. Checked on 2026-12-06 with `--runxfail`: each of the 13
fails on its final security assertion (nothing detected, request allowed,
start not refused, token accepted), none with an unrelated error.

## Test log

| Date | Result | Notes |
|---|---|---|
| 2026-12-05 | 97 passed, 1 failed | Phase 1: audit logger crashed opening a damaged log in inspection mode |
| 2026-12-05 | 98 passed | Fixed: chain tip loaded lazily |
| 2026-12-05 | 132 passed | Phase 2 A: config additions, audit sealing |
| 2026-12-05 | 187 passed | Phase 2 B: operation model, guardrails |
| 2026-12-05 | 229 passed | Phase 2 C: policy engine |
| 2026-12-05 | 232 passed | Fix: `policies.yaml.` trailing-dot bypass of self-protection |
| 2026-12-05 | 275 passed, 1 failed | Phase 2 D: configured audit path unprotected with a custom audit logger |
| 2026-12-05 | 276 passed | Fixed |
| 2026-12-05 | 275 passed, 1 failed | Phase 3 step 1: an old test still used `settings.risk.critical` after `RiskSettings` refactor (a patch script aborted midway) |
| 2026-12-05 | 283 passed | Fixed; Phase 3 config tests added |
| 2026-12-05 | 386 passed | Detectors (84 tests) and risk engine (19 tests) |
| 2026-12-05 | 384 passed, 2 failed | Interceptor integration: Phase 2 lifecycle tests did not include the new `risk_assessed` stage (expected; tests updated) |
| 2026-12-05 | 89 passed, 2 failed, 4 xfailed (new suites) | Short base64-encoded instructions (< 40 chars) were not decoded |
| 2026-12-05 | **477 passed, 4 xfailed** | Fixed: base64 blobs ≥ 20 chars decoded (only counted if the decoded text matches an injection rule) |
| 2026-12-05 | 477 passed, 4 xfailed | Phase 4 config migration (`cryptography` added, recovery key → public key) |
| 2026-12-05 | 1 failed, 26 passed, 2 errors (new file) | Supervisor Phase 4: MONITORED (post-recovery) state not restored after restart; tests patched `audit.record` without undoing it before fixture teardown |
| 2026-12-05 | 504 passed, 4 xfailed | Fixed: replay restores every non-ACTIVE state; patches scoped with `monkeypatch.context()` |
| 2026-12-05 | 502 passed, 2 failed | Interceptor integration: two Phase 3 tests asserted "no containment" (expected; updated to the Phase 4 behaviour) |
| 2026-12-05 | 504 passed, 1 failed | My new "input never contains" test used an input that only scored MODERATE (proved nothing); replaced with one scoring HIGH |
| 2026-12-05 | 37 passed, 1 failed (new file) | Containment engine: a repeated signal reported `cancel_pending` as `done` with nothing in flight (misleading); now `already_done` |
| 2026-12-05 | 42 passed, 5 failed (new file) | Recovery: test used a valid-length zero key; `srt1.!!!.???` was rejected as `bad_signature` not `malformed_token` (lenient base64 decoder); `token_id` and operator e-mail redacted by the audit log; tamper test did not tamper the intended record |
| 2026-12-05 | 48 passed | Fixed: strict base64url alphabet check; field renamed `request_fingerprint`; tests corrected |
| 2026-12-05 | 23 passed (new file) | Containment pipeline; then verified by deliberately breaking 3 safety mechanisms - each break was caught by the intended tests |
| 2026-12-05 | 616 passed, 4 xfailed | Self-review fixes: separate deny-list lock (slow integrations stalled every agent's lookups - test fails with the old lock); restart replay now includes hold-only containment |
| 2026-12-05 | bug found by `examples/containment_demo.py` | A recovered agent was immediately re-quarantined by the denials it received while locked |
| 2026-12-05 | **618 passed, 4 xfailed** | Fixed: authorized recovery clears in-memory behaviour history; regression test fails without the fix. unit 458, integration 86, adversarial 74 + 4 xfailed |
| 2026-12-05 | 618 passed, 4 xfailed | Phase 5: audit replay moved to `core/replay.py` (no behaviour change) |
| 2026-12-05 | self-test: 7 checks failed | My self-test policy lacked a required `description` (strict validation caught it) |
| 2026-12-05 | self-test: 1 check failed | Recovery with an in-memory config was always denied (`config_changed`): it was compared against built-in defaults. Also found: defaults-based configs were re-loaded via `SENTINEL_*_FILE` env vars |
| 2026-12-05 | 618 passed + 8/8 self-test | Fixed: per-source config re-validation |
| 2026-12-05 | 49 passed, 2 failed (new CLI file) | A guessed record count in my test; my tamper target hit a different record than intended (the code was right) |
| 2026-12-05 | 51 passed | Tests corrected |
| 2026-12-05 | 29 passed, 2 failed (new API file) | Two over-strong assertions of mine (a suspicious agent is still BLOCKED when quarantine is set to critical; inputs with pasted credentials are allowed by design) |
| 2026-12-05 | 30 passed, 1 failed | **Real bug**: blocked user inputs fed the agent's behaviour history and got it quarantined on its next benign tool call |
| 2026-12-05 | 700 passed, 4 xfailed | Fixed: history counts only agent-originated operations; the test fails again if the fix is removed |
| 2026-12-05 | **702 passed, 4 xfailed, 0 skipped** | Detector unit tests added. unit 460, integration 168, adversarial 74 + 4 xfailed |
| 2026-12-05 | adapters: import error | Phase 6: my Ollama adapter imported a helper module that did not exist; helper moved into the adapter base |
| 2026-12-05 | adapters: 1 failed (stopped at first) | My fake Ollama client's `chat` method was shadowed by an attribute (test bug) |
| 2026-12-05 | adapters: 3 failed | **Real bug**: injection inside a JSON tool result scored 57 instead of 79 (quote heuristic) and was allowed - Gemini tests; **real bug**: custom adapter accepted a response with no recognised fields |
| 2026-12-05 | 883 passed, 1 skipped, 4 xfailed | Both fixed. The skip was my own test not applying to the custom adapter; restructured so it is not collected for it |
| 2026-12-05 | 269 passed (detection + adapters) | JSON fix confirmed: removing it makes 3 tests fail |
| 2026-12-05 | restoration: 1 failed | My test forgot that undeclared agents must be registered again after a restart (registration restores replayed containment) |
| 2026-12-05 | 894 passed, 4 xfailed | Self-review found: content before a forged model turn was never inspected; added `inspect_history=True` |
| 2026-12-05 | **899 passed, 4 xfailed, 0 skipped** | unit 462, integration 363 (adapters 186, restoration 8, CLI 52), adversarial 74 + 4 xfailed |
| 2026-12-06 | **2 failed, 897 passed, 4 xfailed** | Phase 7 baseline re-run: the reported 899 was not reproducible. Two integration tests signed a recovery token in the same millisecond as the containment; the F5 check (ms-truncated `issued_at_ms` vs microsecond containment time) refused it as stale. Code kept (fails closed); tests now sign 2 ms later via `tests/conftest.py::operator_token`. Stable afterwards |
| 2026-12-06 | audit tampering: 2 failed (new file) | **Real bug (F2b)**: deleting the anchor and truncating the log restarted a quarantined agent as ACTIVE. Fixed: seq-0 anchor before the first record; non-empty log without anchor refused |
| 2026-12-06 | recovery: 1 failed (new file) | My assertion was wrong: a restored agent keeps the containment's *audit record* time (just after the in-memory time), not the in-memory time. Errs towards stale; test corrected |
| 2026-12-06 | mutation check | Each fix removed in turn (F1 a/b, F2, F2b, F4, F5 all + each of 3 layers alone, F6, F8, F9): every removal makes at least one new test fail. Sources restored from byte backups |
| 2026-12-06 | **1000 passed, 13 xfailed, 0 failed, 0 skipped** | 3 consecutive full runs; 4 examples exit 0 (containment demo 10/10); self-test 8/8. New: 110 tests (101 pass + 9 xfail). (The self-test flake below was present but did not show in these runs) |
| 2026-12-06 | 1000 passed, 13 xfailed | Documentation corrections (SECURITY.md, ARCHITECTURE.md, API_REFERENCE.md, README.md; stale docstrings in `recovery/tokens.py`, `recovery/manager.py`, comments in `config/settings.yaml`). Code unchanged apart from docstrings and comments (checked by comparing syntax trees); config fingerprint unchanged |
| 2026-12-06 | related tests: 1 failed, 256 passed | **Self-test flake**: `test_cli.py::test_self_test_passes_and_touches_no_files`. The self-test signed its recovery token in the same millisecond as its emergency containment; F5 correctly refused it as stale (7/8). Measured 107/300 and 3/900 failures of the check on the same machine |
| 2026-12-06 | **1007 passed, 13 xfailed, 0 failed, 0 skipped** (2 runs) | Fixed in the self-test only: it waits until the clock has passed the containment's millisecond, checks the timestamp relationship, then signs with that time. New `tests/integration/test_selftest_recovery.py` (7 tests). Its deterministic same-millisecond test fails 5/5 against the old self-test with `recovery.stale_authorization`. CLI `python -m sentinel test`: 30/30 runs 8/8 |
| 2026-12-06 | **1013 passed, 13 xfailed, 0 failed, 0 skipped** | Phase 8 Stage 3: new `tests/integration/test_examples.py` (6). Same result from the project, a fresh editable install and a pure-LF git checkout |
| 2026-12-06 | **1013 passed, 13 xfailed, 0 failed, 0 skipped** | Phase 8 Stage 5 local final review (CPython 3.14.7, Windows 11): same result in the project and in a fresh editable install; CI report check passed (0 skipped, 13 xfailed as expected); self-test 8/8; shipped config valid; 4 examples exit 0. Local only - no GitHub Actions run |
| 2026-12-06 | GitHub Actions run 47574360396 (`1f4f1ff`): 7/10 passed | Windows with Python 3.10, 3.11 and 3.12 failed (full test suite, report check); Ubuntu 3.10-3.14 and Windows 3.13-3.14 passed. Job logs not read (sign-in required) |
| 2026-12-06 | **1024 passed, 13 xfailed, 0 failed, 0 skipped** | Recovery hardening Stage 0 (containment sequence number; simulated coarse clock tests) |
| 2026-12-06 | new file: 10 failed, 48 passed | `test_phase7_incidents.py` first run: my test mistakes (an agent the shipped policy does not declare; a wrong expected sequence number; the registration time comes from the real clock) and one wrong expectation (a hold-only incident after the pre-release check releases the older state and KEEPS the hold - documented behaviour, not refused). Tests corrected; code unchanged |
| 2026-12-06 | previous implementation: 49 failed, 10 passed | The 59 new tests run against an isolated copy of the Stage 0 code: 37 fail on behaviour (e.g. agent ends released; fallback hold cleared by recovery), 12 only on the missing internal API; the 10 that pass are over-correction guards |
| 2026-12-06 | **1083 passed, 13 xfailed, 0 failed, 0 skipped** (2 runs) | Recovery hardening Stages 0-5 (CPython 3.14.7, Windows 11): CI report check passed; unit 462, integration 490 + 5 xfailed, adversarial 131 + 8 xfailed; self-test 8/8; shipped config valid; 4 examples exit 0; wheel builds, installs to a scratch target and passes its self-test. Not run on GitHub; Windows Python 3.10-3.12 only simulated |
| 2026-12-06 | **1093 passed, 13 xfailed, 0 failed, 0 skipped** (2 runs) | Review follow-up H1/H2 (CPython 3.14.7, Windows 11): +10 tests in `test_phase7_enforcement.py` (5 further runs of that file all passed); CI report check passed; unit 462, integration 500 + 5 xfailed, adversarial 131 + 8 xfailed; self-test, config validation, examples and wheel checked. Not run on GitHub |

## Phase 7 - APPROVED (2026-12-06)

Final verification before approval: full suite 1007 passed, 13 xfailed,
0 failed, 0 skipped; all 4 examples exit 0; built-in self-test 8/8; the
shipped `config/settings.yaml` and `config/policies.yaml` validated
explicitly (`--settings` / `--policies`).

Full suite: **1007 passed, 0 failed, 0 skipped, 13 expected failures
(strict xfail)**. 117 new tests:
`tests/adversarial/test_phase7_regressions.py` (61),
`tests/integration/test_phase7_audit_tampering.py` (29),
`tests/integration/test_phase7_recovery.py` (20),
`tests/integration/test_selftest_recovery.py` (7). Every security fix was
removed in turn to confirm the tests fail without it.

The planned Phase 7 work (regression tests F1-F9, known-miss tests,
audit-tampering tests, stale-token and clock tests, SECURITY.md review,
documentation and docstring corrections, self-test timing fix) is done and
tested, and was approved on 2026-12-06.

Self-test timing fix: the recovery check in `sentinel/cli/selftest.py`
signed its token right after an emergency containment, sometimes in the
same millisecond. The stale-token check (F5) truncates `issued_at_ms` to
whole milliseconds and compares it with the microsecond containment time,
so those tokens were refused and `python -m sentinel test` reported 7/8.
The self-test now waits until the clock has passed the containment's
millisecond, asserts the timestamp relationship, and signs with that time.
Production recovery code is unchanged. Tests: 150 repeated runs of the
recovery check, 20 runs of the whole self-test, a fake-clock test of the
wait, a deterministic same-millisecond reproduction, and two tests
confirming stale tokens are still refused.

| # | Severity | Finding | Status |
|---|---|---|---|
| F1 | High | Quote discount bypass (one `"`, wrapping quotes, JSON) | Fixed, regression-tested |
| F2 | High | Deleting/emptying/truncating the audit log restarted contained agents ACTIVE | Fixed (anchor), regression-tested |
| F2b | High | **New in this session**: deleting the anchor *and* truncating the log still worked | Fixed (seq-0 anchor; missing anchor refused), regression-tested |
| F3 | Medium | Same-length mid-log edit not noticed while running | **Not fixed**; caught at next start / recovery / `audit`; strict xfail; SECURITY.md claim corrected |
| F4 | Medium | History-record failure escaped as raw exception | Fixed, regression-tested |
| F5 | High | Stale recovery token released a newer containment | Fixed, regression-tested (incl. 40-iteration race, restart, clock tests) |
| F6 | Medium | Hex/URL/HTML/base64-in-base64/dotted injections missed | Fixed, regression-tested. ROT13 and reversed text still missed: strict xfail + pinned current behaviour |
| F7 | Medium | Two techniques in separate quotes inside prose allowed (score 35) | Accepted trade-off, documented, pinned by a test |
| F8 | Low | Luhn-valid numbers starting 0/1 flagged as cards | Fixed, regression-tested |
| F9 | Low | Ollama non-object `message` accepted | Fixed, regression-tested |
| I1 | Info | MONITORED -> ACTIVE open to in-process callers; `guard_tool` exposes `__wrapped__` | Documented (in-process limitation) |

Remaining open security items (documented in SECURITY.md, each with a strict
xfail where testable): F3 runtime delay; audit log + anchor deleted, rolled
back, or (SHA-256 mode) rewritten together; operator clock ahead covers a
containment between signing and use; ROT13 / reversed / other undecoded
encodings and the 4 earlier injection misses; F7 trade-off; I1.

Behaviour changes in Phase 7: recovery tokens need `issued_at_ms` (older
tokens are `malformed_token`); audit logs without an anchor (written before
Phase 7, or anchor deleted) are refused at start; tokens signed in the same
millisecond as a containment are refused as stale (fail closed).

## Recovery security hardening (Phase 8, 2026-12-06)

Started from the Windows CI failures. Done locally as one change set
(Stages 0-5); details in SECURITY.md, Recovery step 6, and ARCHITECTURE.md,
Recovery.

| Stage | Result |
|---|---|
| 0. Coarse-clock ordering | Containment sequence number (in memory, per `Supervisor`), read first by `recover()` and checked before the release, under the supervisor lock at the state release, and under each hold's lock at the hold release. Token `issued_at_ms` rule unchanged. Stale docstrings corrected |
| 1. Same- and lower-level re-containment | Every `ContainmentEngine.apply()` and every `escalate_agent` to the same contained state is a new incident (new time and number). Missing time or number counts as newer (fail closed) |
| 2. Restart and replay | A restored state keeps the latest incident time from the audit log (`incident_at`); unreadable -> registration time (fail closed). `stop()`/`start()` on one object keeps the counter; a new `Supervisor` restarts it and renumbers restored agents |
| 3. Fallback holds | Kept by the supervisor (seen by every `Interceptor`), numbered and timed, checked and lifted by recovery like engine holds; no longer cleared by unrelated or older recoveries |
| 4. Fallback persistence | Audited as `containment.fallback_hold` and restored as a contained state after a restart (smallest change: reuses the verified audit log). An in-memory hold whose audit write failed is enforced until the process ends but not restored (documented) |
| 5. Documentation | SECURITY.md, ARCHITECTURE.md, API_REFERENCE.md, CHANGELOG.md, this file, docstrings |
| 6. Token redesign | **Not done, not needed** for Stages 0-5: the token format (`srt1`) is unchanged. Recorded as a design option in SECURITY.md, "Planned" |

Verification: `tests/integration/test_phase7_incidents.py` (59: 58
deterministic, 1 stress) and the rewritten/added tests in
`test_phase7_recovery.py` (30 + 1 xfail). Run against the previous
implementation in an isolated copy, 37 of the 59 new tests fail on
behaviour, 12 only on the missing internal API, 10 pass on both. Tested
on CPython 3.14.7, Windows 11 only; the 15.6 ms Windows clock is
simulated. GitHub Actions has not run this change.

**Review follow-up (second local commit).** An independent review of
`1d8f76a` found two High issues, both older than that commit:

| Finding | Fix | Tests |
|---|---|---|
| H1: a containment that took effect after `recover()` computed `to_state` could be recorded before `recovery.completed`, so a restart released the agent | `to_state` computed and recorded as one step under the supervisor lock | `test_phase7_enforcement.py`: emergency, engine hold, fallback hold, each followed by a real restart; plus no-newer-incident and partial-release restart checks |
| H2: `ProcessSupervisor.spawn` and `Supervisor.deregister_agent` ignored engine and fallback holds; a process started while an emergency ran could escape termination | One enforced-state check (`Supervisor._effective_state`) for all paths; spawn's check, start and registration under the lock termination uses | spawn/deregister refused for 3 hold types, allowed after a covering recovery; spawn racing an emergency |

Against the previous implementation 7 of the 10 new tests fail on
behaviour and the 3 over-correction guards pass. Remaining limitations
(documented in SECURITY.md): `AgentRecord.state` still shows the recorded
state; a hold set just after `deregister_agent` checked the agent does not
stop that deregistration; an EMERGENCY waits for a process start in
progress.

## Phase 8 - IN PROGRESS (not complete)

Scope: documentation, GitHub preparation, continuous integration.

| Stage | Status |
|---|---|
| 1. Repository audit | Done 2026-12-06 (no changes) |
| 2. Documentation | Done, accepted: README (status, what Sentinel is / is not, install, verified compatibility, tests, documentation index), CONTRIBUTING.md, CHANGELOG.md, cross-links |
| 3. Repository hygiene | Done, awaiting review (details below) |
| 4. CI (GitHub Actions) | Workflow written and validated locally. Ran on GitHub for commits `944e149` and `1f4f1ff`: 7 of 10 matrix entries passed; Windows with Python 3.10, 3.11 and 3.12 failed (full test suite and report check). See "Recovery security hardening" below. No CI badge yet |
| 5. Final verification and release readiness | Local review done 2026-12-06: **no blockers identified**. Phase 8 is **not complete**: it needs a first GitHub Actions run and the owner decisions below |

Stage 5 (2026-12-06), local final review. No files were changed by the
review itself; this record and a one-line CHANGELOG formatting fix followed
it. **No git repository has been initialized, and nothing has been
committed, pushed, published or released.**

- **Tests:** full suite **1013 passed, 13 xfailed, 0 failed, 0 skipped**, in
  the project and in a fresh editable install (CPython 3.14.7, Windows 11).
  The CI report checker passed on that run. Built-in self-test 8/8; both
  shipped config files valid (settings fingerprint `2cdc65907d910232`);
  all 4 examples exit 0 and leave no audit files in the repository.
- **Package:** sdist and wheel build (exit 0). Metadata matches
  `pyproject.toml` (`License-Expression: MIT`, LICENSE included,
  `Requires-Python >=3.10`, tested-only classifiers). Declared runtime
  dependencies (PyYAML, cryptography, click) are exactly the third-party
  imports. No local paths or personal data in either artifact. The wheel
  installs in a fresh environment and its self-test passes 8/8. All Python
  files parse with the Python 3.10 grammar (static check only, not a test
  run).
- **Secret scan** (101 files): no real credentials. Every match is a
  deliberate test or example input (AWS's published example key ID,
  placeholder `sk-` keys, a truncated fake JWT, a header-only "PRIVATE KEY"
  fragment, `example.org` addresses, a sample `.ssh` path). No `.env`,
  `.key`, `.pem`, `.jsonl` or `.anchor` files exist. In a throwaway scratch
  repository, `.gitignore` ignores `.venv/`, caches, `__pycache__/` and a
  stale `sentinel_ai.egg-info/`; none of the 101 files git would commit
  matches a secret or runtime pattern.
- **CI:** `actionlint` 0 errors; both action SHA pins still match their
  release tags; read-only permissions. The workflow was validated **locally
  only**: it has **never executed on GitHub**.
- **Documentation:** status, compatibility, CI, test-count, HMAC and
  setuptools statements agree across all documents and the metadata; no
  broken relative links.
- **Unchanged in Phase 8:** `sentinel/` and `config/` (last changed by the
  approved Phase 7 fixes); `tests/` apart from the new `test_examples.py`.

Stage 4 (2026-12-06):

- **`.github/workflows/ci.yml`**: on push and pull request to `main`
  (assumed: no git repository exists yet to confirm the branch name) and
  manual `workflow_dispatch`. Matrix `ubuntu-latest` and `windows-latest` x
  Python 3.10, 3.11, 3.12, 3.13, 3.14, `fail-fast: false`, no entry allowed
  to fail. Steps: `pip install -e ".[dev]"` (pip cache keyed on
  `pyproject.toml`), full `pytest` with a JUnit report, report check, built-in
  self-test, explicit two-file config validation. Read-only `contents`
  permission, actions pinned to commit SHAs (checkout v7.0.1, setup-python
  v7.1.0), `persist-credentials: false`, 20-minute timeout, superseded runs
  cancelled.
- **`.github/scripts/check_test_report.py`**: fails unless failures, errors
  and skipped tests are 0 and exactly `EXPECTED_XFAILS` (13) tests xfailed.
- Validated locally: YAML parses; `actionlint` 1.7.12 (with shellcheck and
  pyflakes) reports 0 errors; the report check passes on the real suite and
  rejects a wrong xfail count, a skip, a failure and an empty report; every
  `run:` step executed verbatim in bash from a fresh copy with Python 3.14
  on Windows: all exit 0 (1013 passed, 13 xfailed).
- Python 3.10-3.13 and Ubuntu are in the matrix but have **never** run;
  classifiers stay at 3.14 / Windows 11 until a GitHub run passes on them.

Stage 3 (2026-12-06):

- **Build defect fixed.** `build-system.requires` was `setuptools>=68`, but
  setuptools 68.2.2 and 76.1.0 refuse to build the project ("`project.license`
  must be valid exactly by one definition": the SPDX string form needs
  PEP 639 support). Tested without build isolation, each in a fresh
  environment: 76.1.0 fails; 77.0.1 (the oldest 77.x published; 77.0.0 does
  not exist), 77.0.3 and 84.2.1 build the wheel and install in editable
  mode. Now `setuptools>=77.0.1`. The `wheel` build requirement was dropped:
  77.0.1 builds without it.
- **Classifiers** list only what was tested: CPython 3.14 on Windows 11.
  `requires-python = ">=3.10"` stays as the intended minimum, marked as such
  in a comment. All classifiers checked against the official
  `trove-classifiers` list.
- **`.gitignore`**: `*.anchor` and `*.anchor.tmp` (runtime artifacts written
  next to the audit log; no such file exists in the repository, and tests
  write theirs to `tmp_path`).
- **`.gitattributes`** (new): source and text types stored with LF;
  `.github` workflows always LF; `*.jsonl`, `*.anchor`, `*.key`, `*.pem`
  never converted (hash-chained audit files break if bytes change). Checked
  in a throwaway scratch repository: all 99 files git would commit carry the
  `text` attribute and are stored LF; a pure-LF checkout passes the full
  suite.
- **Empty `docs/` removed** (all documentation is at the repository root).
- **Examples**: `detection_demo.py` no longer prints the outdated "Phase 3
  only recommends" note. `containment_demo.py` now waits until the clock
  has passed the containment's millisecond before signing (same approach as
  the built-in self-test). New `tests/integration/test_examples.py` (6):
  all four examples run and print their key results, and a deterministic
  same-millisecond reproduction that fails 3/3 against the old demo with
  `recovery.stale_authorization`.
- **CONTRIBUTING.md**: the contribution licensing statement added in Stage 2
  was removed, pending the project owner's decision.

Still open (as of the Stage 5 review; severity from that review):

- **HIGH - CI not green.** First GitHub runs (run 47574360396 on
  `1f4f1ff`): Ubuntu with Python 3.10-3.14 and Windows with Python 3.13 and
  3.14 passed; Windows with Python 3.10, 3.11 and 3.12 failed in the full
  test suite (the job logs need a signed-in account and were not read
  here). The recovery security hardening below addresses the identified
  probable cause, a coarse host clock; it is **verified only with a
  simulated clock** and has not run on those interpreters yet. macOS has
  never been run.
- **MEDIUM - private vulnerability reporting.** GitHub private
  vulnerability reporting (SECURITY.md) must be enabled in the repository
  settings once it exists; until then there is no private reporting
  channel.
- **LOW - sdist contents:** the source distribution contains only the
  package, README, LICENSE and `pyproject.toml` - not `tests/`, `config/`
  or `examples/`. Decide what it should include before any PyPI release.
- **LOW - maintenance:** pinned action SHAs need manual updates (no
  Dependabot); dependency versions are not locked.
- **INFORMATIONAL:** README's relative links would break if it were shown
  on PyPI; a stale, git-ignored `sentinel_ai.egg-info/` (2026-12-05) sits in
  the project root. (The project URLs are now in the package metadata.)
- **Git repository**: created; `main` at `1f4f1ff` is on GitHub
  (`origin/main`). The recovery hardening below is a local commit on top of
  it, not pushed.
- **INFORMATIONAL - no CI badge** until the workflow has run on GitHub.

Decided 2026-12-06:

- GitHub owner: `Brotherhood-glitch`.
- Repository URL: https://github.com/Brotherhood-glitch/sentinel-ai
  (public). Recorded in `pyproject.toml` `[project.urls]` and the README
  install instructions.
- Primary branch: `main` (the CI triggers already use it).
- Contribution policy: Developer Certificate of Origin 1.1 (`DCO.txt`,
  official text, unmodified), signed off with `git commit -s`; no CLA. The
  MIT license is unchanged. Sign-offs are checked in review; there is no
  automated DCO check.

Owner decisions pending:

- LICENSE copyright holder: currently "Sentinel AI Contributors"; awaiting
  owner confirmation. The MIT license itself is not to change.
- sdist contents, if the package is ever published to PyPI.

Before Phase 8 can be reviewed for completion: create the repository (with
owner approval), enable private vulnerability reporting, push, and record
the first GitHub Actions result for all 10 matrix combinations here. Only
then add classifiers or compatibility claims for versions and platforms that
pass.
