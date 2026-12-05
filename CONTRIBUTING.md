# Contributing to Sentinel AI

Thank you for helping. Sentinel is security software, so the rules below are
mostly about **evidence**: a change is only as good as the tests that prove it.

**Security problems:** do not open a public issue. Follow
[SECURITY.md](SECURITY.md), "Reporting a vulnerability".

## Developer Certificate of Origin (DCO)

Sentinel AI is licensed under the [MIT License](LICENSE). Instead of a
Contributor License Agreement (CLA), contributions use the
[Developer Certificate of Origin](DCO.txt) (DCO), version 1.1, from
<https://developercertificate.org/>.

By adding a `Signed-off-by` line to a commit, you certify the statements in
[DCO.txt](DCO.txt) for that contribution - in short, that you wrote it or
otherwise have the right to submit it under the project's open source
license (MIT), and that a public record of the contribution, including your
sign-off, is kept. You keep the copyright in your contribution.

The DCO is not a CLA and is not legally equivalent to one. It is a
statement about where a contribution comes from, not an agreement that
grants the project additional rights.

**Every commit in a pull request must be signed off.** Use `-s`:

```bash
git commit -s -m "Fix the thing"
```

This adds a line like the following, using the `user.name` and
`user.email` from your git configuration:

```
Signed-off-by: Your Name <you@example.com>
```

Use your real name (or the name you normally contribute under) and an email
address you can be reached at. The sign-off is public and stays in the
project history; GitHub's `noreply` address is fine if you do not want to
publish your personal email.

Forgot to sign off?

```bash
git commit --amend -s --no-edit        # the last commit
git rebase --signoff main              # every commit on your branch since main
git push --force-with-lease            # update your pull request branch
```

Sign-offs are checked when a pull request is reviewed; there is no
automated DCO check yet.

## Development setup

```bash
python -m venv .venv
# Windows:      .venv\Scripts\activate
# macOS/Linux:  source .venv/bin/activate
pip install -e ".[dev]"
```

The test suite has only been run on CPython 3.14.7 on Windows 11 so far
(see [README.md](README.md), "Python and platform compatibility"). If you
run it elsewhere, say so in your pull request, with the result.

## Before you submit a change

Run all of these from the repository root:

```bash
pytest                                   # full suite
python -m sentinel test                  # built-in self-test: must print "8/8 checks passed"
python -m sentinel --settings config/settings.yaml --policies config/policies.yaml config validate
python examples/basic_interceptor.py     # each example must exit with code 0
python examples/detection_demo.py
python examples/containment_demo.py
python examples/provider_adapter_demo.py
```

A good test run has **no** `failed`, `error`, `skipped` or `XPASS` results.
The `xfailed` results are expected (see "Known gaps" below). Include the
exact `pytest` summary line in your pull request, and sign off every commit
(`git commit -s`, see "Developer Certificate of Origin" above).

CI (`.github/workflows/ci.yml`) runs the same checks on Ubuntu and Windows
with Python 3.10-3.14, and fails on any failure, error or skipped test, or
if the number of `xfailed` tests differs from `EXPECTED_XFAILS` in the
workflow (checked by `.github/scripts/check_test_report.py`). The workflow
has not run on GitHub yet.

`python -m sentinel config validate` without `--settings` / `--policies`
checks the built-in defaults, not the files in `config/`.

## Rules for tests

- **Every bug fix gets a regression test that fails without the fix.**
  Check it: temporarily undo the fix, run the test, see it fail, restore
  the fix.
- **Never weaken a test, a threshold or a security check to make a test
  pass.** If a test exposes a defect, fix the defect. If you believe the
  test is wrong, explain why in the pull request.
- **Known gaps are strict `xfail` tests**
  (`@pytest.mark.xfail(strict=True, reason=...)`) that assert the *secure*
  outcome. The reason must point to SECURITY.md. Add the gap to the table
  in SECURITY.md, "Known limitations", and to the expected-failure table in
  DEVELOPMENT_STATUS.md, and update `EXPECTED_XFAILS` in
  `.github/workflows/ci.yml`. Never remove `strict=True`.
- **If an `xfail` test starts passing** (`XPASS`), the suite fails. That is
  good news: remove the marker and update SECURITY.md,
  DEVELOPMENT_STATUS.md and `EXPECTED_XFAILS`, because the gap is closed.
- **No skipped tests.** A test that does not apply to a case should not be
  collected for it.
- **No network, no API keys.** Provider adapter tests use mocked SDK
  clients.
- **Recovery tokens in tests.** A token only covers containment recorded
  before its `issued_at_ms`, at millisecond precision, so a token signed in
  the same millisecond as a containment is refused as stale (by design).
  When a test contains an agent and then signs a valid token, use
  `operator_token()` from `tests/conftest.py`. Tests *about* stale tokens
  should pass `now=` explicitly instead.
- **Tests must not touch the repository.** Use pytest's `tmp_path` for audit
  logs and config files.

## Rules for code

- **Fail closed.** If a check cannot be completed, the operation is denied
  and the failure is recorded.
- **Detectors report evidence; only the policy engine decides.** Do not add
  blocking or containment logic to a detector.
- **No new runtime dependency** without discussing it first. The runtime
  depends only on PyYAML, cryptography and click; provider SDKs are optional
  extras and are imported lazily.
- Follow the existing style: `from __future__ import annotations`, type
  hints, and docstrings that say what is raised and what is **not**
  enforced.
- **Configuration is strict.** Unknown or missing keys are errors.
  `config/settings.yaml` must match the built-in defaults in
  `sentinel/core/config.py`; a test checks this. Comments in the YAML files
  do not change the configuration fingerprint; any value change does.

## Rules for documentation

- **Do not claim a protection is verified unless a permanent test proves
  it.** SECURITY.md separates verified protections, known limitations and
  unverified assumptions; keep it that way.
- When a change adds, removes or weakens a protection, update SECURITY.md
  in the same pull request, and ARCHITECTURE.md / API_REFERENCE.md if the
  behaviour they describe changes.
- Record notable changes in [CHANGELOG.md](CHANGELOG.md) under
  "Unreleased", and test results in
  [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md).
- Do not copy volatile test counts into SECURITY.md; it points to
  DEVELOPMENT_STATUS.md for current results.
