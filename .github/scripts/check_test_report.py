"""Check a pytest JUnit XML report against Sentinel's test-suite rules.

Used by CI after ``pytest --junitxml=...``. pytest already exits non-zero on
failures, errors and unexpected passes of strict ``xfail`` tests; this check
adds the rules pytest cannot enforce on its own:

* no test may be skipped (``pytest.skip``) - a skip hides a test silently;
* the number of expected failures (``pytest.xfail``) must be exactly the
  documented number. A strict xfail that starts passing already fails the
  run; this catches one that is deleted or loses its marker.

Usage: python .github/scripts/check_test_report.py REPORT.xml EXPECTED_XFAILS
"""

from __future__ import annotations

import sys
import xml.etree.ElementTree as ET


def main(report: str, expected_xfails: int) -> int:
    root = ET.parse(report).getroot()
    suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
    passed = failed = errors = 0
    skipped: list[str] = []
    xfailed: list[str] = []
    for case in (c for s in suites for c in s.iter("testcase")):
        name = f"{case.get('classname')}::{case.get('name')}"
        if case.find("failure") is not None:
            failed += 1
        elif case.find("error") is not None:
            errors += 1
        elif (skip := case.find("skipped")) is not None:
            (xfailed if skip.get("type") == "pytest.xfail" else skipped).append(name)
        else:
            passed += 1

    print(f"passed={passed} failed={failed} errors={errors} "
          f"skipped={len(skipped)} xfailed={len(xfailed)} (expected {expected_xfails})")
    problems = []
    if passed == 0:
        problems.append("no test passed - was the suite collected?")
    if failed or errors:
        problems.append(f"{failed} failed, {errors} errors")
    if skipped:
        problems.append("skipped tests are not allowed: " + ", ".join(skipped))
    if len(xfailed) != expected_xfails:
        problems.append(f"expected {expected_xfails} xfailed tests, found {len(xfailed)}: "
                        "update SECURITY.md 'Known limitations' and the expected count "
                        "together")
    for problem in problems:
        print(f"::error::{problem}")
    return 1 if problems else 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1], int(sys.argv[2])))
