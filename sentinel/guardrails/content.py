"""Protected-data scanning for outputs, tool arguments and tool results."""

from __future__ import annotations

import re
from typing import Iterable

from sentinel.core.config import DataPattern
from sentinel.core.operations import Finding


class ProtectedDataScanner:
    """Finds configured protected-data patterns (``policies.protected_data_patterns``).

    Findings report the pattern name, severity, location and match count, but
    never the matched text itself, so secrets do not spread into decisions
    or audit records.
    """

    def __init__(self, patterns: Iterable[DataPattern]) -> None:
        self._patterns: tuple[tuple[DataPattern, re.Pattern[str]], ...] = tuple(
            (p, re.compile(p.pattern)) for p in patterns)

    def scan(self, text: str, location: str) -> list[Finding]:
        findings: list[Finding] = []
        for pattern, regex in self._patterns:
            count = sum(1 for _ in regex.finditer(text))
            if count:
                findings.append(Finding(
                    rule_id=f"protected_data.{pattern.name}",
                    category="protected_data",
                    severity=pattern.severity,
                    message=f"protected data '{pattern.name}' detected ({count} match"
                            f"{'es' if count > 1 else ''})",
                    location=location,
                    mandatory=False,
                ))
        return findings
