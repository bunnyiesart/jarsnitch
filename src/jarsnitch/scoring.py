"""Indicator model, severity weights, and the scoring that yields a verdict.

The scoring is intentionally simple and fully documented in the README so the
verdict is never a black box.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    """Severity of a single indicator, ordered so that higher means worse."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3


# Weight each severity contributes to the total score.
SEVERITY_WEIGHT: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 3,
    Severity.HIGH: 6,
}

# A total score at or above this is a FAIL.
FAIL_SCORE = 10
# This many HIGH indicators is a FAIL on its own, regardless of total score.
FAIL_HIGH_COUNT = 2


class Verdict(IntEnum):
    """Final triage verdict. The value is the process exit code."""

    PASS = 0
    SUSPECT = 1
    FAIL = 2


@dataclass(frozen=True, slots=True)
class Indicator:
    """One structured finding emitted by a check."""

    id: str
    severity: Severity
    evidence: str
    file: str = ""


@dataclass(slots=True)
class Report:
    """Full triage result for one scanned jar."""

    target: str
    jar_sha256: str
    indicators: list[Indicator] = field(default_factory=list)
    class_hashes: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    @property
    def score(self) -> int:
        return sum(SEVERITY_WEIGHT[i.severity] for i in self.indicators)

    @property
    def high_count(self) -> int:
        return sum(1 for i in self.indicators if i.severity is Severity.HIGH)

    @property
    def verdict(self) -> Verdict:
        if self.score >= FAIL_SCORE or self.high_count >= FAIL_HIGH_COUNT:
            return Verdict.FAIL
        if self.score > 0:
            return Verdict.SUSPECT
        return Verdict.PASS
