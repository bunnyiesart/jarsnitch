"""Scoring/verdict unit tests, independent of unpacking."""

from __future__ import annotations

from jarsnitch.scoring import Indicator, Report, Severity, Verdict


def _report(*severities: Severity) -> Report:
    report = Report(target="x.jar", jar_sha256="deadbeef")
    report.indicators = [
        Indicator(id=f"i{n}", severity=sev, evidence="e") for n, sev in enumerate(severities)
    ]
    return report


def test_no_indicators_is_pass() -> None:
    assert _report().verdict is Verdict.PASS
    assert _report(Severity.INFO).verdict is Verdict.PASS


def test_single_low_is_suspect() -> None:
    assert _report(Severity.LOW).verdict is Verdict.SUSPECT


def test_single_high_is_suspect() -> None:
    assert _report(Severity.HIGH).verdict is Verdict.SUSPECT


def test_two_high_is_fail() -> None:
    assert _report(Severity.HIGH, Severity.HIGH).verdict is Verdict.FAIL


def test_score_threshold_fails() -> None:
    # high (6) + medium (3) + medium (3) = 12 >= 10
    assert _report(Severity.HIGH, Severity.MEDIUM, Severity.MEDIUM).verdict is Verdict.FAIL


def test_verdict_values_are_exit_codes() -> None:
    assert int(Verdict.PASS) == 0
    assert int(Verdict.SUSPECT) == 1
    assert int(Verdict.FAIL) == 2
