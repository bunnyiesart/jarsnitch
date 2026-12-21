"""Orchestrates the triage stages into a single :class:`Report`."""

from __future__ import annotations

from typing import TYPE_CHECKING

from . import checks, virustotal, yara_scan
from .scoring import Report
from .unpack import unpack

if TYPE_CHECKING:
    from pathlib import Path


def scan(jar_path: Path, rules_dir: Path | None = None, max_depth: int = 3) -> Report:
    """Statically triage ``jar_path`` and return a scored report.

    The sample is only ever read, never executed.
    """
    report = Report(target=str(jar_path), jar_sha256="")

    with unpack(jar_path, max_depth=max_depth) as unpacked:
        report.indicators.extend(unpacked.indicators)
        report.notes.extend(unpacked.notes)

        static_indicators, class_hashes = checks.run_checks(jar_path, unpacked.files)
        report.indicators.extend(static_indicators)
        report.class_hashes = class_hashes
        report.jar_sha256 = next(
            (
                i.evidence.removeprefix("jar sha256=")
                for i in static_indicators
                if i.id == "hashing"
            ),
            "",
        )

        yara_indicators, yara_notes = yara_scan.run_yara(unpacked.files, rules_dir)
        report.indicators.extend(yara_indicators)
        report.notes.extend(yara_notes)

    vt_indicators, vt_notes = virustotal.run_virustotal(report.jar_sha256)
    report.indicators.extend(vt_indicators)
    report.notes.extend(vt_notes)

    return report
