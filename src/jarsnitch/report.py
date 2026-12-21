"""Render a :class:`Report` as human-readable text or JSON."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from .scoring import SEVERITY_WEIGHT, Severity, Verdict

if TYPE_CHECKING:
    from .scoring import Report

_SEVERITY_ORDER = (Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)


def to_dict(report: Report) -> dict[str, object]:
    return {
        "target": report.target,
        "jar_sha256": report.jar_sha256,
        "verdict": report.verdict.name,
        "score": report.score,
        "high_count": report.high_count,
        "indicators": [
            {
                "id": i.id,
                "severity": i.severity.name,
                "evidence": i.evidence,
                "file": i.file,
            }
            for i in report.indicators
        ],
        "class_hashes": report.class_hashes,
        "notes": report.notes,
    }


def render_json(report: Report) -> str:
    return json.dumps(to_dict(report), indent=2)


def render_human(report: Report) -> str:
    lines = [
        "=" * 64,
        f"  JarSnitch verdict: {report.verdict.name}  (score {report.score})",
        "=" * 64,
        f"target : {report.target}",
        f"sha256 : {report.jar_sha256}",
        f"classes: {len(report.class_hashes)} hashed",
        "",
    ]

    actionable = [i for i in report.indicators if i.severity is not Severity.INFO]
    if actionable:
        lines.append("Indicators:")
        for sev in _SEVERITY_ORDER:
            group = [i for i in report.indicators if i.severity is sev]
            if not group or sev is Severity.INFO:
                continue
            lines.append(f"  [{sev.name}] (weight {SEVERITY_WEIGHT[sev]} each)")
            for ind in group:
                where = f"  <{ind.file}>" if ind.file else ""
                lines.append(f"    - {ind.id}: {ind.evidence}{where}")
    else:
        lines.append("Indicators: none")

    info = [i for i in report.indicators if i.severity is Severity.INFO]
    if info:
        lines.append("")
        lines.append("Info:")
        lines.extend(f"    - {i.id}: {i.evidence}" for i in info)

    if report.notes:
        lines.append("")
        lines.append("Notes:")
        lines.extend(f"    - {n}" for n in report.notes)

    lines.append("")
    lines.append(_verdict_footer(report.verdict))
    return "\n".join(lines)


def _verdict_footer(verdict: Verdict) -> str:
    return {
        Verdict.PASS: "PASS - no indicators. Still vet before trusting unknown mods.",
        Verdict.SUSPECT: "SUSPECT - review the indicators above before running this mod.",
        Verdict.FAIL: "FAIL - do not run. Analyse only in an isolated throwaway VM.",
    }[verdict]
