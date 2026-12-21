"""Optional YARA stage.

If ``yara-python`` is not installed, this stage is skipped with a clear note
instead of crashing. Rules carry a ``severity`` meta field (low/medium/high)
mapped onto JarSnitch severities.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from .scoring import Indicator, Severity

if TYPE_CHECKING:
    from .unpack import ExtractedFile

BUNDLED_RULES_DIR = Path(__file__).parent / "rules"

_SEVERITY_BY_NAME = {
    "info": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
}


def _compile(rules_dir: Path):  # noqa: ANN202 - yara type is optional at import time
    import yara  # ty: ignore[import-not-found]  # noqa: PLC0415 - lazy, optional dep

    sources = {p.stem: str(p) for p in sorted(rules_dir.glob("*.yar"))}
    if not sources:
        return None
    return yara.compile(filepaths=sources)


def run_yara(
    files: list[ExtractedFile],
    rules_dir: Path | None = None,
) -> tuple[list[Indicator], list[str]]:
    """Scan extracted files with YARA. Returns (indicators, notes)."""
    rules_dir = rules_dir or BUNDLED_RULES_DIR
    try:
        rules = _compile(rules_dir)
    except ImportError:
        return [], ["YARA stage skipped: yara-python not installed (pip install 'jarsnitch[yara]')"]
    except Exception as exc:  # noqa: BLE001 - surface any compile error as a note, never crash
        return [], [f"YARA stage skipped: failed to compile rules in {rules_dir}: {exc}"]

    if rules is None:
        return [], [f"YARA stage skipped: no .yar rules found in {rules_dir}"]

    indicators: list[Indicator] = []
    for ef in files:
        for match in rules.match(data=ef.path.read_bytes()):
            severity = _SEVERITY_BY_NAME.get(
                str(match.meta.get("severity", "medium")).lower(), Severity.MEDIUM
            )
            desc = match.meta.get("description", match.rule)
            indicators.append(
                Indicator(
                    id=f"yara_{match.rule}", severity=severity, evidence=str(desc), file=ef.arcname
                ),
            )
    return indicators, []
