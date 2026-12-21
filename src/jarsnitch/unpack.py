"""Safe, read-only unpacking of untrusted jars.

Hard protections:
- zip-slip: entries that resolve outside the extract root are rejected, never written.
- zip-bomb: total uncompressed size, per-entry size, and entry count are capped.
- cleanup: everything lands in a TemporaryDirectory that is always removed.

Nested jars are recursed into up to ``max_depth``. Nothing is ever executed.
"""

from __future__ import annotations

import contextlib
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from .scoring import Indicator, Severity

if TYPE_CHECKING:
    from collections.abc import Generator

# Zip-bomb guards.
MAX_TOTAL_BYTES = 512 * 1024 * 1024  # 512 MiB uncompressed across the whole tree
MAX_FILE_BYTES = 128 * 1024 * 1024  # 128 MiB for any single entry
MAX_ENTRIES = 20_000
_CHUNK = 64 * 1024


@dataclass(frozen=True, slots=True)
class ExtractedFile:
    """One file unpacked from the jar tree."""

    arcname: str  # logical path, nested jars shown as "outer.jar!/inner/Foo.class"
    path: Path  # location on disk inside the temp dir
    depth: int  # 0 for the top jar's entries, +1 per nested jar


@dataclass(slots=True)
class _Budget:
    """Shared, mutable caps consumed across the whole recursion."""

    bytes_left: int = MAX_TOTAL_BYTES
    entries_left: int = MAX_ENTRIES
    stopped: bool = False


@dataclass(slots=True)
class UnpackResult:
    files: list[ExtractedFile]
    indicators: list[Indicator]
    notes: list[str]
    max_depth: int = 3


@dataclass(slots=True)
class _Run:
    """Transient state threaded through the recursion."""

    result: UnpackResult
    budget: _Budget


def _is_within(root: Path, target: Path) -> bool:
    try:
        target.resolve().relative_to(root.resolve())
    except ValueError:
        return False
    return True


def _extract_one(zip_path: Path, dest: Path, arc_prefix: str, depth: int, run: _Run) -> None:
    try:
        zf = zipfile.ZipFile(zip_path)
    except zipfile.BadZipFile:
        run.result.notes.append(f"{arc_prefix or zip_path.name}: not a valid zip/jar, skipped")
        return

    with zf:
        for info in zf.infolist():
            if run.budget.stopped:
                return
            if info.is_dir():
                continue
            if run.budget.entries_left <= 0:
                _stop(run, "entry count cap reached")
                return
            run.budget.entries_left -= 1

            arcname = f"{arc_prefix}{info.filename}"
            target = dest / info.filename
            if not _is_within(dest, target):
                run.result.indicators.append(
                    Indicator(
                        id="zip_slip",
                        severity=Severity.HIGH,
                        evidence=f"entry resolves outside extract root: {info.filename}",
                        file=arcname,
                    ),
                )
                continue
            if info.file_size > MAX_FILE_BYTES:
                _stop(run, f"entry exceeds per-file cap: {arcname}")
                return

            target.parent.mkdir(parents=True, exist_ok=True)
            if _stream(zf, info, target, run, arcname) is None:
                return
            run.result.files.append(ExtractedFile(arcname=arcname, path=target, depth=depth))

            if arcname.lower().endswith(".jar") and depth < run.result.max_depth:
                nested_dest = dest / f"__nested__{len(run.result.files)}"
                nested_dest.mkdir(parents=True, exist_ok=True)
                _extract_one(target, nested_dest, f"{arcname}!/", depth + 1, run)


def _stream(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    target: Path,
    run: _Run,
    arcname: str,
) -> int | None:
    """Copy one entry with a running byte cap. Returns bytes written, or None if stopped."""
    written = 0
    with zf.open(info) as src, target.open("wb") as out:
        while True:
            chunk = src.read(_CHUNK)
            if not chunk:
                break
            written += len(chunk)
            run.budget.bytes_left -= len(chunk)
            if run.budget.bytes_left < 0:
                out.write(chunk)
                _stop(run, f"total size cap reached at {arcname}")
                return None
            out.write(chunk)
    return written


def _stop(run: _Run, why: str) -> None:
    run.budget.stopped = True
    run.result.notes.append(f"unpack stopped: {why}")


@contextlib.contextmanager
def unpack(jar_path: Path, max_depth: int = 3) -> Generator[UnpackResult]:
    """Unpack ``jar_path`` into a temp dir, recursing nested jars up to ``max_depth``.

    Yields an :class:`UnpackResult`; the temp dir is always cleaned up on exit.
    """
    result = UnpackResult(files=[], indicators=[], notes=[], max_depth=max_depth)
    with tempfile.TemporaryDirectory(prefix="jarsnitch-") as tmp:
        _extract_one(jar_path, Path(tmp), "", 0, _Run(result=result, budget=_Budget()))
        yield result
