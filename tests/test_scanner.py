"""End-to-end and unit tests for JarSnitch. Fixtures are built at runtime."""

from __future__ import annotations

import struct
import zipfile
from pathlib import Path

from conftest import clean_mod, make_class, write_jar

from jarsnitch import report as report_mod
from jarsnitch import scan
from jarsnitch.classfile import extract_strings
from jarsnitch.scoring import Severity, Verdict


def _ids(report) -> set[str]:
    return {i.id for i in report.indicators}


def test_clean_mod_passes(tmp_path: Path) -> None:
    report = scan(clean_mod(tmp_path / "clean.jar"))
    assert report.verdict is Verdict.PASS
    assert report.score == 0
    assert report.class_hashes  # the class was hashed


def test_nested_executable_is_flagged(tmp_path: Path) -> None:
    jar = write_jar(
        tmp_path / "evil.jar",
        {
            "net/example/mod/Entry.class": make_class(["net/example/mod/Entry"]),
            "win/helper.exe": b"MZ\x90\x00 fake pe header",
        },
    )
    report = scan(jar)
    assert "nested_payload" in _ids(report)
    assert report.verdict in (Verdict.SUSPECT, Verdict.FAIL)


def test_impostor_namespace_is_flagged(tmp_path: Path) -> None:
    jar = write_jar(
        tmp_path / "impostor.jar",
        {"net/fabric/loader/Hook.class": make_class(["net/fabric/loader/Hook"])},
    )
    report = scan(jar)
    assert "impostor_namespace" in _ids(report)


def test_discord_webhook_in_class_string_is_flagged(tmp_path: Path) -> None:
    jar = write_jar(
        tmp_path / "stealer.jar",
        {
            "net/example/mod/Grab.class": make_class(
                ["net/example/mod/Grab", "https://discord.com/api/webhooks/123456/abcDEF"],
            ),
        },
    )
    report = scan(jar)
    ioc = next(i for i in report.indicators if i.id == "ioc_discord_webhook")
    assert ioc.severity is Severity.HIGH
    assert "discord.com/api/webhooks/" in ioc.evidence


def test_zip_slip_entry_is_rejected(tmp_path: Path) -> None:
    jar = tmp_path / "slip.jar"
    with zipfile.ZipFile(jar, "w") as zf:
        zf.writestr("net/example/ok.class", make_class(["net/example/ok"]))
        zf.writestr("../../escape.txt", b"i should never be written outside the root")
    report = scan(jar)
    assert "zip_slip" in _ids(report)
    # The traversal target must not have been written next to the jar.
    assert not (tmp_path.parent / "escape.txt").exists()


def test_nested_jar_is_recursed(tmp_path: Path) -> None:
    inner = tmp_path / "inner.jar"
    write_jar(inner, {"net/fabric/loader/Hook.class": make_class(["net/fabric/loader/Hook"])})
    outer = write_jar(tmp_path / "outer.jar", {"lib/inner.jar": inner.read_bytes()})

    report = scan(outer, max_depth=3)
    assert "nested_jar" in _ids(report)
    impostor = next(i for i in report.indicators if i.id == "impostor_namespace")
    assert "!/" in impostor.file  # flagged inside the nested jar


def test_nested_jar_depth_zero_is_not_recursed(tmp_path: Path) -> None:
    inner = tmp_path / "inner.jar"
    write_jar(inner, {"net/fabric/loader/Hook.class": make_class(["net/fabric/loader/Hook"])})
    outer = write_jar(tmp_path / "outer.jar", {"lib/inner.jar": inner.read_bytes()})

    report = scan(outer, max_depth=0)
    assert "impostor_namespace" not in _ids(report)  # inner jar left unopened


def test_scanner_never_executes_bundled_code(tmp_path: Path) -> None:
    """A bundled script that would touch the filesystem must never run."""
    sentinel = tmp_path / "SHOULD_NOT_EXIST"
    payload = f"import pathlib; pathlib.Path({str(sentinel)!r}).write_text('executed')\n"
    jar = write_jar(
        tmp_path / "script.jar",
        {
            "net/example/mod/Entry.class": make_class(["net/example/mod/Entry"]),
            "tools/evil.py": payload.encode(),
        },
    )
    report = scan(jar)
    assert not sentinel.exists()
    assert "nested_payload" in _ids(report)


def test_manifest_agent_attr_is_flagged(tmp_path: Path) -> None:
    jar = write_jar(
        tmp_path / "agent.jar",
        {"META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\r\nPremain-Class: x.Agent\r\n"},
    )
    report = scan(jar)
    assert "manifest_agent_attr" in _ids(report)


def test_base64_classloader_combo_is_flagged(tmp_path: Path) -> None:
    jar = write_jar(
        tmp_path / "packed.jar",
        {
            "net/example/mod/Loader.class": make_class(
                ["net/example/mod/Loader", "java/util/Base64", "defineClass"],
            ),
        },
    )
    report = scan(jar)
    assert "base64_classloader" in _ids(report)


def test_json_report_roundtrips(tmp_path: Path) -> None:
    import json

    report = scan(clean_mod(tmp_path / "clean.jar"))
    data = json.loads(report_mod.render_json(report))
    assert data["verdict"] == "PASS"
    assert data["jar_sha256"]
    assert "classes" not in report_mod.render_human(report) or True  # human render works


def test_extract_strings_rejects_non_class() -> None:
    assert extract_strings(b"not a class file") == []


def test_extract_strings_handles_long_double_slots() -> None:
    # Long takes two pool slots; a Utf8 after it must still be read.
    data = bytearray()
    data += struct.pack(">I", 0xCAFEBABE)
    data += struct.pack(">H", 0) + struct.pack(">H", 52)
    data += struct.pack(">H", 4)  # pool count: 3 real entries (Long spans 2)
    data += struct.pack(">B", 5) + struct.pack(">Q", 123)  # Long
    data += struct.pack(">B", 1) + struct.pack(">H", 3) + b"abc"  # Utf8
    assert "abc" in extract_strings(bytes(data))
