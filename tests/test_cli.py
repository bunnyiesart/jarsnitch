"""CLI-level tests: exit codes, JSON output, error handling."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import clean_mod, make_class, write_jar

from jarsnitch.cli import main


def test_scan_clean_returns_zero(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    jar = clean_mod(tmp_path / "clean.jar")
    code = main(["scan", str(jar)])
    out = capsys.readouterr().out
    assert code == 0
    assert "PASS" in out


def test_scan_json_flag_emits_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    jar = clean_mod(tmp_path / "clean.jar")
    code = main(["scan", str(jar), "--json"])
    data = json.loads(capsys.readouterr().out)
    assert code == 0
    assert data["verdict"] == "PASS"


def test_scan_fail_returns_two(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    jar = write_jar(
        tmp_path / "bad.jar",
        {
            "net/fabric/loader/Hook.class": make_class(
                ["net/fabric/loader/Hook", "https://discord.com/api/webhooks/1/x"],
            ),
        },
    )
    code = main(["scan", str(jar)])
    assert code == 2
    assert "FAIL" in capsys.readouterr().out


def test_missing_file_returns_two(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["scan", str(tmp_path / "nope.jar")])
    assert code == 2
    assert "not a file" in capsys.readouterr().err
