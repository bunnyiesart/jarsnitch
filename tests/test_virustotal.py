"""VirusTotal logic tests. Never hits the network: _fetch is monkeypatched."""

from __future__ import annotations

import pytest

from jarsnitch import virustotal
from jarsnitch.scoring import Severity

_VALID_SHA = "a" * 64


def test_skipped_without_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("JARSNITCH_VT_API_KEY", raising=False)
    assert virustotal.run_virustotal(_VALID_SHA) == ([], [])


def test_skipped_on_invalid_hash(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("JARSNITCH_VT_API_KEY", "k")
    indicators, notes = virustotal.run_virustotal("not-a-hash")
    assert indicators == []
    assert "no valid jar SHA-256" in notes[0]


def test_malicious_detection_is_high(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("JARSNITCH_VT_API_KEY", "k")
    stats = {"malicious": 7, "suspicious": 1, "harmless": 50}
    payload = {"data": {"attributes": {"last_analysis_stats": stats}}}
    monkeypatch.setattr(virustotal, "_fetch", lambda *_: (payload, ""))
    indicators, _ = virustotal.run_virustotal(_VALID_SHA)
    assert indicators[0].severity is Severity.HIGH
    assert "7 malicious" in indicators[0].evidence


def test_clean_hash_yields_note_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("JARSNITCH_VT_API_KEY", "k")
    payload = {"data": {"attributes": {"last_analysis_stats": {"harmless": 60}}}}
    monkeypatch.setattr(virustotal, "_fetch", lambda *_: (payload, ""))
    indicators, notes = virustotal.run_virustotal(_VALID_SHA)
    assert indicators == []
    assert "clean" in notes[0]
