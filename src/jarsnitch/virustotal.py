"""Optional VirusTotal lookup, hash-only.

OFF by default. Enabled only when ``JARSNITCH_VT_API_KEY`` is set. JarSnitch
looks the jar's SHA-256 up by hash and NEVER uploads the file. Uses stdlib
urllib so there is no added dependency.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request

from .scoring import Indicator, Severity

_API_URL = "https://www.virustotal.com/api/v3/files/"
_ENV_KEY = "JARSNITCH_VT_API_KEY"
_TIMEOUT = 15
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _fetch(url: str, api_key: str) -> tuple[dict | None, str]:
    """GET the VT record. Returns (payload, note); payload is None on any miss/error."""
    req = urllib.request.Request(  # noqa: S310 - fixed https host, no file upload
        url,
        headers={"x-apikey": api_key, "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:  # noqa: S310
            return json.load(resp), ""
    except urllib.error.HTTPError as exc:
        if exc.code == 404:  # noqa: PLR2004 - HTTP not-found
            return None, "VirusTotal: hash not found in dataset"
        return None, f"VirusTotal lookup failed: HTTP {exc.code}"
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        return None, f"VirusTotal lookup failed: {exc}"


def run_virustotal(jar_sha256: str) -> tuple[list[Indicator], list[str]]:
    """Look the jar hash up on VirusTotal. Returns (indicators, notes)."""
    api_key = os.environ.get(_ENV_KEY)
    if not api_key:
        return [], []  # off by default, skip silently
    if not _SHA256_RE.match(jar_sha256):
        return [], ["VirusTotal: skipped, no valid jar SHA-256 to look up"]

    payload, note = _fetch(f"{_API_URL}{jar_sha256}", api_key)
    if payload is None:
        return [], [note]

    stats = payload.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))
    if malicious or suspicious:
        evidence = f"VirusTotal: {malicious} malicious / {suspicious} suspicious detections"
        return [Indicator(id="virustotal", severity=Severity.HIGH, evidence=evidence)], []
    return [], [f"VirusTotal: clean ({stats.get('harmless', 0)} harmless detections)"]
