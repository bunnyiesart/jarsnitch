"""Static, read-only checks over the unpacked jar tree.

Every check emits structured :class:`Indicator` records. Nothing here loads,
links, or executes any class or script from the sample.
"""

from __future__ import annotations

import hashlib
import re
from typing import TYPE_CHECKING, NamedTuple

from . import classfile
from .scoring import Indicator, Severity

if TYPE_CHECKING:
    from pathlib import Path

    from .unpack import ExtractedFile

# Non-Java payloads that a legitimate mod never bundles.
_NATIVE_EXECUTABLE_EXTS = frozenset(
    {".exe", ".dll", ".so", ".dylib", ".bat", ".ps1", ".sh", ".vbs", ".py"},
)

# Typosquatted namespaces -> the real one they imitate.
_IMPOSTOR_NAMESPACES: dict[str, str] = {
    "net/fabric/": "net/fabricmc/",
    "net/minecaft/": "net/minecraft/",
    "net/minecrafft/": "net/minecraft/",
}


class _Ioc(NamedTuple):
    id: str
    pattern: re.Pattern[str]
    severity: Severity
    description: str


def _ci(expr: str) -> re.Pattern[str]:
    return re.compile(expr, re.IGNORECASE)


# String/byte IOCs scanned across extracted files and class constants.
_IOCS: tuple[_Ioc, ...] = (
    _Ioc(
        "ioc_discord_webhook",
        _ci(r"discord(?:app)?\.com/api/webhooks/\S*"),
        Severity.HIGH,
        "Discord webhook (exfiltration sink)",
    ),
    _Ioc(
        "ioc_telegram",
        _ci(r"api\.telegram\.org\S*"),
        Severity.HIGH,
        "Telegram bot API (exfiltration sink)",
    ),
    _Ioc("ioc_pastebin", _ci(r"pastebin\.com/\S*"), Severity.MEDIUM, "pastebin.com (stager/exfil)"),
    _Ioc(
        "ioc_runtime_exec",
        _ci(r"java/lang/Runtime|Runtime\.getRuntime"),
        Severity.MEDIUM,
        "java.lang.Runtime (command execution)",
    ),
    _Ioc(
        "ioc_process_builder",
        _ci(r"ProcessBuilder"),
        Severity.MEDIUM,
        "ProcessBuilder (command execution)",
    ),
    _Ioc(
        "ioc_url_classloader",
        _ci(r"URLClassLoader"),
        Severity.MEDIUM,
        "URLClassLoader (remote class loading)",
    ),
    _Ioc(
        "ioc_define_class",
        _ci(r"defineClass"),
        Severity.MEDIUM,
        "ClassLoader.defineClass (in-memory class loading)",
    ),
    _Ioc(
        "ioc_browser_data",
        _ci(r"Login Data|\bCookies\b|AppData|\.mozilla|\.aws"),
        Severity.HIGH,
        "browser/credential store path (stealer)",
    ),
    _Ioc(
        "ioc_wallet_clipboard",
        _ci(r"wallet\.dat|getSystemClipboard|crypto.?clipper|clipper"),
        Severity.HIGH,
        "wallet/clipboard access (clipper/stealer)",
    ),
    _Ioc("ioc_dev_tcp", _ci(r"/dev/tcp/"), Severity.HIGH, "/dev/tcp reverse-shell primitive"),
    _Ioc(
        "ioc_shell_invoke",
        _ci(r"powershell|cmd\.exe|cmd\s+/c"),
        Severity.MEDIUM,
        "powershell/cmd invocation",
    ),
)

# Java attributes that let a jar run code outside normal mod loading.
_SUSPICIOUS_MANIFEST_ATTRS = (
    "Premain-Class",
    "Agent-Class",
    "Launcher-Agent-Class",
    "Can-Redefine-Classes",
    "Can-Retransform-Classes",
)

_BASE64_DECODE = _ci(r"java/util/Base64|getDecoder|base64")
_CLASSLOADER = _ci(r"defineClass|URLClassLoader")
_MAX_EVIDENCE = 200


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(_MAX_EVIDENCE * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _file_text(ef: ExtractedFile, data: bytes) -> str:
    """Searchable text for a file.

    For a classfile we scan the parsed constant pool only: the strings are clean
    and newline-separated, so a match cannot run past one constant into the next.
    Other files get a lenient byte decode.
    """
    if ef.arcname.lower().endswith(".class"):
        return "\n".join(classfile.extract_strings(data))
    return data.decode("utf-8", errors="ignore")


def _clip(text: str) -> str:
    text = text.strip()
    return text if len(text) <= _MAX_EVIDENCE else text[:_MAX_EVIDENCE] + "..."


def run_checks(
    jar_path: Path, files: list[ExtractedFile]
) -> tuple[list[Indicator], dict[str, str]]:
    """Run all static checks. Returns (indicators, class_hashes)."""
    indicators: list[Indicator] = []
    class_hashes: dict[str, str] = {}

    jar_sha = sha256_file(jar_path)
    indicators.append(
        Indicator(
            id="hashing",
            severity=Severity.INFO,
            evidence=f"jar sha256={jar_sha}",
            file=jar_path.name,
        ),
    )

    for ef in files:
        lower = ef.arcname.lower()
        data = ef.path.read_bytes()

        if lower.endswith(".class"):
            class_hashes[ef.arcname] = hashlib.sha256(data).hexdigest()

        _check_nested_payload(ef, lower, indicators)
        _check_impostor(ef, indicators)
        _check_manifest(ef, lower, data, indicators)
        _check_strings(ef, data, indicators)

    return indicators, class_hashes


def _check_nested_payload(ef: ExtractedFile, lower: str, out: list[Indicator]) -> None:
    for ext in _NATIVE_EXECUTABLE_EXTS:
        if lower.endswith(ext):
            out.append(
                Indicator(
                    id="nested_payload",
                    severity=Severity.HIGH,
                    evidence=f"bundled non-Java payload ({ext})",
                    file=ef.arcname,
                ),
            )
            return
    if lower.endswith(".jar"):
        out.append(
            Indicator(
                id="nested_jar",
                severity=Severity.LOW,
                evidence="bundled nested jar",
                file=ef.arcname,
            ),
        )


def _check_impostor(ef: ExtractedFile, out: list[Indicator]) -> None:
    if not ef.arcname.lower().endswith(".class"):
        return
    # Compare against the path within the current jar, ignoring nested-jar prefixes.
    inner = ef.arcname.rsplit("!/", 1)[-1]
    for fake, real in _IMPOSTOR_NAMESPACES.items():
        if inner.startswith(fake):
            out.append(
                Indicator(
                    id="impostor_namespace",
                    severity=Severity.HIGH,
                    evidence=f"class under {fake} impersonating {real}",
                    file=ef.arcname,
                ),
            )
            return


def _check_manifest(ef: ExtractedFile, lower: str, data: bytes, out: list[Indicator]) -> None:
    if not lower.endswith("meta-inf/manifest.mf"):
        return
    text = data.decode("utf-8", errors="replace")
    for line in text.splitlines():
        key, _, value = line.partition(":")
        key = key.strip()
        value = value.strip()
        if key == "Main-Class":
            out.append(
                Indicator(
                    id="manifest_main_class",
                    severity=Severity.INFO,
                    evidence=f"Main-Class: {value}",
                    file=ef.arcname,
                ),
            )
        elif key in _SUSPICIOUS_MANIFEST_ATTRS:
            out.append(
                Indicator(
                    id="manifest_agent_attr",
                    severity=Severity.MEDIUM,
                    evidence=f"{key}: {value}",
                    file=ef.arcname,
                ),
            )


def _check_strings(ef: ExtractedFile, data: bytes, out: list[Indicator]) -> None:
    text = _file_text(ef, data)
    for ioc in _IOCS:
        match = ioc.pattern.search(text)
        if match:
            out.append(
                Indicator(
                    id=ioc.id,
                    severity=ioc.severity,
                    evidence=f"{ioc.description}: {_clip(match.group(0))}",
                    file=ef.arcname,
                ),
            )
    if _BASE64_DECODE.search(text) and _CLASSLOADER.search(text):
        out.append(
            Indicator(
                id="base64_classloader",
                severity=Severity.HIGH,
                evidence="base64 decode combined with dynamic class loading",
                file=ef.arcname,
            ),
        )
