"""Fixtures: build benign-looking jars at test time.

No real malware is ever downloaded or committed. Classes are minimal, valid
constant-pool stubs carrying only the strings a check should react to.
"""

from __future__ import annotations

import struct
import zipfile
from pathlib import Path


def make_class(strings: list[str]) -> bytes:
    """Build a minimal valid .class carrying ``strings`` as UTF-8 constants.

    Only the header and constant pool are emitted; that is all the reader needs
    and all a static string scan inspects.
    """
    out = bytearray()
    out += struct.pack(">I", 0xCAFEBABE)  # magic
    out += struct.pack(">H", 0)  # minor version
    out += struct.pack(">H", 52)  # major version (Java 8)
    out += struct.pack(">H", len(strings) + 1)  # constant_pool_count
    for s in strings:
        raw = s.encode("utf-8")
        out += struct.pack(">B", 1)  # CONSTANT_Utf8
        out += struct.pack(">H", len(raw))
        out += raw
    return bytes(out)


def write_jar(path: Path, entries: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return path


_MANIFEST = b"Manifest-Version: 1.0\r\nMain-Class: net.example.mod.Entry\r\n"


def clean_mod(path: Path) -> Path:
    return write_jar(
        path,
        {
            "META-INF/MANIFEST.MF": _MANIFEST,
            "fabric.mod.json": b'{"id":"example","version":"1.0.0"}',
            "net/example/mod/Entry.class": make_class(
                ["net/example/mod/Entry", "onInitialize", "Hello from example mod"],
            ),
            "assets/example/icon.png": b"\x89PNG\r\n\x1a\n not really a png",
        },
    )
