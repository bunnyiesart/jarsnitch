"""Minimal Java .class constant-pool reader.

This extracts the UTF-8 constant strings (class names, method names, string
literals) from a compiled class WITHOUT loading or executing it. It is a plain
byte parser; it never touches a class loader.
"""

from __future__ import annotations

import struct

_MAGIC = 0xCAFEBABE
_TAG_UTF8 = 1
_TAG_CLASS = 7
_HEADER_LEN = 10  # magic(4) + minor(2) + major(2) + constant_pool_count(2)

# Constant-pool tag -> number of bytes to skip for tags we do not read.
# Long (5) and Double (6) are handled separately: they occupy two pool slots.
_SKIP_BYTES: dict[int, int] = {
    3: 4,  # Integer
    4: 4,  # Float
    8: 2,  # String
    9: 4,  # Fieldref
    10: 4,  # Methodref
    11: 4,  # InterfaceMethodref
    12: 4,  # NameAndType
    15: 3,  # MethodHandle
    16: 2,  # MethodType
    17: 4,  # Dynamic
    18: 4,  # InvokeDynamic
    19: 2,  # Module
    20: 2,  # Package
}


def extract_strings(data: bytes) -> list[str]:
    """Return the UTF-8 constants of a classfile, or [] if it is not one.

    Parsing is defensive: a truncated or malformed class yields whatever was
    read so far rather than raising, because inputs are untrusted.
    """
    if len(data) < _HEADER_LEN or struct.unpack_from(">I", data, 0)[0] != _MAGIC:
        return []

    pool_count = struct.unpack_from(">H", data, 8)[0]
    strings: list[str] = []
    offset = 10
    index = 1
    try:
        while index < pool_count:
            tag = data[offset]
            offset += 1
            if tag == _TAG_UTF8:
                length = struct.unpack_from(">H", data, offset)[0]
                offset += 2
                raw = data[offset : offset + length]
                offset += length
                strings.append(raw.decode("utf-8", errors="replace"))
            elif tag == _TAG_CLASS:
                offset += 2
            elif tag in (5, 6):  # Long / Double take two pool slots.
                offset += 8
                index += 1
            else:
                offset += _SKIP_BYTES.get(tag, 0)
            index += 1
    except (IndexError, struct.error):
        pass
    return strings
