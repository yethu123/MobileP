#!/usr/bin/env python3
"""Unpack Xamarin / .NET for Android assemblies (XALZ = LZ4-block compressed PE files).

    python3 xamarin_unpack.py <assemblies.blob | libassembly-store.so> <outdir>

The blob is found in base.apk at assemblies/assemblies.blob (older builds) or
lib/<abi>/libassembly-store.so (.NET 8+). Uncompressed assemblies are not extracted.

.NET user strings are UTF-16LE; to list them from an unpacked assembly:

    strings -el <outdir>/<assembly>.bin
"""
from __future__ import annotations

import argparse
import re
import struct
from pathlib import Path

MAGIC = b"XALZ"
HEADER_SIZE = 12  # magic, descriptor index, uncompressed length
MIN_SIZE = 1000
MAX_SIZE = 200_000_000
NAME_RE = re.compile(rb"([A-Za-z0-9_.]{3,60})\.dll")
NAME_SEARCH_LIMIT = 200_000


def _read_length(source: bytes, position: int, length: int) -> tuple[int, int]:
    """Extend a 4-bit LZ4 length with its continuation bytes."""
    if length == 15:
        while True:
            byte = source[position]
            position += 1
            length += byte
            if byte != 255:
                break
    return length, position


def lz4_block(source: bytes, position: int, size: int) -> bytes:
    """Decompress one raw LZ4 block of known output size."""
    output = bytearray()
    while len(output) < size and position < len(source):
        token = source[position]
        literals, position = _read_length(source, position + 1, token >> 4)
        output += source[position:position + literals]
        position += literals
        if len(output) >= size:
            break
        offset = source[position] | (source[position + 1] << 8)
        length, position = _read_length(source, position + 2, token & 15)
        length += 4
        start = len(output) - offset
        if offset == 0 or start < 0:
            break
        if offset >= length:
            output += output[start:start + length]
        else:  # overlapping match, copy byte by byte
            for i in range(length):
                output.append(output[start + i])
    return bytes(output[:size])


def extract(data: bytes) -> list[bytes]:
    """Return every compressed PE assembly found in the blob."""
    assemblies = []
    for match in re.finditer(MAGIC, data):
        start = match.start()
        if start + HEADER_SIZE > len(data):
            continue
        _, size = struct.unpack_from("<II", data, start + 4)
        if not MIN_SIZE <= size <= MAX_SIZE:
            continue
        try:
            assembly = lz4_block(data, start + HEADER_SIZE, size)
        except IndexError:  # truncated or false-positive match
            continue
        if assembly.startswith(b"MZ"):
            assemblies.append(assembly)
    return assemblies


def guess_name(assembly: bytes, index: int) -> str:
    """Best effort: the first '*.dll' string in the assembly metadata."""
    match = NAME_RE.search(assembly[:NAME_SEARCH_LIMIT])
    stem = match.group(1).decode() if match else "asm"
    return f"{stem}_{index}.bin"


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("blob", type=Path, help="assemblies.blob or libassembly-store.so")
    parser.add_argument("outdir", type=Path)
    args = parser.parse_args()

    assemblies = extract(args.blob.read_bytes())
    args.outdir.mkdir(parents=True, exist_ok=True)
    for index, assembly in enumerate(assemblies):
        (args.outdir / guess_name(assembly, index)).write_bytes(assembly)
    print(len(assemblies), "assemblies decompressed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
