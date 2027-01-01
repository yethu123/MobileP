#!/usr/bin/env python3
"""Pure-Python DEX parser and class inspector. No Java or baksmali needed.

For every class whose descriptor matches a pattern, print each method's invoked methods, field
references and string constants. The parser is also used by the other dex*.py tools.

    unzip app.apk 'classes*.dex' -d dex/
    python3 dexref.py dex/ 'com/example/LoginActivity' [PATTERN ...]
"""
from __future__ import annotations

import argparse
import glob
import os
import re
import struct
import sys
from typing import Iterator

MAX_STRINGS_PER_METHOD = 40
NO_INDEX = 0xFFFFFFFF


def _instruction_sizes() -> list[int]:
    """Instruction length in 16-bit code units, indexed by opcode."""
    sizes = [1] * 256
    ranges = (
        (0x02, 0x02, 2), (0x03, 0x03, 3), (0x05, 0x05, 2), (0x06, 0x06, 3),
        (0x08, 0x08, 2), (0x09, 0x09, 3), (0x13, 0x13, 2), (0x14, 0x14, 3),
        (0x15, 0x16, 2), (0x17, 0x17, 3), (0x18, 0x18, 5), (0x19, 0x1A, 2),
        (0x1B, 0x1B, 3), (0x1C, 0x1C, 2), (0x1F, 0x20, 2), (0x22, 0x23, 2),
        (0x24, 0x26, 3), (0x29, 0x29, 2), (0x2A, 0x2C, 3), (0x2D, 0x3D, 2),
        (0x44, 0x6D, 2), (0x6E, 0x72, 3), (0x74, 0x78, 3), (0x90, 0xAF, 2),
        (0xD0, 0xE2, 2), (0xFA, 0xFB, 4), (0xFC, 0xFD, 3), (0xFE, 0xFF, 2),
    )
    for first, last, size in ranges:
        sizes[first:last + 1] = [size] * (last - first + 1)
    return sizes


SIZES = _instruction_sizes()
# invoke-kind and invoke-kind/range. invoke-custom (0xfc/0xfd) is left out on purpose: its
# operand is a call site index, not a method index.
INVOKE_OPCODES = frozenset(range(0x6E, 0x73)) | frozenset(range(0x74, 0x79))
CONST_STRING = 0x1A
CONST_STRING_JUMBO = 0x1B
FIELD_OPCODES = range(0x52, 0x6E)  # iget* / iput* / sget* / sput*


def read_uleb128(data: bytes, offset: int) -> tuple[int, int]:
    """Return (value, next offset)."""
    value = shift = 0
    while True:
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, offset
        shift += 7


class Dex:
    """Read-only view of one DEX file."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.string_count, self.string_offset = struct.unpack_from("<II", data, 56)
        self.type_count, self.type_offset = struct.unpack_from("<II", data, 64)
        self.field_count, self.field_offset = struct.unpack_from("<II", data, 80)
        self.method_count, self.method_offset = struct.unpack_from("<II", data, 88)
        self.class_count, self.class_offset = struct.unpack_from("<II", data, 96)
        self._strings: dict[int, str] = {}

    def string(self, index: int) -> str:
        if index in self._strings:
            return self._strings[index]
        if not 0 <= index < self.string_count:
            return "?"
        offset = struct.unpack_from("<I", self.data, self.string_offset + 4 * index)[0]
        length, start = read_uleb128(self.data, offset)
        raw = self.data[start:start + length * 4].split(b"\x00", 1)[0]
        value = self._strings[index] = raw.decode("utf-8", "replace")
        return value

    def type_name(self, index: int) -> str:
        if not 0 <= index < self.type_count:
            return "?"
        return self.string(struct.unpack_from("<I", self.data, self.type_offset + 4 * index)[0])

    def method(self, index: int) -> tuple[str, str]:
        """Return (class descriptor, method name)."""
        if not 0 <= index < self.method_count:
            return "?", "?"
        cls, _, name = struct.unpack_from("<HHI", self.data, self.method_offset + 8 * index)
        return self.type_name(cls), self.string(name)

    def field(self, index: int) -> tuple[str, str]:
        """Return (class descriptor, field name)."""
        if not 0 <= index < self.field_count:
            return "?", "?"
        cls, _, name = struct.unpack_from("<HHI", self.data, self.field_offset + 8 * index)
        return self.type_name(cls), self.string(name)

    def classes(self) -> Iterator[tuple[str, int, str, int]]:
        """Yield (descriptor, access flags, superclass, class data offset)."""
        for i in range(self.class_count):
            cls, access, superclass, _, _, _, class_data, _ = struct.unpack_from(
                "<8I", self.data, self.class_offset + 32 * i)
            parent = self.type_name(superclass) if superclass != NO_INDEX else ""
            yield self.type_name(cls), access, parent, class_data

    def methods_of(self, offset: int) -> list[tuple[str, int, int, int]]:
        """Return (group, method index, access flags, code offset) from a class_data_item."""
        counts = []
        for _ in range(4):  # static fields, instance fields, direct methods, virtual methods
            count, offset = read_uleb128(self.data, offset)
            counts.append(count)
        for _ in range(counts[0] + counts[1]):
            _, offset = read_uleb128(self.data, offset)
            _, offset = read_uleb128(self.data, offset)
        methods = []
        for group, count in (("direct", counts[2]), ("virtual", counts[3])):
            index = 0
            for _ in range(count):
                delta, offset = read_uleb128(self.data, offset)
                access, offset = read_uleb128(self.data, offset)
                code, offset = read_uleb128(self.data, offset)
                index += delta
                methods.append((group, index, access, code))
        return methods

    def _unit(self, base: int, position: int) -> int:
        return struct.unpack_from("<H", self.data, base + 2 * position)[0]

    def walk(self, code_offset: int) -> Iterator[tuple[str, int]]:
        """Yield ('invoke' | 'str' | 'field', index) for a method's instructions."""
        if code_offset == 0:
            return
        length = struct.unpack_from("<I", self.data, code_offset + 12)[0]
        base = code_offset + 16
        position = 0
        while position < length:
            unit = self._unit(base, position)
            opcode = unit & 0xFF
            if opcode == 0x00 and unit >> 8:  # switch and array payloads
                position += self._payload_size(base, position, unit >> 8)
                continue
            if position + 1 < length:
                if opcode in INVOKE_OPCODES:
                    yield "invoke", self._unit(base, position + 1)
                elif opcode == CONST_STRING:
                    yield "str", self._unit(base, position + 1)
                elif opcode == CONST_STRING_JUMBO:
                    yield "str", struct.unpack_from("<I", self.data, base + 2 * (position + 1))[0]
                elif opcode in FIELD_OPCODES:
                    yield "field", self._unit(base, position + 1)
            position += SIZES[opcode]

    def _payload_size(self, base: int, position: int, kind: int) -> int:
        if kind == 1:  # packed-switch
            return self._unit(base, position + 1) * 2 + 4
        if kind == 2:  # sparse-switch
            return self._unit(base, position + 1) * 4 + 2
        if kind == 3:  # fill-array-data
            width = self._unit(base, position + 1)
            count = struct.unpack_from("<I", self.data, base + 2 * (position + 2))[0]
            return (count * width + 1) // 2 + 4
        return 1


def load_dex_files(directory: str) -> Iterator[tuple[str, Dex]]:
    """Yield (file name, Dex) for every classes*.dex in a directory."""
    paths = sorted(glob.glob(os.path.join(directory, "classes*.dex")))
    if not paths:
        print(f"warning: no classes*.dex in {directory}", file=sys.stderr)
    for path in paths:
        with open(path, "rb") as handle:
            data = handle.read()
        try:
            dex = Dex(data)
        except struct.error as error:
            print(f"skip {path}: {error}", file=sys.stderr)
            continue
        yield os.path.basename(path), dex


def dump_class(dex: Dex, class_data: int) -> None:
    try:
        methods = dex.methods_of(class_data)
    except (IndexError, struct.error) as error:
        print(f"  <class_data error: {error}>")
        return
    for group, index, access, code in methods:
        print(f"  -- {group} {dex.method(index)[1]}  (access=0x{access:x})")
        if code == 0:
            print("       <abstract/native>")
            continue
        calls: list[str] = []
        strings: list[str] = []
        try:
            for kind, operand in dex.walk(code):
                if kind == "invoke":
                    calls.append("{}->{}".format(*dex.method(operand)))
                elif kind == "str":
                    strings.append(dex.string(operand))
        except (IndexError, struct.error) as error:
            print(f"       <bytecode error: {error}>")
        for call in dict.fromkeys(calls):
            print(f"       call {call}")
        for text in [s for s in dict.fromkeys(strings) if s.strip()][:MAX_STRINGS_PER_METHOD]:
            print(f"       str  {text!r}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("dex_dir", help="directory holding classes*.dex")
    parser.add_argument("patterns", nargs="+", type=re.compile,
                        help="regex matched against class descriptors, e.g. com/example/Login")
    args = parser.parse_args()

    for file_name, dex in load_dex_files(args.dex_dir):
        for name, access, superclass, class_data in dex.classes():
            if class_data == 0 or not any(p.search(name) for p in args.patterns):
                continue
            print(f"\n================ {name}   (super={superclass}, access=0x{access:x})"
                  f"  [{file_name}]")
            dump_class(dex, class_data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
