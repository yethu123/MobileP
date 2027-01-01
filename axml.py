#!/usr/bin/env python3
"""Decode a binary AndroidManifest.xml (AXML) to text. No Java, aapt or androguard needed.

    python3 axml.py app.apk > manifest.txt
    python3 axml.py AndroidManifest.xml
"""
from __future__ import annotations

import argparse
import struct
import zipfile

# android:* attribute resource IDs -> names. AAPT2 output may leave the attribute-name string
# blank and emit only the resource ID.
ATTRIBUTE_NAMES = {
    0x01010000: "theme", 0x01010001: "label", 0x01010002: "icon", 0x01010003: "name",
    0x01010004: "readPermission", 0x01010005: "writePermission", 0x01010006: "permission",
    0x01010007: "permissionGroup", 0x01010009: "protectionLevel", 0x0101000B: "sharedUserId",
    0x0101000E: "enabled", 0x0101000F: "debuggable", 0x01010010: "exported",
    0x01010011: "process", 0x01010012: "taskAffinity", 0x01010013: "multiprocess",
    0x01010015: "clearTaskOnLaunch", 0x01010016: "stateNotNeeded",
    0x01010017: "excludeFromRecents", 0x01010018: "authorities", 0x01010019: "syncable",
    0x0101001B: "grantUriPermissions", 0x0101001C: "priority", 0x0101001D: "launchMode",
    0x0101001E: "screenOrientation", 0x0101001F: "configChanges", 0x01010020: "description",
    0x01010021: "targetPackage", 0x01010024: "value", 0x01010025: "resource",
    0x01010026: "mimeType", 0x01010027: "scheme", 0x01010028: "host", 0x01010029: "port",
    0x0101002A: "path", 0x0101002B: "pathPrefix", 0x0101002C: "pathPattern",
    0x0101002D: "allowTaskReparenting", 0x01010073: "maxSdkVersion",
    0x010100D3: "windowSoftInputMode", 0x0101020C: "minSdkVersion", 0x0101021B: "versionCode",
    0x0101021C: "versionName", 0x01010270: "targetSdkVersion", 0x01010280: "allowBackup",
    0x010102B7: "installLocation", 0x01010357: "hardwareAccelerated", 0x0101036E: "required",
    0x010103A6: "largeHeap", 0x010103F6: "noHistory", 0x01010474: "pathAdvancedPattern",
    0x010104EB: "fullBackupContent", 0x010104EC: "usesCleartextTraffic",
    0x010104EE: "autoVerify", 0x01010505: "directBootAware",
    0x01010527: "networkSecurityConfig", 0x0101054C: "roundIcon",
    0x0101057A: "appComponentFactory", 0x01010603: "requestLegacyExternalStorage",
    0x0101060A: "allowNativeHeapPointerTagging", 0x01010624: "pathSuffix",
    0x01010625: "pathAdvancedPattern", 0x0101063F: "exported",
}
TYPE_NAMES = {0: "null", 1: "@ref", 2: "?attr", 3: "str", 4: "float", 5: "dim", 6: "frac",
              0x10: "int", 0x11: "hex", 0x12: "bool"}

CHUNK_STRING_POOL = 0x0001
CHUNK_START_ELEMENT = 0x0102
CHUNK_END_ELEMENT = 0x0103
CHUNK_RESOURCE_MAP = 0x0180
UTF8_FLAG = 1 << 8


def _read_utf8_length(data: bytes, offset: int) -> tuple[int, int]:
    length = data[offset]
    offset += 1
    if length & 0x80:
        length = ((length & 0x7F) << 8) | data[offset]
        offset += 1
    return length, offset


def _read_pool_string(data: bytes, offset: int, utf8: bool) -> str:
    if utf8:
        _, offset = _read_utf8_length(data, offset)  # UTF-16 length, unused
        length, offset = _read_utf8_length(data, offset)
        return data[offset:offset + length].decode("utf-8", "replace")
    length = struct.unpack_from("<H", data, offset)[0]
    offset += 2
    if length & 0x8000:
        length = ((length & 0x7FFF) << 16) | struct.unpack_from("<H", data, offset)[0]
        offset += 2
    return data[offset:offset + length * 2].decode("utf-16-le", "replace")


def _read_string_pool(data: bytes, chunk: int) -> list[str]:
    header_size = struct.unpack_from("<H", data, chunk + 2)[0]
    count, _, flags, strings_start, _ = struct.unpack_from("<5I", data, chunk + 8)
    offsets = struct.unpack_from(f"<{count}I", data, chunk + header_size)
    strings = []
    for offset in offsets:
        try:
            strings.append(_read_pool_string(data, chunk + strings_start + offset,
                                             bool(flags & UTF8_FLAG)))
        except (IndexError, struct.error):
            strings.append("")
    return strings


def _lookup(pool: list[str], index: int, default: str = "") -> str:
    return pool[index] if 0 <= index < len(pool) else default


def _format_value(pool: list[str], kind: int, raw: int, value: int) -> str:
    if kind == 3:
        return _lookup(pool, raw, _lookup(pool, value))
    if kind == 0x12:
        return "true" if value else "false"
    if kind == 1:
        return f"@0x{value:08x}"
    if kind == 0x10:
        return str(value if value < 2**31 else value - 2**32)
    if kind == 0x11:
        return f"0x{value:08x}"
    return f"{TYPE_NAMES.get(kind, kind)}:{value}"


def _start_element(data: bytes, chunk: int, pool: list[str],
                   resource_map: list[int]) -> tuple[str, list[str]]:
    name_index = struct.unpack_from("<i", data, chunk + 20)[0]
    start, size, count = struct.unpack_from("<3H", data, chunk + 24)
    attributes = []
    for i in range(count):
        offset = chunk + 16 + start + i * size
        namespace, key_index, raw = struct.unpack_from("<3i", data, offset)
        _, _, kind = struct.unpack_from("<HBB", data, offset + 12)
        value = struct.unpack_from("<I", data, offset + 16)[0]
        key = _lookup(pool, key_index)
        if not key and key_index < len(resource_map):
            resource = resource_map[key_index]
            key = ATTRIBUTE_NAMES.get(resource, f"attr_0x{resource:08x}")
        prefix = "android:" if "android" in _lookup(pool, namespace) else ""
        attributes.append(f'{prefix}{key}="{_format_value(pool, kind, raw, value)}"')
    return _lookup(pool, name_index, "?"), attributes


def decode(data: bytes) -> str:
    """Return an indented text rendering of a binary XML document."""
    pool: list[str] = []
    resource_map: list[int] = []
    lines: list[str] = []
    depth = 0
    offset = 8  # skip the file header
    while offset < len(data) - 8:
        kind, header_size, size = struct.unpack_from("<HHI", data, offset)
        if size <= 0:
            break
        if kind == CHUNK_STRING_POOL:
            pool = _read_string_pool(data, offset)
        elif kind == CHUNK_RESOURCE_MAP:
            count = (size - header_size) // 4
            resource_map = list(struct.unpack_from(f"<{count}I", data, offset + header_size))
        elif kind == CHUNK_START_ELEMENT:
            name, attributes = _start_element(data, offset, pool, resource_map)
            tag = " ".join([name, *attributes])
            lines.append(f"{'  ' * depth}<{tag}>")
            depth += 1
        elif kind == CHUNK_END_ELEMENT:
            depth = max(0, depth - 1)
            name = _lookup(pool, struct.unpack_from("<i", data, offset + 20)[0], "?")
            lines.append(f"{'  ' * depth}</{name}>")
        offset += size
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("source", help="an APK/zip, or an extracted AndroidManifest.xml")
    args = parser.parse_args()

    if args.source.endswith((".apk", ".zip")):
        with zipfile.ZipFile(args.source) as archive:
            data = archive.read("AndroidManifest.xml")
    else:
        with open(args.source, "rb") as handle:
            data = handle.read()

    text = decode(data)
    if not text:
        parser.error(f"{args.source}: no XML elements found, is it binary AXML?")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
