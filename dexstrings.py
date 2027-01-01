#!/usr/bin/env python3
"""Print every unique string in all DEX files of an APK.

    python3 dexstrings.py app.apk > strings.txt
"""
from __future__ import annotations

import argparse
import zipfile
from typing import Iterator

from dexref import Dex


def apk_strings(path: str) -> Iterator[str]:
    """Yield each distinct string once, in DEX file order."""
    seen: set[str] = set()
    with zipfile.ZipFile(path) as apk:
        for name in sorted(n for n in apk.namelist() if n.endswith(".dex")):
            dex = Dex(apk.read(name))
            for index in range(dex.string_count):
                value = dex.string(index)
                if value not in seen:
                    seen.add(value)
                    yield value


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("apk")
    args = parser.parse_args()

    for value in apk_strings(args.apk):
        print(value)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
