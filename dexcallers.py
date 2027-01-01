#!/usr/bin/env python3
"""Reverse lookup: which methods invoke a method with a given name?

    unzip app.apk 'classes*.dex' -d dex/
    python3 dexcallers.py dex/ loadUrl addJavascriptInterface
"""
from __future__ import annotations

import argparse
import os
import struct

from dexref import Dex, load_dex_files

MAX_STRING_LENGTH = 120


def find_callers(file_name: str, dex: Dex, targets: set[str]) -> None:
    wanted = {}
    for index in range(dex.method_count):
        cls, name = dex.method(index)
        if name in targets:
            wanted[index] = f"{cls}->{name}"
    if not wanted:
        return

    for class_name, _, _, class_data in dex.classes():
        if class_data == 0:
            continue
        try:
            methods = dex.methods_of(class_data)
        except (IndexError, struct.error):
            continue
        for _, method_index, _, code in methods:
            if code == 0:
                continue
            hits: list[str] = []
            strings: list[str] = []
            try:
                for kind, operand in dex.walk(code):
                    if kind == "invoke" and operand in wanted:
                        hits.append(wanted[operand])
                    elif kind == "str":
                        strings.append(dex.string(operand))
            except (IndexError, struct.error):
                continue
            if not hits:
                continue
            print(f"{file_name} :: {class_name}.{dex.method(method_index)[1]}  ->  "
                  f"{', '.join(dict.fromkeys(hits))}")
            for text in dict.fromkeys(strings):
                if text.strip() and len(text) < MAX_STRING_LENGTH:
                    print(f"        str {text!r}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("dex_dir", type=os.fspath, help="directory holding classes*.dex")
    parser.add_argument("methods", nargs="+", help="exact method names, e.g. loadUrl")
    args = parser.parse_args()

    for file_name, dex in load_dex_files(args.dex_dir):
        find_callers(file_name, dex, set(args.methods))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
