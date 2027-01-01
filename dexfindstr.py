#!/usr/bin/env python3
"""Find methods that load a matching string constant, and show their calls, strings and fields.

    unzip app.apk 'classes*.dex' -d dex/
    python3 dexfindstr.py dex/ 'https?://'
"""
from __future__ import annotations

import argparse
import re
import struct

from dexref import Dex, load_dex_files


def print_operation(dex: Dex, kind: str, operand: int) -> None:
    if kind == "invoke":
        print("   call {}->{}".format(*dex.method(operand)))
    elif kind == "str":
        text = dex.string(operand)
        if text.strip():
            print(f"   STR  {text!r}")
    else:
        print("   fld  {}->{}".format(*dex.field(operand)))


def search(file_name: str, dex: Dex, pattern: re.Pattern[str]) -> None:
    matching = {i for i in range(dex.string_count) if pattern.search(dex.string(i))}
    if not matching:
        return

    for class_name, _, _, class_data in dex.classes():
        if class_data == 0:
            continue
        try:
            methods = dex.methods_of(class_data)
        except (IndexError, struct.error):
            continue
        for group, method_index, _, code in methods:
            if code == 0:
                continue
            try:
                operations = list(dex.walk(code))
            except (IndexError, struct.error):
                continue
            if not any(kind == "str" and operand in matching for kind, operand in operations):
                continue
            print(f"\n===== {file_name} :: {class_name}.{dex.method(method_index)[1]}  [{group}]")
            for kind, operand in operations:
                print_operation(dex, kind, operand)


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("dex_dir", help="directory holding classes*.dex")
    parser.add_argument("pattern", type=re.compile, help="regex searched in string constants")
    args = parser.parse_args()

    for file_name, dex in load_dex_files(args.dex_dir):
        search(file_name, dex, args.pattern)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
