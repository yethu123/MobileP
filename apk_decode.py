#!/usr/bin/env python3
"""Decompile selected DEX files of a downloaded APK to smali with apktool. Static only.

    python3 apk_decode.py <package> --class CrossAppLoginService   # dex files holding the class
    python3 apk_decode.py <package> --dex classes7.dex             # explicit dex
    python3 apk_decode.py <package> --all                          # every dex (~12x dex size)
    python3 apk_decode.py <package> --all --apk-root ~/apks -o ~/decoded

apktool only baksmalis when the APK has a primary classes.dex, and a full decode of a multidex
app is 100-400 MB, so each chosen dex is repacked next to the manifest as classes.dex and decoded
alone.

Input:   <root>/<package>/{base.apk,splits/*.apk}; roots come from --apk-root, else $APK_ROOTS,
         else ./apks
Output:  <out>/<package>/{AndroidManifest.txt, smali_<apk>_<dex>/}; <out> comes from --out,
         else $DECODED_OUT, else ./decoded
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

import axml

DEX_RE = re.compile(r"^classes\d*\.dex$")
SMALI_PER_DEX = 12  # disk estimate: smali is roughly 12x the dex size


def default_roots() -> list[Path]:
    value = os.environ.get("APK_ROOTS") or "apks"
    return [Path(p) for p in value.split(os.pathsep) if p]


def free_space(path: Path) -> int:
    """Free bytes on the filesystem that will hold path, which may not exist yet."""
    path = path.resolve()
    while not path.exists():
        path = path.parent
    return shutil.disk_usage(path).free


def find_apks(pkg: str, roots: list[Path]) -> list[Path]:
    for root in roots:
        d = root / pkg
        if (d / "base.apk").exists():
            return [d / "base.apk"] + sorted((d / "splits").glob("*.apk"))
    return []


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("package")
    ap.add_argument("--class", dest="cls", help="regex matched against class descriptors (dots or slashes)")
    ap.add_argument("--dex", action="append", default=[], help="dex name, e.g. classes7.dex (repeatable)")
    ap.add_argument("--all", action="store_true", help="decode every dex")
    ap.add_argument("--force", action="store_true", help="skip the free-disk check")
    ap.add_argument("--apk-root", action="append", type=Path, metavar="DIR",
                    help="directory holding <package>/base.apk (repeatable; env: APK_ROOTS)")
    ap.add_argument("-o", "--out", type=Path,
                    default=Path(os.environ.get("DECODED_OUT") or "decoded"),
                    help="output directory (env: DECODED_OUT, default: ./decoded)")
    a = ap.parse_args()
    roots = a.apk_root or default_roots()

    if not shutil.which("apktool") or not shutil.which("java"):
        print("[skip] apktool/java not installed")
        return 0
    if not (a.cls or a.dex or a.all):
        ap.error("give --class, --dex or --all")
    apks = find_apks(a.package, roots)
    if not apks:
        print("[skip] no APK for %s under %s (set --apk-root or APK_ROOTS)"
              % (a.package, ", ".join(map(str, roots))))
        return 0

    pat = re.compile(a.cls.replace(".", "/").encode()) if a.cls else None
    picked = []  # (apk, dex name, size)
    for apk in apks:
        with zipfile.ZipFile(apk) as z:
            for i in z.infolist():
                if not DEX_RE.match(i.filename):
                    continue
                if a.all or i.filename in a.dex or (pat and pat.search(z.read(i.filename))):
                    picked.append((apk, i.filename, i.file_size))
    if not picked:
        print("[none] nothing matched in %d apk(s)" % len(apks))
        return 0

    need = sum(p[2] for p in picked) * SMALI_PER_DEX
    free = free_space(a.out)
    print("dex to decode: %s (~%d MB smali, %d MB free)" % (
        ", ".join("%s:%s" % (p[0].stem, p[1]) for p in picked), need >> 20, free >> 20))
    if need * 2 > free and not a.force:
        print("[abort] not enough free disk; use --class/--dex to narrow, or --force")
        return 1

    dest = a.out / a.package
    dest.mkdir(parents=True, exist_ok=True)
    try:
        with zipfile.ZipFile(apks[0]) as z:
            (dest / "AndroidManifest.txt").write_text(axml.decode(z.read("AndroidManifest.xml")))
    except Exception as e:  # manifest text is a convenience, not required
        print("[warn] manifest text not written: %s" % e)

    done = []
    for apk, dex, _ in picked:
        tag = "smali_%s_%s" % (apk.stem, dex[:-4])
        target = dest / tag
        if target.exists():
            print("[have] %s" % tag)
            done.append(target)
            continue
        with tempfile.TemporaryDirectory(prefix="apkdec_") as tmp:
            mini = os.path.join(tmp, "mini.apk")
            with zipfile.ZipFile(apk) as z, zipfile.ZipFile(mini, "w", zipfile.ZIP_DEFLATED) as m:
                m.writestr("AndroidManifest.xml", z.read("AndroidManifest.xml"))
                m.writestr("classes.dex", z.read(dex))
            r = subprocess.run(["apktool", "d", "-r", "-f", "-o", os.path.join(tmp, "out"), mini],
                               stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=900)
            smali = Path(tmp, "out", "smali")
            if r.returncode != 0 or not smali.is_dir():
                print("[fail] %s %s: %s" % (apk.name, dex, (r.stderr or r.stdout).strip()[-300:]))
                continue
            shutil.move(str(smali), str(target))
        print("[ok] %s" % tag)
        done.append(target)

    if pat:
        cpat = re.compile(pat.pattern.decode())
        hits = [p for d in done for p in d.rglob("*.smali") if cpat.search(str(p.relative_to(d)))]
        for p in sorted(hits)[:40]:
            print("  " + str(p))
        if len(hits) > 40:
            print("  ... %d more" % (len(hits) - 40))
    print("output: %s" % dest)
    return 0


if __name__ == "__main__":
    sys.exit(main())
