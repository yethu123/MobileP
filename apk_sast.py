#!/usr/bin/env python3
"""Decompile APKs with jadx, then scan the result for secrets with trufflehog.

Static and offline: trufflehog runs with --no-verification, so found credentials are never sent
to the issuing service. A missing external tool skips its stage instead of failing.

Input:   <apks>/<package>/{base.apk,splits/*.apk}
Output:  <out>/sast/<package>.json   per-app findings
         <out>/SAST_REPORT.md        summary across all apps (contains secret excerpts)
Work files go to --work (a native Linux filesystem is much faster than /mnt/*) and are deleted
after each app unless --keep is given.

Each folder can be set by argument or environment variable:
    --apks  SAST_APKS  ./apks
    --out   SAST_OUT   ./analysis
    --work  SAST_WORK  ~/.cache/apk_sast

    python3 apk_sast.py --apks apks/ --out analysis/ --workers 2
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
import zipfile
from concurrent.futures import ProcessPoolExecutor, as_completed

HOME = os.path.expanduser("~")
JADX = os.environ.get("JADX_BIN") or shutil.which("jadx") or os.path.join(HOME, "tools", "jadx", "bin", "jadx")

# third-party code that is not the target's own attack surface
LIB_PATH_RE = re.compile(
    r"/sources/(androidx|android|kotlinx?|com/google|com/facebook|com/squareup|okhttp3|okio|retrofit2|"
    r"org/(apache|bouncycastle|jetbrains|slf4j|checkerframework|intellij|conscrypt|json|xmlpull|w3c)|"
    r"io/(reactivex|grpc|netty|sentry|opencensus|opentelemetry|branch|realm)|"
    r"com/(airbnb|bumptech|braze|appboy|appsflyer|adjust|datadog|mixpanel|amplitude|segment|stripe|"
    r"braintreepayments|paypal|onesignal|mapbox|fasterxml|amazonaws|microsoft|adobe|crashlytics|"
    r"newrelic|apollographql|auth0|dynatrace|salesforce|medallia|qualtrics|usercentrics|"
    r"urbanairship|airship|batch|clevertap|leanplum|optimizely|launchdarkly|zendesk|intercom)|"
    r"dagger|javax|java|j\$|a[0-9a-z]?/|b[0-9a-z]?/)")
NOISE_FILE_RE = re.compile(r"(\.min\.js|/node_modules/|/META-INF/|/kotlin/|/okhttp3/|\.kotlin_module$)")

SKIP_EXT = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".mp4", ".mp3", ".ogg", ".wav", ".ttf", ".otf",
            ".woff", ".woff2", ".so", ".webm", ".mov", ".lottie", ".riv", ".atlas", ".pak", ".bin", ".dat")


def have(binary: str) -> bool:
    return bool(binary) and (os.path.isfile(binary) or shutil.which(binary) is not None)


def run(cmd: list, timeout: int, cwd: str | None = None) -> tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd, stdin=subprocess.DEVNULL)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except OSError as e:
        return 127, "", str(e)


def apk_files(pkg_dir: str) -> list:
    out = []
    base = os.path.join(pkg_dir, "base.apk")
    if os.path.isfile(base):
        out.append(base)
    sp = os.path.join(pkg_dir, "splits")
    if os.path.isdir(sp):
        out += sorted(os.path.join(sp, f) for f in os.listdir(sp) if f.endswith(".apk"))
    return out


def unzip_raw(apks: list, dest: str) -> None:
    """Extract non-media entries so trufflehog can see assets, res, lib config."""
    for i, a in enumerate(apks):
        try:
            with zipfile.ZipFile(a) as z:
                for info in z.infolist():
                    n = info.filename
                    if n.endswith("/") or n.lower().endswith(SKIP_EXT) or info.file_size > 40 * 1024 * 1024:
                        continue
                    if n.endswith(".dex"):
                        continue  # jadx handles bytecode; raw dex is binary noise for trufflehog
                    target = os.path.join(dest, f"a{i}", n)
                    if not os.path.realpath(target).startswith(os.path.realpath(dest) + os.sep):
                        continue  # zip-slip guard
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    with z.open(info) as src, open(target, "wb") as dst:
                        shutil.copyfileobj(src, dst)
        except (zipfile.BadZipFile, OSError):
            continue


def jadx_decompile(apks: list, dest: str, timeout: int) -> dict:
    if not have(JADX):
        return {"status": "skipped", "reason": "jadx not installed"}
    st = {"status": "ok", "apks": []}
    for i, a in enumerate(apks):
        out = os.path.join(dest, f"j{i}")
        rc, _, err = run([JADX, "-d", out, "--threads-count", "2", "--no-debug-info", "--log-level", "ERROR", a],
                         timeout=timeout)
        # jadx exits non-zero when ANY class fails; the output is still usable
        n = sum(len(f) for _, _, f in os.walk(os.path.join(out, "sources"))) if os.path.isdir(out) else 0
        st["apks"].append({"apk": os.path.basename(a), "rc": rc, "java_files": n, "timeout": rc == 124})
    if not any(x["java_files"] for x in st["apks"]):
        st["status"] = "failed"
    return st


def trufflehog_scan(path: str, timeout: int) -> dict:
    if not have("trufflehog"):
        return {"status": "skipped", "reason": "trufflehog not installed", "findings": []}
    rc, out, err = run(["trufflehog", "filesystem", path, "--no-verification", "--json", "--no-update",
                        "--results=unverified,unknown"], timeout=timeout)
    found, seen = [], set()
    for line in out.splitlines():
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if "DetectorName" not in d:
            continue
        fs = (d.get("SourceMetadata", {}).get("Data", {}) or {}).get("Filesystem", {}) or {}
        f = fs.get("file", "")
        key = (d["DetectorName"], d.get("Raw", "")[:80])
        if key in seen:
            continue
        seen.add(key)
        found.append({"detector": d["DetectorName"], "file": f.replace(path, ""), "line": fs.get("line"),
                      "raw": d.get("Raw", "")[:200], "verified": False})
    return {"status": "ok" if rc in (0, 183) else f"rc={rc}", "findings": found}


def split_first_party(findings: list, work: str) -> tuple[list, int]:
    keep, lib = [], 0
    for f in findings:
        p = (f.get("file") or "").replace(work, "")
        if LIB_PATH_RE.search(p) or NOISE_FILE_RE.search(p):
            lib += 1
            continue
        f["file"] = p
        keep.append(f)
    return keep, lib


def analyze(pkg: str, apks_dir: str, out_dir: str, work_root: str, args) -> dict:
    t0 = time.time()
    pkg_dir = os.path.join(apks_dir, pkg)
    apks = apk_files(pkg_dir)
    res = {"package": pkg, "apks": [os.path.basename(a) for a in apks]}
    if not apks:
        res["status"] = "no apk"
        return res
    work = os.path.join(work_root, pkg)
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    try:
        t = time.time()
        unzip_raw(apks, os.path.join(work, "raw"))
        res["jadx"] = jadx_decompile(apks, os.path.join(work, "jadx"), args.jadx_timeout)
        res["t_jadx"], t = round(time.time() - t), time.time()
        res["trufflehog"] = trufflehog_scan(work, args.th_timeout)
        res["t_trufflehog"], t = round(time.time() - t), time.time()
        th_keep, th_lib = split_first_party(res["trufflehog"]["findings"], work)
        res["trufflehog"]["findings"], res["trufflehog"]["library_filtered"] = th_keep, th_lib
        res["status"] = "ok"
    finally:
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)
    res["seconds"] = round(time.time() - t0)
    os.makedirs(os.path.join(out_dir, "sast"), exist_ok=True)
    with open(os.path.join(out_dir, "sast", pkg + ".json"), "w") as fh:
        json.dump(res, fh, indent=1)
    return res


def write_report(results: list, out_dir: str) -> str:
    lines = ["# APK SAST report (jadx + trufflehog)", "",
             "Static only. trufflehog ran with `--no-verification`: every secret is **[POSSIBLE]** until its consumer is traced.", "",
             "| package | jadx java files | trufflehog | secs |", "|---|---|---|---|"]
    for r in sorted(results, key=lambda r: -len(r.get("trufflehog", {}).get("findings", []))):
        if r.get("status") != "ok":
            lines.append(f"| {r['package']} | {r.get('status')} | | |")
            continue
        jf = sum(a["java_files"] for a in r["jadx"].get("apks", [])) if r["jadx"].get("apks") else r["jadx"].get("status")
        lines.append(f"| {r['package']} | {jf} | {len(r['trufflehog']['findings'])} | {r.get('seconds')} |")
    lines += ["", "## trufflehog hits (first-party paths only)", ""]
    for r in results:
        for f in r.get("trufflehog", {}).get("findings", []):
            lines.append(f"- `{r['package']}` **{f['detector']}** `{f['file']}`:{f['line']} — `{f['raw'][:90]}`")
    path = os.path.join(out_dir, "SAST_REPORT.md")
    with open(path, "w") as fh:
        fh.write("\n".join(lines) + "\n")
    return path


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--apks", default=os.environ.get("SAST_APKS") or "apks",
                    help="dir of <pkg>/{base.apk,splits/} (env: SAST_APKS, default: ./apks)")
    ap.add_argument("-o", "--out", default=os.environ.get("SAST_OUT") or "analysis",
                    help="report directory (env: SAST_OUT, default: ./analysis)")
    ap.add_argument("--work",
                    default=os.environ.get("SAST_WORK") or os.path.join(HOME, ".cache", "apk_sast"),
                    help="scratch directory for jadx output (env: SAST_WORK)")
    ap.add_argument("--pkgs", help="comma list (default: every dir under --apks)")
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--jadx-timeout", type=int, default=1200)
    ap.add_argument("--th-timeout", type=int, default=900)
    ap.add_argument("--keep", action="store_true", help="keep jadx output")
    ap.add_argument("--redo", action="store_true", help="re-run apps that already have sast/<pkg>.json")
    args = ap.parse_args()
    if not os.path.isdir(args.apks):
        ap.error(f"--apks is not a directory: {args.apks} (set --apks or SAST_APKS)")

    for name, ok in (("jadx", have(JADX)), ("trufflehog", have("trufflehog"))):
        print(f"  {'ok  ' if ok else 'MISS'} {name}")

    pkgs = args.pkgs.split(",") if args.pkgs else sorted(d for d in os.listdir(args.apks) if os.path.isdir(os.path.join(args.apks, d)))
    done = {}
    if not args.redo:
        for p in list(pkgs):
            f = os.path.join(args.out, "sast", p + ".json")
            if os.path.isfile(f):
                with open(f) as fh:
                    done[p] = json.load(fh)
                pkgs.remove(p)
    results = list(done.values())
    os.makedirs(args.work, exist_ok=True)
    with ProcessPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(analyze, p, args.apks, args.out, args.work, args): p for p in pkgs}
        for i, fu in enumerate(as_completed(futs), 1):
            p = futs[fu]
            try:
                r = fu.result()
            except Exception as e:  # one bad app must not kill the batch
                r = {"package": p, "status": f"error: {e}"}
            results.append(r)
            print(f"[{i}/{len(pkgs)}] {p:55s} {r.get('status')} th={len(r.get('trufflehog', {}).get('findings', []))} "
                  f"{r.get('seconds', '')}s", flush=True)
    print("report:", write_report(results, args.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
