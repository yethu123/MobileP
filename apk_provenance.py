#!/usr/bin/env python3
"""Report the signing metadata of an APK before trusting it as the genuine app.

Lists the APK Signing Block entries (v2/v3 signature schemes and the Google Play Source Stamp)
and, if openssl is on PATH, prints the v1 (JAR) signer certificate from META-INF/*.RSA|DSA|EC.

This reports what is PRESENT. It does not verify any signature, so a listed block or stamp is not
proof of authenticity; use `apksigner verify --print-certs` for that. A missing Source Stamp is
not proof of tampering either: F-Droid and directly distributed apps do not have one.

    python3 apk_provenance.py base.apk
    python3 apk_provenance.py base.apk --json
"""

from __future__ import annotations

import argparse
import io
import json
import re
import struct
import subprocess
import sys
import zipfile

SIG_BLOCK_IDS = {
    0x7109871a: "APK Signature Scheme v2",
    0xf05368c0: "APK Signature Scheme v3",
    0x1b93ad61: "APK Signature Scheme v4 (stub)",
    0x6dff800d: "Google Play SOURCE STAMP",
    0x2146444e: "Google Play metadata (padding/meta)",
    0x42726577: "Verity padding block",
    0x504b4453: "Dependency metadata",
}


def parse_signing_block(data: bytes) -> dict:
    """Locate and parse the APK Signing Block per the Android spec. Returns
    {'present': bool, 'entries': [{'id_hex':..,'name':..,'len':..}], ...}."""
    eocd = data.rfind(b"PK\x05\x06")
    if eocd == -1:
        return {"present": False, "reason": "not a valid zip (no EOCD record found)"}
    cd_off = struct.unpack_from("<I", data, eocd + 16)[0]
    magic_off = cd_off - 16
    if data[magic_off:magic_off + 16] != b"APK Sig Block 42":
        return {"present": False, "reason": "no APK Signing Block magic before central directory"}
    size_from_end = struct.unpack_from("<Q", data, cd_off - 24)[0]
    start = cd_off - 8 - size_from_end
    size_from_start = struct.unpack_from("<Q", data, start)[0]
    entries = []
    p = start + 8
    end = cd_off - 24
    while p < end:
        length = struct.unpack_from("<Q", data, p)[0]
        p += 8
        if length < 4 or p + length > cd_off:
            break
        pair_id = struct.unpack_from("<I", data, p)[0]
        entries.append({
            "id_hex": f"0x{pair_id:08x}",
            "name": SIG_BLOCK_IDS.get(pair_id, "(unknown)"),
            "len": length - 4,
        })
        p += length
    return {
        "present": True,
        "size_bytes": size_from_end,
        "sizes_consistent": size_from_end == size_from_start,
        "entries": entries,
    }


def v1_signer(data: bytes) -> dict | None:
    """Extract subject/issuer/fingerprint from the first META-INF/*.RSA|DSA|EC
    file via openssl, if present and openssl is available."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        return None
    cert_names = [n for n in zf.namelist()
                  if re.match(r"META-INF/[^/]+\.(RSA|DSA|EC)$", n)]
    if not cert_names:
        return None
    raw = zf.read(cert_names[0])
    try:
        p1 = subprocess.run(["openssl", "pkcs7", "-inform", "DER", "-print_certs"],
                            input=raw, capture_output=True, timeout=15)
        p2 = subprocess.run(["openssl", "x509", "-noout", "-subject", "-issuer",
                             "-dates", "-fingerprint", "-sha256"],
                            input=p1.stdout, capture_output=True, timeout=15)
        text = p2.stdout.decode("utf-8", "replace").strip()
        if not text:
            return {"cert_file": cert_names[0], "error": "openssl produced no output"}
        out = {"cert_file": cert_names[0]}
        for line in text.splitlines():
            if "=" in line:
                k, _, v = line.partition("=")
                out[k.strip().lower().replace(" ", "_")] = v.strip()
            elif line.strip():
                out.setdefault("raw", []).append(line.strip())
        return out
    except (OSError, subprocess.TimeoutExpired):
        return {"cert_file": cert_names[0], "error": "openssl not available or failed"}


def check(apk_path: str) -> dict:
    with open(apk_path, "rb") as fh:
        data = fh.read()
    block = parse_signing_block(data)
    result = {"file": apk_path, "size_bytes": len(data), "signing_block": block}
    if block.get("present"):
        names = {e["name"] for e in block["entries"]}
        result["has_v2"] = "APK Signature Scheme v2" in names
        result["has_v3"] = "APK Signature Scheme v3" in names
        result["has_play_source_stamp"] = "Google Play SOURCE STAMP" in names
    signer = v1_signer(data)
    if signer:
        result["v1_signer"] = signer
    return result


def render_text(result: dict) -> str:
    lines = [f"# APK provenance — {result['file']}", f"size: {result['size_bytes']:,} bytes"]
    block = result["signing_block"]
    if not block.get("present"):
        lines.append(f"APK Signing Block: ABSENT ({block.get('reason')})")
        lines.append("  -> v1-signature-only or unsigned; treat with more suspicion,")
        lines.append("     not less — modern legitimate apps carry v2/v3.")
    else:
        lines.append(f"APK Signing Block: present, {block['size_bytes']} bytes "
                     f"(size fields consistent: {block['sizes_consistent']})")
        for e in block["entries"]:
            lines.append(f"  {e['id_hex']}  len={e['len']:<8} {e['name']}")
        lines.append("")
        lines.append(f"v2 signature: {'yes' if result.get('has_v2') else 'NO'}")
        lines.append(f"v3 signature: {'yes' if result.get('has_v3') else 'NO'}")
        lines.append(f"Play Source Stamp: {'PRESENT' if result.get('has_play_source_stamp') else 'absent'}"
                     f"{' (this build passed through Google Play)' if result.get('has_play_source_stamp') else ''}")
    signer = result.get("v1_signer")
    if signer:
        lines.append("")
        lines.append(f"v1 (JAR) signer cert — {signer.get('cert_file')}:")
        if signer.get("error"):
            lines.append(f"  could not read: {signer['error']}")
        else:
            for k in ("subject", "issuer", "notbefore", "notafter", "sha256_fingerprint"):
                if k in signer:
                    lines.append(f"  {k}: {signer[k]}")
    else:
        lines.append("")
        lines.append("v1 (JAR) signer cert: none found (no META-INF/*.RSA|DSA|EC)")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("apk")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args(argv)
    try:
        result = check(args.apk)
    except (OSError, struct.error) as error:
        parser.error(f"cannot read {args.apk}: {error}")
    print(json.dumps(result, indent=2) if args.json else render_text(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
