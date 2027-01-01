#!/usr/bin/env python3
"""Install the Burp Suite CA as a system certificate on a rooted Android device.

Burp must be listening on the proxy address, and `su` must work on the device. The partition
holding /system must be remountable: "/" on system-as-root devices (the default here), "/system"
where it is mounted separately. Android 14 and later read CA certificates from the conscrypt
APEX, so a file added to /system is not enough there.

    python3 cert_install.py
    python3 cert_install.py --mount /system --reboot
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

import requests
from OpenSSL import crypto

from android_common import Adb, device_parser, die, info, ok

CACERTS_DIR = "/system/etc/security/cacerts"


def download_certificate(proxy: str) -> bytes:
    """Fetch the CA certificate (DER) from Burp's built-in /cert endpoint."""
    try:
        response = requests.get(f"{proxy.rstrip('/')}/cert", timeout=10)
        response.raise_for_status()
    except requests.RequestException as error:
        die(f"Cannot download the certificate, is Burp listening on {proxy}? ({error})")
    return response.content


def subject_hash_old(certificate: crypto.X509) -> str:
    """Equivalent of `openssl x509 -subject_hash_old`, which names Android CA files."""
    subject_der = certificate.get_subject().der()
    digest = hashlib.md5(subject_der).digest()
    return f"{int.from_bytes(digest[:4], byteorder='little'):08x}"


def write_certificates(der: bytes, outdir: Path) -> Path:
    """Save DER and PEM copies and return the hash-named file Android expects."""
    certificate = crypto.load_certificate(crypto.FILETYPE_ASN1, der)
    pem = crypto.dump_certificate(crypto.FILETYPE_PEM, certificate)
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "cacert.der").write_bytes(der)
    (outdir / "cacert.pem").write_bytes(pem)
    hashed = outdir / f"{subject_hash_old(certificate)}.0"
    hashed.write_bytes(pem)
    return hashed


def install_system_certificate(adb: Adb, certificate: Path, mount_point: str) -> None:
    staged = f"/sdcard/{certificate.name}"
    target = f"{CACERTS_DIR}/{certificate.name}"
    adb.run("push", adb.host_path(str(certificate)), staged)
    for command in (
        f"mount -o rw,remount {mount_point}",
        f"cp {staged} {CACERTS_DIR}/",
        f"chmod 644 {target}",
        f"chown root:root {target}",
    ):
        adb.run("shell", f"su 0 {command}")


def main() -> int:
    parser = device_parser(__doc__)
    parser.add_argument("--proxy", default="http://127.0.0.1:8080", help="Burp proxy URL")
    parser.add_argument("-o", "--outdir", type=Path,
                        default=Path(os.environ.get("CERT_DIR") or "."),
                        help="where to save the certificate files "
                             "(env: CERT_DIR, default: current directory)")
    parser.add_argument("--mount", default="/", choices=["/", "/system"],
                        help="mount point to remount read-write (default: /)")
    parser.add_argument("--reboot", action="store_true", help="reboot the device afterwards")
    args = parser.parse_args()

    adb = Adb(args.adb, args.serial)
    info(f"Downloading the Burp certificate from {args.proxy}")
    certificate = write_certificates(download_certificate(args.proxy), args.outdir)
    ok(f"Certificate saved as {certificate}")

    install_system_certificate(adb, certificate, args.mount)
    ok("Certificate installed")
    if args.reboot:
        adb.run("reboot")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
