#!/usr/bin/env python3
import subprocess
import requests
import hashlib
from OpenSSL import crypto

ADB = "adb"

def run(cmd):
    print(f"\033[1;34m[CMD] {cmd}\033[0m")
    subprocess.run(cmd, shell=True, check=True)

def get_subject_hash_old(pem_bytes):
    """Reproduce OpenSSL's -subject_hash_old output"""
    cert = crypto.load_certificate(crypto.FILETYPE_PEM, pem_bytes)
    subj_asn1 = crypto.X509Name(cert.get_subject()).der()  # ASN.1 encoded subject
    md5_hash = hashlib.md5(subj_asn1).hexdigest()
    # Convert first 4 bytes from hex to little-endian integer
    hash_int = int.from_bytes(bytes.fromhex(md5_hash)[:4], byteorder='little')
    return f"{hash_int:08x}"

def main():
    print("\033[1;36m[•] Downloading Burp Certificate...\033[0m")
    response = requests.get("http://127.0.0.1:8080/cert", timeout=10)
    response.raise_for_status()
    der_bytes = response.content
    with open("cacert.der", "wb") as f:
        f.write(der_bytes)
    print("\033[1;32m[✓] DER Certificate Saved\033[0m")

    # Convert DER → PEM in Python
    cert = crypto.load_certificate(crypto.FILETYPE_ASN1, der_bytes)
    pem_bytes = crypto.dump_certificate(crypto.FILETYPE_PEM, cert)
    with open("cacert.pem", "wb") as f:
        f.write(pem_bytes)
    print("\033[1;32m[✓] PEM Certificate Created\033[0m")

    # Get Android-compatible subject_hash_old
    cert_hash = get_subject_hash_old(pem_bytes)
    filename = f"{cert_hash}.0"
    with open(filename, "wb") as f:
        f.write(pem_bytes)
    print(f"\033[1;32m[✓] Hash Filename: {filename}\033[0m")

    # Push to device
    run(f"{ADB} push {filename} /sdcard/{filename}")
    run(f"{ADB} shell su 0 mount -o rw,remount /system")
    run(f"{ADB} shell su 0 cp /sdcard/{filename} /system/etc/security/cacerts/")
    run(f"{ADB} shell su 0 chmod 644 /system/etc/security/cacerts/{filename}")
    run(f"{ADB} shell su 0 chown root:root /system/etc/security/cacerts/{filename}")
    print("\033[1;32m[✓] Certificate Installed\033[0m")

    run(f"{ADB} reboot")

if __name__ == "__main__":
    main()
