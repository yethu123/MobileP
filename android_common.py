"""Console output and adb helpers shared by the device-facing scripts."""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from typing import NoReturn


def info(message: str) -> None:
    print(f"\033[1;36m[*] {message}\033[0m", flush=True)


def ok(message: str) -> None:
    print(f"\033[1;32m[+] {message}\033[0m", flush=True)


def die(message: str) -> NoReturn:
    sys.exit(f"\033[1;31m[-] {message}\033[0m")


def device_parser(description: str) -> argparse.ArgumentParser:
    """Argument parser with the options every device-facing script accepts."""
    parser = argparse.ArgumentParser(description=description,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--adb", default=os.environ.get("ADB", "adb"),
                        help="adb binary (env: ADB, default: adb)")
    parser.add_argument("-s", "--serial", help="device serial, required if several are attached")
    return parser


class Adb:
    """A single attached device, addressed through one adb binary."""

    def __init__(self, binary: str, serial: str | None = None) -> None:
        if not shutil.which(binary):
            die(f"adb not found: {binary}")
        self.binary = binary
        self.serial = serial or self._only_device()

    def _only_device(self) -> str:
        output = subprocess.run([self.binary, "devices"], capture_output=True, text=True).stdout
        devices = [line.split("\t")[0] for line in output.splitlines()
                   if line.strip().endswith("\tdevice")]
        if not devices:
            die("No device in 'adb devices'. Start the emulator, or pass --adb with the "
                "Windows adb.exe if you are in WSL.")
        if len(devices) > 1:
            die(f"Several devices attached, choose one with --serial: {', '.join(devices)}")
        return devices[0]

    def run(self, *args: str, check: bool = True) -> str:
        """Run an adb command against the device and return its stdout."""
        command = [self.binary, "-s", self.serial, *args]
        print(f"\033[1;34m[CMD] {' '.join(command)}\033[0m", flush=True)
        result = subprocess.run(command, capture_output=True, text=True, errors="replace")
        if check and result.returncode != 0:
            die(f"adb failed: {(result.stderr or result.stdout).strip()}")
        return result.stdout

    def screenshot(self) -> bytes | None:
        """Return the current screen as PNG bytes, or None if the capture failed."""
        png = subprocess.run([self.binary, "-s", self.serial, "exec-out", "screencap", "-p"],
                             capture_output=True).stdout
        return png if png.startswith(b"\x89PNG") else None

    def is_installed(self, package: str) -> bool:
        return f"package:{package}" in self.run("shell", "pm", "list", "packages").split()

    def host_path(self, path: str) -> str:
        """Convert a path for Windows adb.exe when it is called from WSL."""
        if os.name != "nt" and self.binary.lower().endswith(".exe"):
            return subprocess.check_output(["wslpath", "-w", path], text=True).strip()
        return path
