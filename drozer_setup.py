#!/usr/bin/env python3
"""Install the drozer agent, start its embedded server and forward the port.

    python3 drozer_setup.py
    python3 drozer_setup.py --serial 192.168.56.101:5555
    python3 drozer_setup.py --adb "/mnt/c/Program Files/Genymobile/Genymotion/tools/adb.exe"
    python3 drozer_setup.py --apk /path/to/drozer-agent.apk     # or set DROZER_APK
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import time

from android_common import Adb, device_parser, die, info, ok

AGENT_PKG = "com.withsecure.dz"
# The manifest declares lowercase aliases, but the real classes are "WithSecure".
AGENT_CLASSES = "com.WithSecure.dz"
AGENT_PORT = 31415


def drozer_parser(description: str) -> argparse.ArgumentParser:
    parser = device_parser(description)
    parser.add_argument("--port", type=int, default=AGENT_PORT,
                        help=f"local forwarded port (default: {AGENT_PORT})")
    return parser


def drozer(command: str, port: int = AGENT_PORT, timeout: int = 300) -> str:
    """Run one drozer console command and return its combined output."""
    executable = shutil.which("drozer")
    if not executable:
        die("drozer not found on PATH (if it is installed in WSL, run this script there).")
    argv = [executable, "console", "connect", "--server", f"127.0.0.1:{port}",
            "--no-color", "-c", command]
    try:
        result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, errors="replace",
                                timeout=timeout)
    except subprocess.TimeoutExpired:
        return f"[timeout after {timeout}s]\n"
    return result.stdout


def forward_port(adb: Adb, local_port: int) -> None:
    adb.run("forward", f"tcp:{local_port}", f"tcp:{AGENT_PORT}")


def agent_alive(port: int) -> bool:
    return "app.package.attacksurface" in drozer("list", port, timeout=20)


def install_agent(adb: Adb, apk: str, reinstall: bool = False) -> None:
    if adb.is_installed(AGENT_PKG) and not reinstall:
        ok("drozer agent already installed")
        return
    if not os.path.isfile(apk):
        die(f"APK not found: {apk} (use --apk or set DROZER_APK)")
    adb.run("install", "-r", adb.host_path(apk))
    ok("drozer agent installed")


def start_agent(adb: Adb) -> None:
    """Bring the agent to the foreground and ask it to start its embedded server."""
    adb.run("shell", "input", "keyevent", "KEYCODE_WAKEUP", check=False)
    adb.run("shell", "wm", "dismiss-keyguard", check=False)
    # The app must be in the foreground, or Android blocks the service start.
    adb.run("shell", "am", "start", "-W", "-n",
            f"{AGENT_PKG}/{AGENT_CLASSES}.activities.MainActivity")
    adb.run("shell", "am", "broadcast",
            "-n", f"{AGENT_PKG}/{AGENT_CLASSES}.receivers.StartServiceReceiver",
            "-a", f"{AGENT_PKG}.PWN",
            "-c", f"{AGENT_CLASSES}.START_EMBEDDED")


def wait_for_agent(port: int, attempts: int) -> bool:
    for _ in range(attempts):
        if agent_alive(port):
            return True
        time.sleep(2)
    return False


def main() -> int:
    parser = drozer_parser(__doc__)
    parser.add_argument("--apk", default=os.environ.get("DROZER_APK") or "drozer-agent.apk",
                        help="drozer agent APK (env: DROZER_APK, default: ./drozer-agent.apk)")
    parser.add_argument("--reinstall", action="store_true", help="reinstall the agent APK")
    args = parser.parse_args()

    adb = Adb(args.adb, args.serial)
    info(f"Device: {adb.serial}")
    install_agent(adb, args.apk, args.reinstall)
    forward_port(adb, args.port)

    info("Starting the embedded server")
    start_agent(adb)
    if not wait_for_agent(args.port, attempts=5):
        info("No answer yet. In the drozer app, switch 'Embedded Server' ON. Waiting...")
        if not wait_for_agent(args.port, attempts=20):
            die(f"Cannot reach the agent on 127.0.0.1:{args.port}. If adb is the Windows one "
                "and drozer runs in WSL, WSL needs mirrored networking.")

    ok("drozer is ready")
    print(f"    Console:   drozer console connect --server 127.0.0.1:{args.port}")
    print("    Enumerate: python3 drozer_enum.py <package>")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
