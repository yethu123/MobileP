#!/usr/bin/env python3
"""Enumerate an Android app with drozer and save a report. Run drozer_setup.py first.

    python3 drozer_enum.py com.WaTF.WaTFBank
    python3 drozer_enum.py com.WaTF.WaTFBank --start Login
    python3 drozer_enum.py com.WaTF.WaTFBank --start-all     # every exported activity
"""
from __future__ import annotations

import os
import re
import time
from datetime import datetime
from pathlib import Path

from android_common import Adb, die, info, ok
from drozer_setup import agent_alive, drozer, drozer_parser, forward_port

# (section title, drozer command)
CHECKS = [
    ("attacksurface", "run app.package.attacksurface {pkg}"),
    ("package_info", "run app.package.info -a {pkg}"),
    ("manifest", "run app.package.manifest {pkg}"),
    ("activities", "run app.activity.info -a {pkg}"),
    ("services", "run app.service.info -a {pkg}"),
    ("receivers", "run app.broadcast.info -a {pkg}"),
    ("providers", "run app.provider.info -a {pkg}"),
    ("provider_uris", "run app.provider.finduri {pkg}"),
    ("accessible_uris", "run scanner.provider.finduris -a {pkg}"),
    ("sql_injection", "run scanner.provider.injection -a {pkg}"),
    ("path_traversal", "run scanner.provider.traversal -a {pkg}"),
]
VALID_NAME = re.compile(r"^[\w.$]+$")


def exported_activities(output: str) -> list[str]:
    """Activity names are the lines indented by exactly two spaces."""
    return re.findall(r"^  ([\w$]+(?:\.[\w$]+)+)[ \t\r]*$", output, re.M)


def full_name(package: str, activity: str) -> str:
    """Expand 'Login' or '.Login' to a fully qualified class name."""
    if activity.startswith("."):
        return package + activity
    return activity if "." in activity else f"{package}.{activity}"


def start_activity(adb: Adb, package: str, activity: str, port: int, outdir: Path) -> str:
    """Launch one activity through drozer and screenshot what appears."""
    info(f"Starting {activity}")
    adb.run("shell", "am", "force-stop", package, check=False)  # don't capture the previous one
    result = drozer(f"run app.activity.start --component {package} {activity}", port).strip()
    time.sleep(3)
    png = adb.screenshot()
    if png is None:
        return f"{result}\nScreenshot failed".strip()
    shot = outdir / f"{activity}.png"
    shot.write_bytes(png)
    return f"{result}\nScreenshot: {shot.name}".strip()


def append_section(report: Path, title: str, command: str, output: str) -> None:
    print(output)
    with report.open("a", encoding="utf-8") as handle:
        handle.write(f"\n## {title}\n\n`{command}`\n\n```\n{output.strip()}\n```\n")


def main() -> int:
    parser = drozer_parser(__doc__)
    parser.add_argument("package", help="target package, e.g. com.WaTF.WaTFBank")
    parser.add_argument("--start", action="append", default=[], metavar="ACTIVITY",
                        help="launch this activity (repeatable)")
    parser.add_argument("--start-all", action="store_true",
                        help="launch every exported activity")
    parser.add_argument("-o", "--out", default=os.environ.get("REPORT_DIR") or "reports",
                        help="report directory (env: REPORT_DIR, default: ./reports)")
    args = parser.parse_args()

    package = args.package
    starts = [full_name(package, name) for name in args.start]
    if not all(VALID_NAME.match(name) for name in [package, *starts]):
        die("Invalid package or activity name")

    adb = Adb(args.adb, args.serial)
    forward_port(adb, args.port)
    if not agent_alive(args.port):
        die("drozer agent not reachable, run drozer_setup.py first")
    if not adb.is_installed(package):
        die(f"{package} is not installed (package names are case sensitive)")

    outdir = Path(args.out) / f"{package}_{datetime.now():%Y%m%d_%H%M%S}"
    outdir.mkdir(parents=True, exist_ok=True)
    report = outdir / "report.md"
    report.write_text(f"# drozer enumeration: {package}\n", encoding="utf-8")

    results = {}
    for title, template in CHECKS:
        command = template.format(pkg=package)
        info(command)
        results[title] = drozer(command, args.port)
        append_section(report, title, command, results[title])

    if args.start_all:
        starts += [a for a in exported_activities(results["activities"]) if a not in starts]
        if not starts:
            info("No exported activities found to start")

    for activity in starts:
        command = f"run app.activity.start --component {package} {activity}"
        output = start_activity(adb, package, activity, args.port, outdir)
        append_section(report, f"start {activity}", command, output)

    ok(f"Report: {report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
