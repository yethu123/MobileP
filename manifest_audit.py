#!/usr/bin/env python3
"""Summarise the attack surface of a decoded AndroidManifest (the output of axml.py).

    python3 axml.py app.apk > manifest.txt
    python3 manifest_audit.py manifest.txt

Limits: <application android:permission> is not applied to components, and the platform's
targetSdk-dependent export defaults are not modelled.
"""
from __future__ import annotations

import argparse
import collections
import re
from dataclasses import dataclass, field

ATTRIBUTE_RE = re.compile(r'([A-Za-z0-9_:]+)="([^"]*)"')
COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")
DATA_KEYS = ("scheme", "host", "port", "path", "pathPrefix", "pathPattern", "pathSuffix",
             "mimeType")
VIEW_ACTION = "android.intent.action.VIEW"
RULE = "=" * 78


@dataclass
class IntentFilter:
    auto_verify: str | None
    actions: list[str] = field(default_factory=list)
    data: list[dict[str, str]] = field(default_factory=list)


@dataclass
class Component:
    kind: str
    attributes: dict[str, str]
    filters: list[IntentFilter] = field(default_factory=list)

    def get(self, key: str) -> str | None:
        return self.attributes.get(key)

    @property
    def name(self) -> str:
        return self.attributes.get("name", "?")

    @property
    def exported(self) -> bool:
        declared = self.get("exported")
        if declared in ("true", "false"):
            return declared == "true"
        return bool(self.filters)  # implicit export through an intent-filter

    @property
    def guarded(self) -> bool:
        return any(self.get(k) for k in ("permission", "readPermission", "writePermission"))


def parse_manifest(text: str) -> list[Component]:
    components: list[Component] = []
    current: Component | None = None
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped.startswith("<") or stripped.startswith("</"):
            continue
        tag = stripped[1:].split(" ")[0].rstrip(">")
        attributes = {k.split(":")[-1]: v for k, v in ATTRIBUTE_RE.findall(stripped)}
        if tag in COMPONENT_TAGS:
            current = Component(tag, attributes)
            components.append(current)
        elif current is None:
            continue
        elif tag == "intent-filter":
            current.filters.append(IntentFilter(attributes.get("autoVerify")))
        elif tag == "action" and current.filters:
            current.filters[-1].actions.append(attributes.get("name", "?"))
        elif tag == "data" and current.filters:
            current.filters[-1].data.append(
                {k: v for k, v in attributes.items() if k in DATA_KEYS})
    return components


def heading(title: str) -> None:
    print(RULE)
    print(title)
    print(RULE)


def report_unguarded(exported: list[Component]) -> None:
    heading("EXPORTED COMPONENTS WITHOUT ANY PERMISSION GUARD")
    unguarded = [c for c in exported if not c.guarded]
    for component in unguarded:
        print(f"[{component.kind}] {component.name}")
        if component.get("authorities"):
            print(f"      authorities={component.get('authorities')} "
                  f"grantUri={component.get('grantUriPermissions')}")
        actions = sorted({a for f in component.filters for a in f.actions})
        if actions:
            print(f"      actions: {', '.join(actions[:6])}")
        for intent_filter in component.filters:
            for data in intent_filter.data:
                if data:
                    print(f"      data: {data}  autoVerify={intent_filter.auto_verify}")
    print(f"\n--> {len(unguarded)} exported components with NO permission guard\n")


def report_deep_links(exported: list[Component]) -> None:
    heading("DEEP LINK / APP LINK SURFACE")
    seen = set()
    for component in exported:
        for intent_filter in component.filters:
            if VIEW_ACTION not in intent_filter.actions:
                continue
            for data in intent_filter.data:
                if not data.get("scheme"):
                    continue
                path = data.get("path") or data.get("pathPrefix") or data.get("pathPattern")
                key = (data.get("scheme"), data.get("host"), path)
                if key in seen:
                    continue
                seen.add(key)
                print("  %-10s %-34s %-28s autoVerify=%-5s  %s" % (
                    data["scheme"], data.get("host") or "(any)", path or "",
                    intent_filter.auto_verify, component.name.split(".")[-1]))


def report_providers(components: list[Component]) -> None:
    heading("CONTENT PROVIDERS")
    for provider in (c for c in components if c.kind == "provider"):
        print("  exported=%-5s grantUri=%-5s perm=%s/%s  %s" % (
            provider.exported, provider.get("grantUriPermissions"),
            provider.get("readPermission"), provider.get("writePermission"), provider.name))
        print(f"        authorities={provider.get('authorities')}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("manifest", help="text manifest produced by axml.py")
    args = parser.parse_args()

    with open(args.manifest, encoding="utf-8-sig", errors="replace") as handle:
        components = parse_manifest(handle.read())
    exported = [c for c in components if c.exported]

    print(f"TOTAL components: {len(components)}   "
          f"EXPORTED (explicit or via intent-filter): {len(exported)}")
    print("  by type:", dict(collections.Counter(c.kind for c in exported)))
    print()
    report_unguarded(exported)
    report_deep_links(exported)
    print()
    report_providers(components)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
