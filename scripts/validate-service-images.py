#!/usr/bin/env python3
"""Validate service pin consistency and fully qualified image references."""

from __future__ import annotations

import json
import pathlib
import sys
from typing import Any

import yaml

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
PINS_FILE = REPO_ROOT / "automation" / "service-pins.json"


def format_version(tag: str, strip_v: bool) -> str:
    if strip_v and tag.startswith("v"):
        return tag[1:]
    return tag


def is_fully_qualified(image: str) -> bool:
    first_segment = image.split("/", 1)[0]
    return "/" in image and ("." in first_segment or ":" in first_segment or first_segment == "localhost")


def main() -> int:
    errors: list[str] = []
    pins_data: dict[str, Any] = json.loads(PINS_FILE.read_text(encoding="utf-8"))
    defaults_cache: dict[pathlib.Path, dict[str, Any]] = {}

    for svc in pins_data.get("services", []):
        name = svc["name"]
        defaults_path = REPO_ROOT / svc["defaults_file"]
        if defaults_path not in defaults_cache:
            defaults_cache[defaults_path] = yaml.safe_load(defaults_path.read_text(encoding="utf-8")) or {}
        defaults = defaults_cache[defaults_path]

        expected = format_version(svc["current_tag"], bool(svc.get("strip_v", False)))
        actual = str(defaults.get(svc["defaults_var"], ""))
        if actual != expected:
            errors.append(
                f"{name}: {svc['defaults_file']} has {svc['defaults_var']}={actual!r}, "
                f"expected {expected!r} from automation/service-pins.json"
            )

        if "sha256_map_var" in svc:
            sha_map = defaults.get(svc["sha256_map_var"], {})
            if not isinstance(sha_map, dict):
                errors.append(f"{name}: {svc['sha256_map_var']} must be a mapping")
            else:
                for arch in svc.get("sha256_assets", {}):
                    digest = str(sha_map.get(arch, ""))
                    if len(digest) != 64 or any(c not in "0123456789abcdefABCDEF" for c in digest):
                        errors.append(
                            f"{name}: {svc['sha256_map_var']}.{arch} is not a valid 64-hex sha256 digest"
                        )

        for tmpl in svc.get("images", []):
            image = tmpl.format(version=expected)
            if not is_fully_qualified(image):
                errors.append(f"{name}: image '{image}' is not fully qualified")
            if image.endswith(":latest"):
                errors.append(f"{name}: image '{image}' must not use :latest")

    if errors:
        print("Service image validation FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("All pinned service versions and image references are valid.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
