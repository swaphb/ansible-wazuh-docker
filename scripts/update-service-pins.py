#!/usr/bin/env python3
"""Check and optionally apply upstream release updates for pinned services."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
PINS_FILE = REPO_ROOT / "automation" / "service-pins.json"


def github_headers() -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "ansible-wazuh-docker-pin-updater",
    }
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def http_get_text(url: str) -> str:
    req = urllib.request.Request(url, headers=github_headers())
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read().decode("utf-8")


def fetch_latest_release_tag(repo: str) -> str:
    url = f"https://api.github.com/repos/{repo}/releases/latest"
    data = json.loads(http_get_text(url))
    tag = data.get("tag_name")
    if not tag:
        raise RuntimeError(f"No tag_name found in latest release for {repo}")
    return str(tag)


def fetch_compose_sha256(repo: str, tag: str, asset_name: str) -> str:
    url = f"https://github.com/{repo}/releases/download/{tag}/{asset_name}"
    text = http_get_text(url).strip()
    match = re.match(r"^([0-9a-fA-F]{64})\b", text)
    if not match:
        raise RuntimeError(f"Unexpected sha256 asset format from {url}: {text!r}")
    return match.group(1).lower()


def fetch_nixpkgs_head() -> str:
    url = "https://api.github.com/repos/NixOS/nixpkgs/commits/nixpkgs-unstable"
    data = json.loads(http_get_text(url))
    sha = data.get("sha")
    if not sha:
        raise RuntimeError("Could not resolve NixOS/nixpkgs nixpkgs-unstable commit")
    return str(sha)


def update_yaml_scalar(path: pathlib.Path, var_name: str, new_value: str) -> bool:
    content = path.read_text(encoding="utf-8")
    pattern = re.compile(rf'^({re.escape(var_name)}:\s*)"[^"]*"', re.MULTILINE)
    new_content, count = pattern.subn(rf'\1"{new_value}"', content, count=1)
    if count == 0:
        raise RuntimeError(f"Variable {var_name} not found in {path}")
    if new_content != content:
        path.write_text(new_content, encoding="utf-8")
        return True
    return False


def update_yaml_nested_map(path: pathlib.Path, map_var: str, key: str, new_value: str) -> bool:
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    in_map = False
    changed = False
    found = False
    for idx, line in enumerate(lines):
        if re.match(rf"^{re.escape(map_var)}:\s*$", line):
            in_map = True
            continue
        if in_map:
            if line and not line[0].isspace():
                in_map = False
                continue
            m = re.match(rf'^(\s+{re.escape(key)}:\s*)"[^"]*"', line)
            if m:
                found = True
                updated = re.sub(r'"[^"]*"', f'"{new_value}"', line, count=1)
                if updated != line:
                    lines[idx] = updated
                    changed = True
                break
    if not found:
        raise RuntimeError(f"Key {map_var}.{key} not found in {path}")
    if changed:
        path.write_text("".join(lines), encoding="utf-8")
    return changed


def format_version(tag: str, strip_v: bool) -> str:
    if strip_v and tag.startswith("v"):
        return tag[1:]
    return tag


def main() -> int:
    parser = argparse.ArgumentParser(description="Check or update pinned upstream service versions.")
    parser.add_argument("--apply", action="store_true", help="Write discovered updates to files and update flake.lock.")
    parser.add_argument("--require-nix", action="store_true", help="Fail if nix is not available in PATH.")
    args = parser.parse_args()

    nix_bin = shutil.which("nix")
    if args.require_nix and not nix_bin:
        print("ERROR: --require-nix set, but 'nix' was not found in PATH.", file=sys.stderr)
        return 1

    pins_data: dict[str, Any] = json.loads(PINS_FILE.read_text(encoding="utf-8"))
    services: list[dict[str, Any]] = pins_data.get("services", [])
    updates: list[str] = []

    for svc in services:
        name = svc["name"]
        repo = svc["repo"]
        current_tag = svc["current_tag"]
        latest_tag = fetch_latest_release_tag(repo)
        status = "up-to-date" if latest_tag == current_tag else f"UPDATE {current_tag} -> {latest_tag}"
        print(f"  {name:16s} ({repo:22s}): {status}")

        if latest_tag != current_tag:
            updates.append(f"{name}: {current_tag} -> {latest_tag}")
            if args.apply:
                defaults_path = REPO_ROOT / svc["defaults_file"]
                version_val = format_version(latest_tag, bool(svc.get("strip_v", False)))
                update_yaml_scalar(defaults_path, svc["defaults_var"], version_val)

                if "sha256_assets" in svc and "sha256_map_var" in svc:
                    for arch, asset_name in svc["sha256_assets"].items():
                        digest = fetch_compose_sha256(repo, latest_tag, asset_name)
                        update_yaml_nested_map(defaults_path, svc["sha256_map_var"], arch, digest)

                svc["current_tag"] = latest_tag
        elif "sha256_assets" in svc and not args.apply:
            # Verify sha256 assets resolve even in dry-run
            for arch, asset_name in svc["sha256_assets"].items():
                digest = fetch_compose_sha256(repo, current_tag, asset_name)
                print(f"    {arch:8s} sha256: {digest}")

    nixpkgs_sha = fetch_nixpkgs_head()
    print(f"  {'nixpkgs':16s} ({'NixOS/nixpkgs':22s}): nixpkgs-unstable @ {nixpkgs_sha[:12]}")

    if args.apply:
        if updates:
            PINS_FILE.write_text(json.dumps(pins_data, indent=2) + "\n", encoding="utf-8")
        if nix_bin:
            subprocess.run(["nix", "flake", "update"], cwd=REPO_ROOT, check=True)
        elif args.require_nix:
            print("ERROR: nix missing for flake update.", file=sys.stderr)
            return 1

    if updates:
        print(f"\nDiscovered {len(updates)} service update(s).")
    else:
        print("\nAll pinned services are up to date.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except urllib.error.HTTPError as exc:
        print(f"HTTP error while querying upstream releases: {exc}", file=sys.stderr)
        raise SystemExit(1)
