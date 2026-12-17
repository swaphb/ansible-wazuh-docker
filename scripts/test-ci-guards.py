#!/usr/bin/env python3
"""Enforce ansible-service-deployment CI and role safety invariants."""

from __future__ import annotations

import pathlib
import re
import sys
from typing import Any

import yaml

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

FORBIDDEN_COLLECTIONS = ("ansible.posix.", "community.")
ARGV_REQUIRED_BINARIES = (
    "ufw",
    "firewall-cmd",
    "firewall-offline-cmd",
    "nft",
    "semanage",
)
ARGV_BINARY_RE = re.compile(
    r"(?:^|[;&|(\s])(?:/(?:usr/)?s?bin/)?(?:"
    + "|".join(re.escape(b) for b in ARGV_REQUIRED_BINARIES)
    + r")(?:\s|$)"
)
CURL_PIPE_SH_RE = re.compile(r"curl\b[^\n|]*\|\s*(?:ba)?sh\b")


def strip_yaml_comments(text: str) -> str:
    lines = []
    for line in text.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        lines.append(line)
    return "\n".join(lines)


def check_no_external_collections(errors: list[str]) -> None:
    targets = [REPO_ROOT / "site.yml"]
    roles_dir = REPO_ROOT / "roles"
    if roles_dir.exists():
        targets.extend(sorted(roles_dir.rglob("*.yml")))
        targets.extend(sorted(roles_dir.rglob("*.yaml")))

    for path in targets:
        if not path.exists():
            continue
        rel = path.relative_to(REPO_ROOT)
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            stripped = line.lstrip()
            if stripped.startswith("#"):
                continue
            for prefix in FORBIDDEN_COLLECTIONS:
                if prefix in line:
                    errors.append(
                        f"{rel}:{lineno}: forbidden external collection reference '{prefix}'"
                    )


def iter_tasks(node: Any) -> list[dict[str, Any]]:
    tasks: list[dict[str, Any]] = []
    if isinstance(node, list):
        for item in node:
            if isinstance(item, dict):
                tasks.append(item)
                for key in ("block", "rescue", "always"):
                    if key in item:
                        tasks.extend(iter_tasks(item[key]))
    elif isinstance(node, dict):
        for key in ("tasks", "pre_tasks", "post_tasks", "handlers", "block", "rescue", "always"):
            if key in node:
                tasks.extend(iter_tasks(node[key]))
    return tasks


def check_task_guards(errors: list[str]) -> None:
    roles_dir = REPO_ROOT / "roles"
    if not roles_dir.exists():
        return

    task_files = []
    for sub in ("tasks", "handlers"):
        task_files.extend(sorted(roles_dir.glob(f"*/{sub}/*.yml")))

    for path in task_files:
        rel = path.relative_to(REPO_ROOT)
        raw = path.read_text(encoding="utf-8")
        try:
            data = yaml.safe_load(raw)
        except yaml.YAMLError as exc:
            errors.append(f"{rel}: YAML parse error: {exc}")
            continue

        for task in iter_tasks(data):
            name = task.get("name", "<unnamed task>")

            # Check shell / command usage for firewall/SELinux binaries
            for mod in ("ansible.builtin.shell", "shell"):
                if mod in task:
                    val = task[mod]
                    cmd_str = val if isinstance(val, str) else str(val.get("cmd", "") if isinstance(val, dict) else "")
                    if ARGV_BINARY_RE.search(cmd_str):
                        errors.append(
                            f"{rel}: task '{name}' runs firewall/SELinux binary via {mod}; must use ansible.builtin.command with argv"
                        )

            for mod in ("ansible.builtin.command", "command"):
                if mod in task:
                    val = task[mod]
                    if isinstance(val, str):
                        if ARGV_BINARY_RE.search(val):
                            errors.append(
                                f"{rel}: task '{name}' runs firewall/SELinux binary via string command; must use argv:"
                            )
                    elif isinstance(val, dict):
                        cmd_str = str(val.get("cmd", ""))
                        if "argv" not in val and ARGV_BINARY_RE.search(cmd_str):
                            errors.append(
                                f"{rel}: task '{name}' runs firewall/SELinux binary via cmd:; must use argv:"
                            )

            # Check get_url for docker-compose has checksum
            for mod in ("ansible.builtin.get_url", "get_url"):
                if mod in task and isinstance(task[mod], dict):
                    params = task[mod]
                    url = str(params.get("url", ""))
                    dest = str(params.get("dest", ""))
                    if "compose" in url.lower() or "docker-compose" in dest.lower():
                        if not params.get("checksum"):
                            errors.append(
                                f"{rel}: task '{name}' downloads docker-compose without checksum:"
                            )


def check_workflows(errors: list[str]) -> None:
    workflows_dir = REPO_ROOT / ".gitea" / "workflows"

    for wf_name in ("validate.yml", "service-updates.yml"):
        wf_path = workflows_dir / wf_name
        if not wf_path.exists():
            errors.append(f".gitea/workflows/{wf_name}: missing workflow file")
            continue
        text = wf_path.read_text(encoding="utf-8")
        if "--require-nix" not in text:
            errors.append(f".gitea/workflows/{wf_name}: must pass --require-nix")
        if CURL_PIPE_SH_RE.search(text):
            errors.append(f".gitea/workflows/{wf_name}: must not pipe curl directly into sh/bash")

    gitleaks_wf = workflows_dir / "gitleaks.yml"
    if not gitleaks_wf.exists():
        errors.append(".gitea/workflows/gitleaks.yml: missing workflow file")
    else:
        text = gitleaks_wf.read_text(encoding="utf-8")
        if re.search(r"docker\s+run\b[^\n]*-v\b", text):
            errors.append(
                ".gitea/workflows/gitleaks.yml: must not use 'docker run -v' on DooD runners; download static binary"
            )


def check_flake(errors: list[str]) -> None:
    flake_path = REPO_ROOT / "flake.nix"
    if not flake_path.exists():
        errors.append("flake.nix: missing file")
        return
    text = flake_path.read_text(encoding="utf-8")
    if "x86_64-darwin" in text:
        errors.append("flake.nix: must not include x86_64-darwin (dropped in nixpkgs 26.11)")


def main() -> int:
    errors: list[str] = []
    check_no_external_collections(errors)
    check_task_guards(errors)
    check_workflows(errors)
    check_flake(errors)

    if errors:
        print("CI guard checks FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("All CI guard checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
