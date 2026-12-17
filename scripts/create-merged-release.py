#!/usr/bin/env python3
"""Create a SemVer Gitea release when a commit lands on main."""

from __future__ import annotations

import json
import os
import pathlib
import re
import subprocess
import sys
import urllib.error
import urllib.request

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SEMVER_RE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")


def run_git(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=REPO_ROOT,
        text=True,
        capture_output=True,
        check=check,
    )


def latest_semver_tag() -> tuple[int, int, int] | None:
    tags = run_git("tag", "--list", "v*").stdout.splitlines()
    parsed: list[tuple[int, int, int]] = []
    for tag in tags:
        m = SEMVER_RE.match(tag.strip())
        if m:
            parsed.append((int(m.group(1)), int(m.group(2)), int(m.group(3))))
    return max(parsed) if parsed else None


def compute_next_version(current: tuple[int, int, int] | None, message: str) -> str:
    if current is None:
        return "v0.1.0"
    major, minor, patch = current
    subject = message.splitlines()[0] if message else ""
    if "BREAKING CHANGE" in message or re.match(r"^[a-z]+(?:\([^)]+\))?!:", subject):
        return f"v{major + 1}.0.0"
    if re.match(r"^feat(?:\([^)]+\))?:", subject):
        return f"v{major}.{minor + 1}.0"
    return f"v{major}.{minor}.{patch + 1}"


def main() -> int:
    head_tags = run_git("tag", "--points-at", "HEAD").stdout.strip()
    if head_tags:
        print(f"HEAD is already tagged ({head_tags}); skipping release creation.")
        return 0

    commit_msg = run_git("log", "-1", "--pretty=%B").stdout.strip()
    next_tag = compute_next_version(latest_semver_tag(), commit_msg)
    sha = os.environ.get("GITEA_SHA") or run_git("rev-parse", "HEAD").stdout.strip()

    api_url = os.environ.get("GITEA_API_URL", "").rstrip("/")
    repo = os.environ.get("GITEA_REPOSITORY", "")
    token = os.environ.get("GITEA_TOKEN", "")

    if not api_url or not repo or not token:
        print(f"Next release tag would be {next_tag} for {sha[:12]} (GITEA_* env vars not set).")
        return 0

    payload = {
        "tag_name": next_tag,
        "target_commitish": sha,
        "name": next_tag,
        "body": commit_msg,
        "draft": False,
        "prerelease": False,
    }
    req = urllib.request.Request(
        f"{api_url}/repos/{repo}/releases",
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={
            "Authorization": f"token {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        created = json.loads(resp.read().decode("utf-8"))
        print(f"Created release {created.get('tag_name')}: {created.get('html_url')}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except urllib.error.HTTPError as exc:
        print(f"Gitea release API error: {exc.code} {exc.read().decode('utf-8', errors='replace')}", file=sys.stderr)
        raise SystemExit(1)
