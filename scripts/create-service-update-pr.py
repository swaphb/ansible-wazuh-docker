#!/usr/bin/env python3
"""Commit pin updates to a branch and open or update a Gitea pull request."""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import urllib.error
import urllib.request

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
BRANCH_NAME = "chore/service-pins-update"
BASE_BRANCH = "main"


def run_git(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=REPO_ROOT,
        text=True,
        capture_output=True,
        check=check,
    )


def gitea_request(method: str, path: str, payload: dict | None = None) -> dict | list:
    api_url = os.environ["GITEA_API_URL"].rstrip("/")
    token = os.environ["GITEA_TOKEN"]
    url = f"{api_url}{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Authorization": f"token {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw = resp.read().decode("utf-8")
        return json.loads(raw) if raw else {}


def main() -> int:
    status = run_git("status", "--porcelain").stdout.strip()
    if not status:
        print("No service pin updates detected; skipping PR creation.")
        return 0

    run_git("config", "user.name", "service-updates-bot")
    run_git("config", "user.email", "service-updates-bot@users.noreply.local")
    run_git("checkout", "-B", BRANCH_NAME)
    run_git("add", "automation/service-pins.json", "roles/wazuh/defaults/main.yml", "flake.lock")

    diff_summary = run_git("diff", "--cached", "--stat").stdout.strip()
    commit_msg = "chore(deps): update pinned service versions and flake.lock"
    run_git("commit", "-m", commit_msg)
    run_git("push", "--force-with-lease", "origin", BRANCH_NAME)

    repo = os.environ.get("GITEA_REPOSITORY")
    if not repo or not os.environ.get("GITEA_API_URL") or not os.environ.get("GITEA_TOKEN"):
        print("Branch pushed; GITEA_* environment variables not set, skipping API PR call.")
        return 0

    existing = gitea_request("GET", f"/repos/{repo}/pulls?state=open")
    for pr in existing if isinstance(existing, list) else []:
        head = pr.get("head", {})
        if head.get("ref") == BRANCH_NAME:
            print(f"Updated existing PR #{pr.get('number')}: {pr.get('html_url')}")
            return 0

    body = (
        "Automated weekly update for pinned upstream container images, "
        "`docker-compose` checksums, and `flake.lock`.\n\n"
        f"```text\n{diff_summary}\n```\n"
    )
    created = gitea_request(
        "POST",
        f"/repos/{repo}/pulls",
        {
            "title": commit_msg,
            "body": body,
            "head": BRANCH_NAME,
            "base": BASE_BRANCH,
        },
    )
    print(f"Created PR #{created.get('number')}: {created.get('html_url')}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except urllib.error.HTTPError as exc:
        print(f"Gitea API error: {exc.code} {exc.read().decode('utf-8', errors='replace')}", file=sys.stderr)
        raise SystemExit(1)
