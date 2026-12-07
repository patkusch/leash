"""Build throw-away projects and git repos for the tests."""

import json
import os
import subprocess
from pathlib import Path

# The tests must not depend on the developer's own git setup. Claude Code, for one, adds
# `**/.claude/settings.local.json` to the global ignore file, which hides the very files these tests commit.
# These settings reach every git command started from the tests, including the ones leash runs itself.
os.environ.update({
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_COUNT": "1",
    "GIT_CONFIG_KEY_0": "core.excludesFile",
    "GIT_CONFIG_VALUE_0": os.devnull,
})

GIT_ID = ["-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false"]


def git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *GIT_ID, *args], cwd=repo, capture_output=True, text=True, check=True)


def make_repo(folder: Path, remote: str | None = None) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=folder, check=True, capture_output=True)
    if remote:
        git(folder, "remote", "add", "origin", remote)
    return folder


def write_json(path: Path, data: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


def commit_all(repo: Path, message: str = "x") -> None:
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", message)
