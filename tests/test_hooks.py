"""The pre-commit hook itself (hk run pre-commit) in a copy of this repository: a staged private value fails it."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from tools import scan

REPO = Path(__file__).resolve().parent.parent
# A stand-in guard rule and the value it matches: no file here may hold the owner's real ones.
RULES = "text * host \\bnas\\.example-home\\.lan\\b\n"
IDENTITY = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]


@pytest.fixture
def clone(tmp_path: Path) -> Path:
    """This repository's tracked files in a fresh git repository, committed without hooks."""
    root = tmp_path / "repo"
    listed = subprocess.run(["git", "ls-files", "-z"], cwd=REPO, capture_output=True, check=True).stdout
    for name in filter(None, listed.decode().split("\0")):
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO / name, target)
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    subprocess.run(["git", "add", "-A"], cwd=root, check=True)
    subprocess.run(["git", *IDENTITY, "commit", "-q", "--no-verify", "-m", "base"], cwd=root, check=True)
    return root


def _pre_commit(root: Path, text: str) -> subprocess.CompletedProcess[str]:
    (root / "notes.md").write_text(text)
    subprocess.run(["git", "add", "notes.md"], cwd=root, check=True)
    env = {"SCAN_PATTERNS": RULES, "HK_FAIL_FAST": "0"}
    return subprocess.run(
        ["hk", "run", "pre-commit"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, **env},
    )


def test_a_staged_private_value_fails_the_pre_commit_hook(clone: Path) -> None:
    done = _pre_commit(clone, "The cache lives on nas.example-home.lan.\n")
    assert done.returncode != 0
    assert f"notes.md: {scan.private_kind('host')}" in done.stdout + done.stderr
    assert "nas.example-home" not in done.stdout + done.stderr


def test_a_clean_staged_file_passes_the_pre_commit_hook(clone: Path) -> None:
    done = _pre_commit(clone, "The cache lives on a rented box.\n")
    assert done.returncode == 0, done.stdout + done.stderr
