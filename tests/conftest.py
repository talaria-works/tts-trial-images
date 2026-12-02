"""Every test's git runs without the machine's own git configuration (its global hooks above all)."""

from __future__ import annotations

import os

import pytest


@pytest.fixture(autouse=True)
def isolated_git(monkeypatch: pytest.MonkeyPatch) -> None:
    """Git reads no global or system configuration: a test's throwaway repository runs only the hooks it sets up."""
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
