"""policy/dockerfile.rego through conftest, as the lint step runs it: the real Dockerfiles pass, a bad one fails."""

from __future__ import annotations

import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def _conftest(*files: Path) -> subprocess.CompletedProcess[str]:
    argv = ["conftest", "test", "--namespace", "dockerfile", "--policy", str(REPO / "policy"), "--parser", "dockerfile"]
    return subprocess.run([*argv, *map(str, files)], capture_output=True, text=True, check=False)


def test_every_dockerfile_here_follows_the_policy() -> None:
    listed = subprocess.run(["git", "ls-files", "*Dockerfile"], cwd=REPO, capture_output=True, text=True, check=True)
    files = [REPO / name for name in listed.stdout.split()]
    assert {"recipes/cmake-cuda.Dockerfile", "recipes/qa.Dockerfile"} <= set(listed.stdout.split())
    done = _conftest(*files)
    assert done.returncode == 0, done.stdout
    assert " 0 failures" in done.stdout


def test_a_dockerfile_that_breaks_each_rule_fails(tmp_path: Path) -> None:
    bad = tmp_path / "Dockerfile"
    bad.write_text(
        "FROM python\n"
        "COPY app /srv/app\n"
        "COPY --from=alpine:latest /bin/sh /bin/sh\n"
        "ADD https://example.com/x.tgz /x.tgz\n"
        "RUN --mount=type=bind,target=/ctx ls /ctx\n"
        "ENV API_KEY=abc123\n"
    )
    done = _conftest(bad)
    assert done.returncode == 1
    for message in (
        "FROM python: pin the image",
        "reads the main build context",
        "COPY --from=alpine:latest: not a named context or stage",
        "ADD ",
        "a bind mount must read a named context",
        "ENV API_KEY: a credential never goes in an image",
    ):
        assert message in done.stdout, message
