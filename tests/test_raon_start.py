"""models/raon/start.sh: the weights are fetched unless every file is there with its pinned sha256."""

from __future__ import annotations

import hashlib
import os
import subprocess
from pathlib import Path

import pytest

START = Path(__file__).resolve().parent.parent / "models/raon/start.sh"
MISMATCH_EXIT = 3  # start.sh's exit when the fetched weights still differ from their pins
FILES = ("config.yaml", "vocab.txt", "model_520000.pt", "vocoder/generator.ckpt")

# hf stands in for the Hugging Face CLI: it writes each file it is asked for as "<name>\n" (or "bad" with FAKE_HF_BAD)
# in --local-dir and logs its call; python stands in for the server and logs its arguments.
FAKE_HF = """#!/usr/bin/env bash
echo "hf $*" >>"$FAKE_LOG"
files=(); dir=
shift 2
while [ $# -gt 0 ]; do
  case $1 in
    --local-dir) dir=$2; shift 2 ;;
    --revision) shift 2 ;;
    --*) shift ;;
    *) files+=("$1"); shift ;;
  esac
done
for f in "${files[@]}"; do
  if [ -n "${FAKE_HF_BAD:-}" ]; then echo bad >"$dir/$f"; else echo "$f" >"$dir/$f"; fi
done
"""
FAKE_PYTHON = """#!/usr/bin/env bash
echo "python $*" >>"$FAKE_LOG"
"""


def _content(name: str) -> bytes:
    return f"{Path(name).name}\n".encode()


@pytest.fixture
def box(tmp_path: Path) -> dict[str, str]:
    """A box with fake hf and python on PATH, a server file and the pinned list for the fake files."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, text in (("hf", FAKE_HF), ("python", FAKE_PYTHON)):
        (bin_dir / name).write_text(text)
        (bin_dir / name).chmod(0o755)
    (tmp_path / "server.py").write_text("")
    sums = "".join(f"{hashlib.sha256(_content(f)).hexdigest()}  {f}\n" for f in FILES)
    (tmp_path / "sums").write_text(sums)
    return {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "RAON_WEIGHTS": str(tmp_path / "w"),
        "RAON_SUMS": str(tmp_path / "sums"),
        "MODEL_SERVER": str(tmp_path / "server.py"),
        "MODEL_PORT": "8080",
        "FAKE_LOG": str(tmp_path / "log"),
    }


def _start(env: dict[str, str]) -> tuple[int, list[str]]:
    done = subprocess.run(["bash", str(START)], env=env, capture_output=True, text=True, check=False)
    log = Path(env["FAKE_LOG"])
    return done.returncode, log.read_text().splitlines() if log.exists() else []


def _put(env: dict[str, str], names: tuple[str, ...]) -> None:
    for name in names:
        path = Path(env["RAON_WEIGHTS"]) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(_content(name))


def test_complete_weights_are_not_fetched_again(box: dict[str, str]) -> None:
    _put(box, FILES)
    code, log = _start(box)
    assert code == 0
    assert [line.split()[0] for line in log] == ["python"]


@pytest.mark.parametrize("missing", ["config.yaml", "vocab.txt", "vocoder/generator.ckpt"])
def test_a_missing_file_beside_the_checkpoint_fetches_them_all(box: dict[str, str], missing: str) -> None:
    _put(box, tuple(f for f in FILES if f != missing))
    code, log = _start(box)
    assert code == 0
    assert [line.split()[0] for line in log] == ["hf", "hf", "python"]
    assert all("--force-download" in line for line in log[:2])


def test_a_changed_file_fetches_them_all(box: dict[str, str]) -> None:
    _put(box, FILES)
    (Path(box["RAON_WEIGHTS"]) / "model_520000.pt").write_bytes(b"cut sho")
    code, log = _start(box)
    assert code == 0
    assert [line.split()[0] for line in log] == ["hf", "hf", "python"]


def test_weights_that_still_differ_after_the_fetch_stop_the_box(box: dict[str, str]) -> None:
    code, log = _start({**box, "FAKE_HF_BAD": "1"})
    assert code == MISMATCH_EXIT
    assert "python" not in [line.split()[0] for line in log]
