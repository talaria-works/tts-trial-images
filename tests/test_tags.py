"""tools.tags over a copy of this repository's own bake files, models and recipes (docker buildx bake --print)."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from tools import tags

REPO = Path(__file__).resolve().parent.parent
TAG_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{12}$")
REGISTRY = "ghcr.io/example"


def _git(root: Path, *args: str) -> str:
    done = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True, check=True)
    return done.stdout


@pytest.fixture
def checkout(tmp_path: Path) -> Path:
    """A git checkout holding this repository's bake files, models and recipes, committed."""
    root = tmp_path / "repo"
    root.mkdir()
    shutil.copy2(REPO / "docker-bake.hcl", root)
    for folder in ("models", "recipes"):
        shutil.copytree(REPO / folder, root / folder)
    _git(root, "init", "-q")
    _git(root, "add", "-A")
    _git(root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "base")
    return root


def _commit(root: Path) -> None:
    _git(root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qam", "change")


def _tags(root: Path) -> dict[str, str]:
    tagger = tags.Tagger(root, tags.resolve(root), REGISTRY)
    return {name: tagger.image(name).tag for name in tags.published(tagger.defs)}


def test_every_model_is_published_with_its_upstream_commit(checkout: Path) -> None:
    got = _tags(checkout)
    assert set(got) == {"tts-trial-audiocpp", "tts-trial-drama3-quant", "tts-trial-raon", "tts-trial-tontaube"}
    assert all(TAG_RE.match(tag) for tag in got.values())
    # audio.cpp's commit in models/audiocpp/model.hcl, Tontaube's tag commit in models/tontaube/model.hcl
    assert got["tts-trial-audiocpp"].startswith("d3964d7e-")
    assert got["tts-trial-tontaube"].startswith("ef254ca3-")
    assert got["tts-trial-raon"].startswith("0dd28405-")
    assert got["tts-trial-drama3-quant"].startswith("c4a38eec-")


def test_same_inputs_give_the_same_tags(checkout: Path, tmp_path: Path) -> None:
    again = tmp_path / "again"
    shutil.copytree(checkout, again)
    assert _tags(checkout) == _tags(again)


def test_a_model_pin_changes_only_its_own_tag(checkout: Path) -> None:
    before = _tags(checkout)
    hcl = checkout / "models/audiocpp/model.hcl"
    hcl.write_text(hcl.read_text().replace('CUDA_ARCHS    = "80;86;89"', 'CUDA_ARCHS    = "86;89"'))
    _commit(checkout)
    after = _tags(checkout)
    assert after["tts-trial-audiocpp"] != before["tts-trial-audiocpp"]
    assert after["tts-trial-tontaube"] == before["tts-trial-tontaube"]


def test_a_model_dockerfile_changes_only_its_own_tag(checkout: Path) -> None:
    before = _tags(checkout)
    dockerfile = checkout / "models/tontaube/Dockerfile"
    dockerfile.write_text(dockerfile.read_text() + "LABEL x=y\n")
    _commit(checkout)
    after = _tags(checkout)
    assert after["tts-trial-tontaube"] != before["tts-trial-tontaube"]
    assert after["tts-trial-audiocpp"] == before["tts-trial-audiocpp"]


def test_the_qa_lock_changes_every_tag_that_carries_qa(checkout: Path) -> None:
    before = _tags(checkout)
    lock = checkout / "recipes/qa/requirements.lock"
    lock.write_text(lock.read_text() + "\n")
    _commit(checkout)
    after = _tags(checkout)
    assert all(after[name] != before[name] for name in before)


def test_an_unrelated_file_changes_no_tag(checkout: Path) -> None:
    before = _tags(checkout)
    (checkout / "README.md").write_text("notes\n")
    _git(checkout, "add", "README.md")
    _commit(checkout)
    assert _tags(checkout) == before


def test_a_dirty_tree_is_refused(checkout: Path) -> None:
    hcl = checkout / "models/audiocpp/model.hcl"
    hcl.write_text(hcl.read_text() + "\n")
    with pytest.raises(tags.TagError, match="commit them first"):
        tags.check_clean(checkout)


def test_an_untracked_file_in_a_build_input_is_refused(checkout: Path) -> None:
    (checkout / "recipes/qa/extra.txt").write_text("not committed\n")
    tagger = tags.Tagger(checkout, tags.resolve(checkout), REGISTRY)
    with pytest.raises(tags.TagError, match=r"recipes/qa holds files HEAD does not .*recipes/qa/extra\.txt"):
        tagger.image("tts-trial-audiocpp")


def test_an_untracked_file_outside_the_build_inputs_is_allowed(checkout: Path) -> None:
    before = _tags(checkout)
    (checkout / "notes.txt").write_text("scratch\n")
    assert _tags(checkout) == before


def test_override_tags_the_image_and_caches_its_whole_build(checkout: Path) -> None:
    tagger = tags.Tagger(checkout, tags.resolve(checkout), REGISTRY)
    image = tagger.image("tts-trial-audiocpp")
    out = tags.main(["--root", str(checkout), "--registry", REGISTRY, "override", "tts-trial-audiocpp"])
    assert out == 0
    targets = tagger.override("tts-trial-audiocpp", cache_to=True)["target"]
    assert set(targets) == {"tts-trial-audiocpp", "audiocpp", "qa"}
    main_entry = targets["tts-trial-audiocpp"]
    assert main_entry["tags"] == [f"{REGISTRY}/tts-trial-audiocpp:{image.tag}"]
    cache = f"type=registry,ref={REGISTRY}/tts-trial-audiocpp:buildcache"
    assert main_entry["cache-to"] == [f"{cache},mode=max,ignore-error=true"]
    assert all(entry["cache-from"][0] == cache for entry in targets.values())
    assert tagger.override("tts-trial-audiocpp", cache_to=False)["target"]["tts-trial-audiocpp"]["cache-to"] == []


def test_plan_skips_images_the_registry_has(checkout: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tagger = tags.Tagger(checkout, tags.resolve(checkout), REGISTRY)
    have = tagger.image("tts-trial-audiocpp").ref

    def in_registry(ref: str, _cwd: Path) -> bool:
        return ref == have

    monkeypatch.setattr(tags, "in_registry", in_registry)
    names = tags.published(tagger.defs)
    assert tags.plan(tagger, names, "", force=False) == [
        {"target": "tts-trial-drama3-quant", "image": tagger.image("tts-trial-drama3-quant").ref, "free_disk": True},
        {"target": "tts-trial-raon", "image": tagger.image("tts-trial-raon").ref, "free_disk": False},
        {"target": "tts-trial-tontaube", "image": tagger.image("tts-trial-tontaube").ref, "free_disk": True},
    ]
    assert [r["target"] for r in tags.plan(tagger, names, "", force=True)] == names
    assert tags.plan(tagger, names, "tts-trial-audiocpp", force=False) == []
    with pytest.raises(tags.TagError, match="no published target"):
        tags.plan(tagger, names, "nope", force=False)


def test_check_accepts_a_dirty_tree_and_names_each_image(checkout: Path, capsys: pytest.CaptureFixture[str]) -> None:
    hcl = checkout / "models/audiocpp/model.hcl"
    hcl.write_text(hcl.read_text() + "\n")
    assert tags.main(["--root", str(checkout), "check"]) == 0
    assert capsys.readouterr().out.splitlines() == [
        (
            "tts-trial-audiocpp: upstream d3964d7e, builds tts-trial-audiocpp audiocpp qa,"
            " owns /opt/audiocpp /opt/folivox /opt/qa/bin"
        ),
        (
            "tts-trial-drama3-quant: upstream c4a38eec, builds tts-trial-drama3-quant drama3-quant"
            " drama3-quant-build qa, owns /opt/audiocpp /opt/convert/requirements.lock /opt/convert/bin"
            " /opt/folivox /opt/qa/bin"
        ),
        "tts-trial-raon: upstream 0dd28405, builds tts-trial-raon raon qa, owns /opt/model /opt/folivox /opt/qa/bin",
        "tts-trial-tontaube: upstream ef254ca3, builds tts-trial-tontaube tontaube qa, owns /opt/folivox /opt/qa/bin",
    ]


@pytest.mark.parametrize(
    ("path", "old", "new", "message"),
    [
        (
            "docker-bake.hcl",
            "folivox.git#3042db37b3494f271872b5ed88e00195a0df7c21:src",
            "folivox.git#xall:src",
            "context folivox is not a git URL at a full commit",
        ),
        (
            "docker-bake.hcl",
            'BASE = "ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b"',
            'BASE = "ubuntu:24.04"',
            "FROM ${BASE} is not an image pinned by digest",
        ),
        (
            "docker-bake.hcl",
            "uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f",
            "uv:0.13.10",
            "context uv is an image without @sha256",
        ),
        (
            "models/tontaube/model.hcl",
            "vllm-openai:v0.16.0@sha256:d940d90815c6b282337bdffb2cd2a6b32de9efa15456ae72e2633271147e4baa",
            "vllm-openai:v0.16.0",
            "FROM ${BASE} is not an image pinned by digest",
        ),
    ],
)
def test_a_floating_input_is_refused(checkout: Path, path: str, old: str, new: str, message: str) -> None:
    file = checkout / path
    assert old in file.read_text()
    file.write_text(file.read_text().replace(old, new))
    _commit(checkout)
    tagger = tags.Tagger(checkout, tags.resolve(checkout), REGISTRY)
    names = tags.published(tagger.defs)
    with pytest.raises(tags.TagError, match=re.escape(message)):
        _ = [tagger.image(name) for name in names]
    assert tags.main(["--root", str(checkout), "check"]) == 1


def test_a_published_image_without_an_upstream_commit_is_refused(checkout: Path) -> None:
    hcl = checkout / "models/tontaube/model.hcl"
    hcl.write_text(hcl.read_text().replace(".git#ef254ca3d7dcbf536e83b04fd38798aea6b5e759", ".git#v1.1.0"))
    assert tags.main(["--root", str(checkout), "check"]) == 1


def test_list_prints_each_image(checkout: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert tags.main(["--root", str(checkout), "--registry", REGISTRY, "list"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert [line.split()[0] for line in lines] == [
        "tts-trial-audiocpp",
        "tts-trial-drama3-quant",
        "tts-trial-raon",
        "tts-trial-tontaube",
    ]
    assert lines[0].split()[1].startswith(f"{REGISTRY}/tts-trial-audiocpp:d3964d7e-")


def test_override_is_valid_bake_input(checkout: Path, tmp_path: Path) -> None:
    tagger = tags.Tagger(checkout, tags.resolve(checkout), REGISTRY)
    path = tmp_path / "override.json"
    path.write_text(json.dumps(tagger.override("tts-trial-tontaube", cache_to=True)))
    files = [f"-f={f.relative_to(checkout)}" for f in tags.bake_files(checkout)]
    printed = subprocess.run(
        ["docker", "buildx", "bake", "--print", *files, f"-f={path}", "tts-trial-tontaube"],
        cwd=checkout,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    target = json.loads(printed)["target"]["tts-trial-tontaube"]
    assert target["tags"] == [tagger.image("tts-trial-tontaube").ref]
    assert target["contexts"]["base"] == "target:tontaube"


def test_a_published_image_without_owned_paths_is_refused(checkout: Path, capsys: pytest.CaptureFixture[str]) -> None:
    hcl = checkout / "models/tontaube/model.hcl"
    text = hcl.read_text()
    line = next(line for line in text.splitlines() if "tts-trial-images.owned-paths" in line)
    hcl.write_text(text.replace(line + "\n", ""))
    _commit(checkout)
    assert tags.main(["--root", str(checkout), "check"]) == 1
    assert "tts-trial-tontaube declares no tts-trial-images.owned-paths label" in capsys.readouterr().err
