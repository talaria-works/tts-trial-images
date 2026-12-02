"""Content tags for the published images, from the resolved bake definition.

Every image is a bake target that inherits _publish (its resolved labels carry the source label). Its tag is
<upstream commit, 8 hex>-<12 hex>, where the 12 hex are a sha256 over, in canonical JSON:

- the target's resolved fields (args, target stage, contexts, dockerfile, labels, platforms), less where the image goes
  (tags, cache, output);
- the git object of its Dockerfile and of every local named context (a tree for a folder);
- for each target: context, the same digest of that target, recursively;
- for a git context, its URL, which carries the commit.

The recipes copy only from named contexts (policy/dockerfile.rego refuses a COPY or ADD that reads the main context), so
these are all of an image's inputs: the same inputs give the same tag, and a change to any of them changes exactly the
tags that depend on it. The objects are HEAD's, so the tree must be clean.

    python -m tools.tags check                   every target resolves; each image has an upstream commit (any tree)
    python -m tools.tags list                    one line per image: <target> <image>:<tag>
    python -m tools.tags plan [--target T] [--force]
                                                 JSON matrix of the images whose tag is not in the registry yet
    python -m tools.tags override TARGET [--cache-to]
                                                 bake override (JSON) setting TARGET's tag and registry cache
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, cast

from tools.scan import OWNED_LABEL

if TYPE_CHECKING:
    from collections.abc import Sequence

SOURCE_LABEL = "org.opencontainers.image.source"
# A model whose build needs the runner's preinstalled toolchains removed first (build-one.yml's free-disk) says so here.
FREE_DISK_LABEL = "tts-trial-images.free-disk"
# Fields that say where an image goes, not what is in it.
DESTINATION_FIELDS = frozenset({"tags", "cache-from", "cache-to", "output", "outputs"})
TARGET_RE = re.compile(r'^target\s+"([^"]+)"', re.MULTILINE)
GIT_COMMIT_RE = re.compile(r"\.git#([0-9a-f]{40})(?::[^\s]*)?$")
PINNED_IMAGE_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
FROM_ARG_RE = re.compile(r"^\s*FROM\s+(?:--\S+\s+)*\$\{?(\w+)\}?", re.MULTILINE | re.IGNORECASE)
IMAGE_PREFIX = "docker-image://"
TARGET_PREFIX = "target:"


class TagError(Exception):
    """The bake definition or the checkout cannot give a tag."""


@dataclass(frozen=True)
class Image:
    """One published image: its bake target, its repository and its content tag."""

    target: str
    repository: str
    tag: str

    @property
    def ref(self) -> str:
        """The image's full reference."""
        return f"{self.repository}:{self.tag}"


def _run(args: Sequence[str], cwd: Path) -> str:
    done = subprocess.run(args, cwd=cwd, capture_output=True, text=True, check=False)
    if done.returncode != 0:
        msg = f"{' '.join(args)}: exit {done.returncode}: {done.stderr.strip()}"
        raise TagError(msg)
    return done.stdout


def _obj(value: object, what: str) -> dict[str, object]:
    if not isinstance(value, dict):
        msg = f"{what}: expected an object"
        raise TagError(msg)
    out: dict[str, object] = {}
    for key, item in cast("dict[object, object]", value).items():
        if not isinstance(key, str):
            msg = f"{what}: a key is not a string"
            raise TagError(msg)
        out[key] = item
    return out


def _strs(value: object, what: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, item in _obj(value, what).items():
        if not isinstance(item, str):
            msg = f"{what}.{key}: expected a string"
            raise TagError(msg)
        out[key] = item
    return out


def bake_files(root: Path) -> list[Path]:
    """The shared bake file and every model's, in a fixed order."""
    return [root / "docker-bake.hcl", *sorted(root.glob("models/*/model.hcl"))]


def target_names(files: Sequence[Path]) -> list[str]:
    """Every concrete target the bake files define (names starting with _ are abstract)."""
    names: list[str] = []
    for path in files:
        names.extend(n for n in TARGET_RE.findall(path.read_text(encoding="utf-8")) if not n.startswith("_"))
    return sorted(set(names))


def resolve(root: Path, files: Sequence[Path] | None = None) -> dict[str, dict[str, object]]:
    """Each target's definition as bake resolves it (docker buildx bake --print)."""
    files = bake_files(root) if files is None else files
    argv = ["docker", "buildx", "bake", "--print"]
    for path in files:
        argv += ["-f", str(path.relative_to(root))]
    printed = _obj(json.loads(_run([*argv, *target_names(files)], root)), "bake --print")
    targets = _obj(printed.get("target"), "bake --print .target")
    return {name: _obj(spec, f"target {name}") for name, spec in targets.items()}


def published(defs: dict[str, dict[str, object]]) -> list[str]:
    """The targets that are images of their own: those whose labels carry the source label."""
    return sorted(n for n, d in defs.items() if SOURCE_LABEL in _strs(d.get("labels", {}), f"{n}.labels"))


def check_clean(root: Path) -> None:
    """Refuse a checkout whose tracked files differ from HEAD: the tags hash HEAD's objects."""
    if _run(["git", "status", "--porcelain", "--untracked-files=no"], root).strip():
        msg = "tracked files differ from HEAD: commit them first (the tags hash HEAD's objects)"
        raise TagError(msg)


class Tagger:
    """Digests and tags for the targets of one resolved definition, at one checkout's HEAD."""

    def __init__(
        self, root: Path, defs: dict[str, dict[str, object]], registry: str, *, worktree: bool = False
    ) -> None:
        """Hold the checkout, the resolved targets and the registry; worktree reads files as they are (check only)."""
        self.root = root
        self.defs = defs
        self.registry = registry.rstrip("/")
        self.worktree = worktree
        self._digests: dict[str, str] = {}

    def _git_object(self, path: str) -> str:
        """HEAD's object for an input; refused if the tree holds anything else there (BuildKit sends the tree)."""
        rel = path.removeprefix("./").rstrip("/")
        if rel in {"", "."}:
            msg = "a context or Dockerfile is the whole repository: name a folder"
            raise TagError(msg)
        if self.worktree:
            return "worktree " + rel
        stray = _run(["git", "status", "--porcelain", "--untracked-files=all", "--ignored", "--", rel], self.root)
        if stray.strip():
            msg = f"{rel} holds files HEAD does not (untracked, ignored or changed): {stray.split()[-1]}"
            raise TagError(msg)
        return _run(["git", "rev-parse", f"HEAD:{rel}"], self.root).strip()

    def _check_pinned_bases(self, name: str, dockerfile: str, args: dict[str, str]) -> None:
        """Every build argument the Dockerfile names in a FROM is an image pinned by digest."""
        rel = dockerfile.removeprefix("./")
        if self.worktree:
            text = (self.root / rel).read_text(encoding="utf-8")
        else:
            text = _run(["git", "show", f"HEAD:{rel}"], self.root)
        for arg in FROM_ARG_RE.findall(text):
            if not PINNED_IMAGE_RE.search(args.get(arg, "")):
                msg = f"{name}: FROM ${{{arg}}} is not an image pinned by digest (<image>:<tag>@sha256:<64 hex>)"
                raise TagError(msg)

    def _spec(self, name: str) -> dict[str, object]:
        spec = self.defs.get(name)
        if spec is None:
            msg = f"no target {name}"
            raise TagError(msg)
        return spec

    def digest(self, name: str, seen: tuple[str, ...] = ()) -> str:
        """sha256 over the target's resolved fields and every input's content (see the module docstring)."""
        if name in seen:
            msg = f"target contexts loop: {' -> '.join((*seen, name))}"
            raise TagError(msg)
        if name in self._digests:
            return self._digests[name]
        spec = self._spec(name)
        inputs: dict[str, str] = {}
        for key, value in _strs(spec.get("contexts", {}), f"{name}.contexts").items():
            if value.startswith(TARGET_PREFIX):
                inputs[key] = "target " + self.digest(value.removeprefix(TARGET_PREFIX), (*seen, name))
            elif "://" in value:
                _check_pinned_url(name, key, value)
                inputs[key] = "url " + value
            else:
                inputs[key] = "git " + self._git_object(value)
        dockerfile = spec.get("dockerfile")
        if not isinstance(dockerfile, str):
            msg = f"{name}: no dockerfile"
            raise TagError(msg)
        self._check_pinned_bases(name, dockerfile, _strs(spec.get("args", {}), f"{name}.args"))
        fields = {k: v for k, v in spec.items() if k not in DESTINATION_FIELDS}
        body = {"fields": fields, "dockerfile": self._git_object(dockerfile), "contexts": inputs}
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
        out = hashlib.sha256(canonical.encode()).hexdigest()
        self._digests[name] = out
        return out

    def upstream_commit(self, name: str, seen: tuple[str, ...] = ()) -> str:
        """The commit of the target's upstream source: its src git context's, else its base target's, recursively."""
        if name in seen:
            msg = f"target contexts loop: {' -> '.join((*seen, name))}"
            raise TagError(msg)
        contexts = _strs(self._spec(name).get("contexts", {}), f"{name}.contexts")
        found = GIT_COMMIT_RE.search(contexts.get("src", ""))
        if found:
            return found.group(1)
        for key in sorted(contexts, key=lambda k: (k != "base", k)):
            value = contexts[key]
            if value.startswith(TARGET_PREFIX):
                try:
                    return self.upstream_commit(value.removeprefix(TARGET_PREFIX), (*seen, name))
                except TagError:
                    continue
        msg = f"{name}: no src git context with a full commit, here or in a base target"
        raise TagError(msg)

    def image(self, name: str) -> Image:
        """The published image for a target, which must declare its owned paths (the private scan reads those)."""
        self.owned_paths(name)
        tag = f"{self.upstream_commit(name)[:8]}-{self.digest(name)[:12]}"
        return Image(target=name, repository=f"{self.registry}/{name}", tag=tag)

    def owned_paths(self, name: str) -> list[str]:
        """The paths a published target's image holds that the owner controls (its OWNED_LABEL), or an error."""
        paths = _strs(self._spec(name).get("labels", {}), f"{name}.labels").get(OWNED_LABEL, "").split()
        if not paths or not all(p.startswith("/") for p in paths):
            msg = f"{name} declares no {OWNED_LABEL} label of absolute paths: name what the owner controls in it"
            raise TagError(msg)
        return paths

    def free_disk(self, name: str) -> bool:
        """Whether the target's labels ask for the runner's disk to be freed before its build."""
        return _strs(self._spec(name).get("labels", {}), f"{name}.labels").get(FREE_DISK_LABEL) == "true"

    def closure(self, name: str) -> list[str]:
        """The target and every target it reads through a target: context."""
        out = [name]
        for value in _strs(self._spec(name).get("contexts", {}), f"{name}.contexts").values():
            if value.startswith(TARGET_PREFIX):
                out += [t for t in self.closure(value.removeprefix(TARGET_PREFIX)) if t not in out]
        return out

    def override(self, name: str, *, cache_to: bool) -> dict[str, dict[str, dict[str, list[str]]]]:
        """A bake override: the image's tag, the registry cache for every target it builds, and the cache export."""
        image = self.image(name)
        cache = f"type=registry,ref={image.repository}:buildcache"
        targets: dict[str, dict[str, list[str]]] = {}
        for target in self.closure(name):
            declared = _cache_list(self._spec(target).get("cache-from", []), f"{target}.cache-from")
            entry: dict[str, list[str]] = {"cache-from": [cache, *(c for c in declared if c != cache)]}
            if target == name:
                entry["tags"] = [image.ref]
                entry["cache-to"] = [f"{cache},mode=max,ignore-error=true"] if cache_to else []
            targets[target] = entry
        return {"target": targets}


def _check_pinned_url(name: str, key: str, value: str) -> None:
    """A URL context names fixed content: a git URL at a full commit, or an image by digest."""
    if value.startswith(IMAGE_PREFIX):
        if not PINNED_IMAGE_RE.search(value):
            msg = f"{name}: context {key} is an image without @sha256:<64 hex>"
            raise TagError(msg)
    elif not GIT_COMMIT_RE.search(value):
        msg = f"{name}: context {key} is not a git URL at a full commit (<repo>.git#<40 hex>[:<folder>])"
        raise TagError(msg)


def _cache_list(value: object, what: str) -> list[str]:
    if not isinstance(value, list):
        msg = f"{what}: expected a list"
        raise TagError(msg)
    out: list[str] = []
    for item in cast("list[object]", value):
        if isinstance(item, str):
            out.append(item)
        else:
            entry = _strs(item, what)
            out.append(",".join(f"{k}={v}" for k, v in sorted(entry.items())))
    return out


def in_registry(ref: str, cwd: Path) -> bool:
    """Whether the registry already has this image (docker buildx imagetools inspect)."""
    done = subprocess.run(
        ["docker", "buildx", "imagetools", "inspect", "--raw", ref],
        cwd=cwd,
        capture_output=True,
        check=False,
    )
    return done.returncode == 0


def plan(tagger: Tagger, names: Sequence[str], target: str, *, force: bool) -> list[dict[str, str | bool]]:
    """The images to build: the published targets (or the one named) whose tag the registry lacks, or all with force."""
    wanted = [n for n in names if target in {"", n}]
    if target and not wanted:
        msg = f"no published target {target}"
        raise TagError(msg)
    images = [tagger.image(n) for n in wanted]
    todo = [i for i in images if force or not in_registry(i.ref, tagger.root)]
    return [{"target": i.target, "image": i.ref, "free_disk": tagger.free_disk(i.target)} for i in todo]


def check(root: Path, registry: str) -> int:
    """Resolve every target, refuse floating inputs, and find each image's upstream commit (the tree as it is)."""
    tagger = Tagger(root, resolve(root), registry, worktree=True)
    names = published(tagger.defs)
    if not names:
        msg = "no published target (none inherits _publish)"
        raise TagError(msg)
    for name in names:
        tagger.digest(name)  # every input pinned: a floating one raises
        owned = " ".join(tagger.owned_paths(name))
        builds = " ".join(tagger.closure(name))
        sys.stdout.write(f"{name}: upstream {tagger.upstream_commit(name)[:8]}, builds {builds}, owns {owned}\n")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Command line: list, plan or override (see the module docstring)."""
    parser = argparse.ArgumentParser(prog="python -m tools.tags", description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="the checkout (default: the current folder)")
    parser.add_argument("--registry", default="ghcr.io/talaria-works", help="where the images go")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check", help="every target resolves and each image has an upstream commit (dirty tree allowed)")
    sub.add_parser("list", help="one line per image: <target> <image>:<tag>")
    plan_cmd = sub.add_parser("plan", help="JSON matrix of the images not in the registry yet")
    plan_cmd.add_argument("--target", default="", help="only this target")
    plan_cmd.add_argument("--force", action="store_true", help="every image, whether or not the registry has it")
    over = sub.add_parser("override", help="bake override (JSON) for one target")
    over.add_argument("target")
    over.add_argument("--cache-to", action="store_true", help="also export the registry cache (pushing builds only)")
    args = parser.parse_args(argv)
    root: Path = args.root.resolve()
    try:
        if args.command == "check":
            return check(root, args.registry)
        check_clean(root)
        tagger = Tagger(root, resolve(root), args.registry)
        names = published(tagger.defs)
        if args.command == "list":
            for name in names:
                sys.stdout.write(f"{name} {tagger.image(name).ref}\n")
        elif args.command == "plan":
            rows = plan(tagger, names, args.target, force=args.force)
            sys.stdout.write(json.dumps(rows) + "\n")
        else:
            sys.stdout.write(json.dumps(tagger.override(args.target, cache_to=args.cache_to), indent=2) + "\n")
    except TagError as err:
        sys.stderr.write(f"tags: {err}\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
