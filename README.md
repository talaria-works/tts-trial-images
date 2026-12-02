# tts-trial-images

Build recipes for TTS model trial images: container images that rented GPU boxes pull to run text-to-speech model
trials (quality checks of audio.cpp builds and of other open TTS models), so no box compiles anything itself.

Each image is a model's server or binaries plus a QA layer (Folivox's QA: faster-whisper and CAM++ in their own venv at
`/opt/qa`, run as `/opt/qa/bin/python`). GitHub Actions builds the images with `docker buildx bake`, scans each one and
pushes it to `ghcr.io/talaria-works/<image>:<content tag>`. The packages are private; the boxes pull them with registry
credentials.

| Image | What it holds |
| --- | --- |
| `tts-trial-audiocpp` | audio.cpp's `audiocpp_server`, `audiocpp_cli` and `audiocpp_gguf` (every model family; CUDA sm_80, sm_86, sm_89) in `/opt/audiocpp/bin`, with `model_specs` |
| `tts-trial-tontaube` | the TontaubeV1.1 server, built by upstream's own Dockerfile |
| `tts-trial-raon` | Raon-OpenTTS-1B's inference environment (krafton-ai/Raon-OpenTTS's code on PyTorch 2.7.1); the trial passes its server file in (`MODEL_SERVER`) |

## The privacy rule

This repository is public, so everything in it, in its history and in its images is public in effect. Nothing goes in
that is a secret or private: no tokens or keys, no personal paths, hostnames or addresses, no private data of any kind,
and no model weights (an image downloads its weights from their official source when it starts; several models'
licences forbid redistributing them). The check runs before anything is public:

- **Before a commit:** the pre-commit hook runs `tools/scan.py staged` and gitleaks on the staged files.
- **Before a push:** the pre-push hook scans every commit not on a remote yet, in case a commit skipped its hook.
- **In CI, as a backstop:** the lint job scans the tree, the validate job every commit in the history, and each image is
  scanned layer by layer (deleted lower-layer files included, archives and gzip, bzip2 and xz files opened, UTF-16 text
  decoded, weights refused) before it reaches the registry. That last scan is the first check for what CI fetches
  itself: upstream sources and base images.

The scan's public patterns are in `tools/scan.py`. The owner's own names, paths and addresses can't be written in a public
file, so they come from the owner's public-repo-guard rules (kept in homelab): on the workstation from
`~/.config/hk/public-repo-guard.patterns`, in CI from the `SCAN_PATTERNS` repository secret, which a push to the registry
requires. Findings name the pattern and the place, never the text found. The credential patterns match real secrets, not
code that handles them (a private key needs its body; AWS's documented example keys don't count). Compiled libraries (a
valid ELF header) skip the key check, as they carry published self-test keys. In an image, binary files (a NUL byte in
the first 8,000 bytes, as git decides) skip the private rules that aren't paths: short names and IP shapes occur by
chance in compiled code, audio, models and compressed data. This repository's own files, commits and patches meet every
rule whatever their bytes. Personal paths, path rules and tokens are searched in every file. A compressed file's own
bytes are read as well as what it holds; one that won't decompress, or decompresses past 256 MiB, is a finding.
A token upstream publishes on purpose is skipped once it is listed, by hash, in `tools/known-public.txt`. A private
rule's name is private too: findings give only an id from its hash. In an image the private rules read only the owned
paths each model declares (see "Adding a model"), every file name, and the config and history. The registry cache
(`<image>:buildcache`) holds every build stage, which the scan does not read, so the packages stay private.

**Before your first commit,** run `mise run setup`: it installs the tools and the git hooks.

## Layout

```
docker-bake.hcl            shared: the _publish marker, the recipes as abstract targets, the QA layer (target qa)
models/<name>/model.hcl    one model: every pin it has (upstream commit, base image digest, build arguments)
models/<name>/...          only what that model needs beyond a recipe (a Dockerfile of its own, a lock file, a server shim)
recipes/                   shared Dockerfiles: cmake-cuda (a CMake/CUDA project), python-model (a PyTorch model's
                           upstream code with a locked environment), qa and with-qa (the QA layer)
tools/                     tags.py (content tags, the build plan) and scan.py (the privacy scan), with tests in tests/
policy/                    conftest rules every Dockerfile follows (inputs from named contexts, pinned bases, no credentials)
```

## Adding a model

A model is one folder, `models/<name>/`, usually holding one file, `model.hcl`:

1. Write a target for the model itself. Inherit a recipe and set its pins, or point `dockerfile` at a Dockerfile of the
   model's own in the same folder. Its upstream source is a named context `src`, a git URL at a full commit, with a
   `# renovate:` line above it naming the branch or tag that commit follows. A base image goes in `args` as
   `image:tag@sha256:...`, with a `# renovate:` line too.
2. Write the published target, `tts-trial-<name>`, which inherits `_publish` (it is an image of its own) and `_with-qa`
   (the QA layer), and sets the `base` context to the first target.
3. Commit, then run `mise run lint` and `mise run test`, and `uv run python -m tools.tags list` for its tag. Open a pull
   request: CI builds and scans the new image without pushing, and pushes it once the pull request merges.

`tools/tags.py` refuses an input that can float: a git context without a full commit, an image context without a digest,
or a base image (a build argument a FROM names) without `@sha256:`. A recipe's new named context is added to
`named_contexts` in `policy/dockerfile.rego`. Every published target declares the paths in its image that the owner controls, as
`"tts-trial-images.owned-paths" = "/opt/folivox /opt/qa/bin ..."` in its labels: the build of an owner's fork, Folivox,
files from this repository. The image scan's private rules read only those paths (with every file name, and the image's
config and history); third-party packages, pinned by digest or hash, can't hold the owner's data. `tools/tags.py`
refuses a published target without the label. A model too big for a runner's free disk (about 87 GB) sets the label
`"tts-trial-images.free-disk" = "true"` on its published target, and its build frees about 35 GB more first.

`models/audiocpp/model.hcl` (CMake) and `models/raon/` (Python, with its `requirements.in`, `requirements.lock` and
`start.sh`) are the patterns for a recipe, `models/tontaube/` for a model with its own Dockerfile. Every
Dockerfile copies only from named contexts (`COPY --from=<context>`), and names its base image through a build argument:
`policy/dockerfile.rego` refuses anything else, since that is what lets a tag cover every input.

## Tags

An image's tag is `<upstream commit, 8 hex>-<12 hex>`, the 12 hex being a sha256 over the target's resolved bake
definition (build arguments, stage, contexts), the git objects of its Dockerfile and of every folder it copies from, and
the same for every target it builds on (the QA layer, the model's base), recursively. The same inputs always give the
same tag; a change to any input changes exactly the tags that depend on it. `python -m tools.tags list` prints them.

The `images` workflow builds only the tags the registry lacks: pull requests build them without pushing, main pushes them,
and a weekly run rebuilds every image without pushing. Only main publishes: its jobs alone get `packages: write`. `gh workflow run images.yml -f target=<image> -f force=true
-f push=true` rebuilds one by hand. Both jobs run `.github/actions/build-image`, which tags, builds, scans and (on main)
pushes one image.

## Development

`mise run setup` once per clone (tools, the Python environment, the git hooks); then `mise run lint` (hk: ruff, pyrefly, actionlint, zizmor,
shellcheck, shfmt, hadolint, conftest, yamllint, taplo, typos, gitleaks, the bake definitions, Renovate's config) and
`mise run test`. Renovate keeps every pin current.

## Licence

MIT (LICENSE) for this repository's own files. `models/tontaube/Dockerfile` is upstream's (craitech/tontaube,
Apache-2.0) with small changes; each upstream source keeps its own licence, and the model weights their own terms.
