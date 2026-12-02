# What every image shares: the source label that marks a published image (_publish), the recipes as abstract targets
# (_cmake-cuda, _with-qa) and Folivox's QA layer (qa). Each model's own pins live in models/<name>/model.hcl; the
# workflows find those files by their path, so adding a model never edits this file or a workflow. Tags, the registry
# cache and the push come from tools/tags.py (a bake override), never from here.

variable "SOURCE" {
  default = "https://github.com/talaria-works/tts-trial-images"
}

# A target that inherits this is an image of its own: tools/tags.py tags, builds, scans and pushes it.
target "_publish" {
  labels = {
    "org.opencontainers.image.source" = SOURCE
  }
}

# recipes/cmake-cuda.Dockerfile: a model sets the "src" context and CMAKE_ARGS, BUILD_TARGETS, INSTALL_DIRS, CUDA_ARCHS,
# PREFIX and RUNTIME_APT.
target "_cmake-cuda" {
  context    = "."
  dockerfile = "recipes/cmake-cuda.Dockerfile"
  target     = "runtime"
  contexts = {
    patches = "recipes/no-patches"
  }
  args = {
    # renovate: datasource=docker depName=nvidia/cuda
    CUDA_DEVEL = "nvidia/cuda:12.8.1-devel-ubuntu24.04@sha256:520292dbb4f755fd360766059e62956e9379485d9e073bbd2f6e3c20c270ed66"
    # renovate: datasource=docker depName=nvcr.io/nvidia/cuda
    CUDA_RUNTIME = "nvcr.io/nvidia/cuda:12.8.1-runtime-ubuntu24.04@sha256:ebef3c171eeef0298e4eb2e4be843105edf3b8b0ac45e0b43acee358e8046867"
    # nvcc's compiles at once, each up to ~3 GB of memory: 4 fits a 16 GB runner.
    BUILD_JOBS = "4"
  }
}

# Folivox's QA (recipes/qa.Dockerfile), the layer _with-qa adds to every model.
target "qa" {
  context    = "."
  dockerfile = "recipes/qa.Dockerfile"
  target     = "qa"
  contexts = {
    # renovate: datasource=docker depName=ghcr.io/astral-sh/uv
    uv   = "docker-image://ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f"
    lock = "recipes/qa"
    # Folivox's src/ only (the package and its public-domain voices).
    # renovate: datasource=git-refs depName=https://github.com/shauneccles/folivox currentValue=xall
    folivox = "https://github.com/shauneccles/folivox.git#3042db37b3494f271872b5ed88e00195a0df7c21:src"
  }
  args = {
    # renovate: datasource=docker depName=ubuntu
    BASE = "ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b"
    # The studio's Python line, which the QA lock is compiled for.
    # renovate: datasource=python-version depName=python
    PYTHON = "3.11.17"
  }
}

# recipes/with-qa.Dockerfile: a model sets the "base" context to its own target.
target "_with-qa" {
  context    = "."
  dockerfile = "recipes/with-qa.Dockerfile"
  contexts = {
    qa = "target:qa"
  }
}
