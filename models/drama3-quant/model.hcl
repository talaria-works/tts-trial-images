# tts-trial-drama3-quant: the studio's audio.cpp build (shauneccles/audio.cpp studio-next: upstream 0xShug0/audio.cpp main
# 6b41917a plus the studio's patches) with its server and GGUF converter, and a converter environment for upstream's
# tools/gguf/fish_drama3_convert.py, for the Drama 3 expert requant trial: the box exports Fish Audio's official FP8
# checkpoint to FP16 and quantizes the routed experts (IQ4_NL), then renders the trial chapter with each quant. The
# configure is upstream's release recipe (as models/audiocpp), for the cards the trials rent: sm_80, sm_86 and sm_89.
target "drama3-quant-build" {
  inherits = ["_cmake-cuda"]
  contexts = {
    # renovate: datasource=git-refs depName=https://github.com/shauneccles/audio.cpp currentValue=studio-next
    src = "https://github.com/shauneccles/audio.cpp.git#c4a38eec7f029b69e4afdc4156338df745f7fd90"
  }
  args = {
    CMAKE_ARGS    = "-DCMAKE_EXE_LINKER_FLAGS='-static-libstdc++ -static-libgcc' -DENGINE_ENABLE_CUDA=ON -DENGINE_ENABLE_VULKAN=OFF -DENGINE_ENABLE_NATIVE_CPU=OFF -DENGINE_BUILD_TESTS=OFF -DAUDIOCPP_DEPLOYMENT_BUILD=ON -DAUDIOCPP_BUILD_NATIVE_MODEL_MANAGER=ON -DAUDIOCPP_USE_SYSTEM_OPENSSL=ON -DENGINE_ENABLE_LLAMAFILE=ON -DENGINE_ENABLE_CUDA_GRAPHS=ON"
    BUILD_TARGETS = "audiocpp_server audiocpp_gguf"
    # tools/gguf lands in /opt/audiocpp/bin/gguf (fish_drama3_convert.py, at the same commit as the converter).
    INSTALL_DIRS = "model_specs tools/gguf"
    CUDA_ARCHS   = "80;86;89"
    PREFIX       = "/opt/audiocpp"
    RUNTIME_APT  = "ffmpeg curl ca-certificates libgomp1"
  }
}

# The converter's Python (models/drama3-quant/Dockerfile): /opt/convert/bin/python with the locked requirements.
target "drama3-quant" {
  context    = "."
  dockerfile = "models/drama3-quant/Dockerfile"
  contexts = {
    base = "target:drama3-quant-build"
    # renovate: datasource=docker depName=ghcr.io/astral-sh/uv
    uv   = "docker-image://ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f"
    lock = "models/drama3-quant"
  }
  args = {
    # renovate: datasource=python-version depName=python
    PYTHON = "3.11.17"
  }
}

target "tts-trial-drama3-quant" {
  inherits = ["_publish", "_with-qa"]
  contexts = {
    base = "target:drama3-quant"
  }
  labels = {
    # The CUDA runtime, the QA layer and the converter's PyTorch outgrow a runner's free disk: free it first.
    "tts-trial-images.free-disk" = "true"
    # What the owner controls in this image (the private scan reads these): the build of the owner's audio.cpp fork, the
    # converter's lock and wrapper from this folder, Folivox (the owner's fork) and the QA wrapper from recipes/qa. CUDA,
    # PyTorch and the rest of the converter's packages are third-party.
    "tts-trial-images.owned-paths" = "/opt/audiocpp /opt/convert/requirements.lock /opt/convert/bin /opt/folivox /opt/qa/bin"
  }
}
