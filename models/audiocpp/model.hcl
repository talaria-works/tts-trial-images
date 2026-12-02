# tts-trial-audiocpp: audio.cpp's server, CLI and GGUF converter (which also quantizes) with every model family, for
# the in-audio.cpp trials and the Fish S2 quantization trial. shauneccles/audio.cpp's fish-integration branch is upstream
# 0xShug0/audio.cpp main 516f437c (with #1490, #1491 and #1492, the Fish S2 fast path) plus upstream PR #1498 (Fish S2
# generation independent of request history). The configure is upstream's release recipe (.github/workflows/release.yml,
# linux-cuda-colab): generic x86, static libstdc++ and libgcc, system OpenSSL, CUDA graphs and llamafile on, for the cards
# the trials rent: sm_80 (A100), sm_86 (RTX 3090, A6000, A40) and sm_89 (RTX 4090, L4, L40, L40S).
target "audiocpp" {
  inherits = ["_cmake-cuda"]
  contexts = {
    # renovate: datasource=git-refs depName=https://github.com/shauneccles/audio.cpp currentValue=fish-integration
    src = "https://github.com/shauneccles/audio.cpp.git#d3964d7e35ea465dfb2991b7a6781016c229621f"
  }
  args = {
    CMAKE_ARGS    = "-DCMAKE_EXE_LINKER_FLAGS='-static-libstdc++ -static-libgcc' -DENGINE_ENABLE_CUDA=ON -DENGINE_ENABLE_VULKAN=OFF -DENGINE_ENABLE_NATIVE_CPU=OFF -DENGINE_BUILD_TESTS=OFF -DAUDIOCPP_DEPLOYMENT_BUILD=ON -DAUDIOCPP_BUILD_NATIVE_MODEL_MANAGER=ON -DAUDIOCPP_USE_SYSTEM_OPENSSL=ON -DENGINE_ENABLE_LLAMAFILE=ON -DENGINE_ENABLE_CUDA_GRAPHS=ON"
    BUILD_TARGETS = "audiocpp_server audiocpp_cli audiocpp_gguf"
    INSTALL_DIRS  = "model_specs"
    CUDA_ARCHS    = "80;86;89"
    PREFIX        = "/opt/audiocpp"
    RUNTIME_APT   = "ffmpeg curl ca-certificates libgomp1"
  }
}

target "tts-trial-audiocpp" {
  inherits = ["_publish", "_with-qa"]
  contexts = {
    base = "target:audiocpp"
  }
  labels = {
    # What the owner controls in this image (the private scan reads these): the build of the owner's audio.cpp fork,
    # Folivox (the owner's fork) and the QA wrapper from recipes/qa. CUDA and the rest are third-party.
    "tts-trial-images.owned-paths" = "/opt/audiocpp /opt/folivox /opt/qa/bin"
  }
}
