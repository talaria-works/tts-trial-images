# Recipe: a CMake project with CUDA, compiled in the CUDA devel image and installed into the CUDA runtime image (stage
# "runtime"). A model's model.hcl sets the named context "src" (the upstream repository at a pinned commit, a git URL) and
# every argument below; nothing here is specific to one project.
#   CMAKE_ARGS                     configure arguments, shell-quoted (one string)
#   BUILD_TARGETS                  the CMake targets to build; each lands in PREFIX/bin
#   INSTALL_DIRS                   source folders copied beside the binaries (data the binaries read from their folder)
#   CUDA_ARCHS, BUILD_JOBS         CMAKE_CUDA_ARCHITECTURES, and nvcc's compiles at once (each takes up to ~3 GB)
#   PREFIX, RUNTIME_APT            the install folder, and the runtime image's apt packages
#   CUDA_DEVEL, CUDA_RUNTIME       the digest-pinned base images
# The named context "patches" holds *.patch files applied with git apply before the configure (recipes/no-patches: none).
# The CUDA libraries each binary loads are linked beside it, and the build fails if a binary needs a library the runtime
# image lacks (libcuda.so.1 comes with the host's driver).
ARG CUDA_DEVEL
ARG CUDA_RUNTIME

FROM ${CUDA_DEVEL} AS build
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ARG CMAKE_ARGS
ARG BUILD_TARGETS
ARG INSTALL_DIRS=""
ARG CUDA_ARCHS
ARG BUILD_JOBS=4
ARG PREFIX
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends gcc-13 g++-13 cmake ninja-build libssl-dev python3 git \
 && rm -rf /var/lib/apt/lists/*
COPY --from=src . /src
COPY --from=patches . /patches
RUN set -eu; \
    for p in /patches/*.patch; do [ -e "$p" ] || continue; echo "patch: $p"; git -C /src apply "$p"; done; \
    eval "set -- $CMAKE_ARGS"; \
    CC=gcc-13 CXX=g++-13 CUDAHOSTCXX=g++-13 cmake -S /src -B /build -G Ninja -DCMAKE_BUILD_TYPE=Release \
      "-DCMAKE_CUDA_ARCHITECTURES=$CUDA_ARCHS" "$@"; \
    start=$(date +%s); \
    cmake --build /build --parallel "$BUILD_JOBS" --target $BUILD_TARGETS; \
    echo "compile: $(( $(date +%s) - start )) s"; \
    mkdir -p "$PREFIX/bin"; \
    for t in $BUILD_TARGETS; do cp "/build/bin/$t" "$PREFIX/bin/"; done; \
    for d in $INSTALL_DIRS; do cp -r "/src/$d" "$PREFIX/bin/"; done; \
    printf 'archs=%s\npatches=%s\n' "$CUDA_ARCHS" "$(find /patches -name '*.patch' -printf '%f ')" > "$PREFIX/SOURCE"; \
    rm -rf /build

FROM ${CUDA_RUNTIME} AS runtime
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ARG PREFIX
ARG BUILD_TARGETS
ARG RUNTIME_APT=""
RUN if [ -n "$RUNTIME_APT" ]; then apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends $RUNTIME_APT \
 && rm -rf /var/lib/apt/lists/*; fi
COPY --from=build ${PREFIX} ${PREFIX}
WORKDIR ${PREFIX}/bin
RUN set -eu; \
    for exe in $BUILD_TARGETS; do \
      ldd "$exe" | awk '/=> \// {print $3}' | { grep -E '/(libcudart|libcublas|libcublasLt|libcufft|libnccl)[^/]*$' || true; } \
        | while read -r lib; do ln -sf "$lib" "$(basename "$lib")"; done; \
      if ldd "$exe" | grep 'not found' | grep -v 'libcuda\.so\.1'; then exit 1; fi; \
    done
WORKDIR /
ENV PATH=${PREFIX}/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
