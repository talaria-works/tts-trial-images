# The converter environment for upstream's tools/gguf/fish_drama3_convert.py (which /opt/audiocpp/bin/gguf holds) on top of
# the audio.cpp build (named context "base"): a uv-managed CPython and a venv at /opt/convert with requirements.lock
# installed by hash (gguf, numpy, safetensors and CPU-only PyTorch from PyTorch's CPU index, as the script's own header
# asks), run as /opt/convert/bin/python (python.sh, a wrapper that starts the venv's interpreter). Named contexts (model.hcl): base, uv (the uv image), lock (this folder). PYTHON: the CPython.
FROM base
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ARG PYTHON
ENV UV_PYTHON_INSTALL_DIR=/opt/convert/python UV_NO_CACHE=1 UV_PYTHON_PREFERENCE=only-managed
COPY --from=uv /uv /usr/local/bin/uv
RUN uv python install "${PYTHON}" && uv venv /opt/convert/venv --python "${PYTHON}"
COPY --from=lock requirements.lock /opt/convert/requirements.lock
RUN uv pip install --python /opt/convert/venv/bin/python --require-hashes \
      --index https://download.pytorch.org/whl/cpu --index-strategy unsafe-best-match -r /opt/convert/requirements.lock
COPY --from=lock --chmod=0755 python.sh /opt/convert/bin/python
RUN /opt/convert/bin/python -c "import gguf, numpy, safetensors, torch; assert torch.float8_e4m3fn; print(torch.__version__)" \
 && /opt/convert/bin/python /opt/audiocpp/bin/gguf/fish_drama3_convert.py --help > /dev/null
