# Folivox's QA (faster-whisper, CAM++ through onnxruntime) as a self-contained /opt tree that any glibc image takes with
# recipes/with-qa.Dockerfile: a uv-managed CPython (/opt/qa/python), a venv with the locked requirements installed by hash
# (/opt/qa/venv), Folivox's src/ (the package and its public-domain voices) at /opt/folivox/src, never pip-installed, and
# /opt/qa/bin/python, which puts the venv's nvidia-*-cu12 libraries on LD_LIBRARY_PATH and Folivox on PYTHONPATH.
# Named contexts (docker-bake.hcl, target qa): uv (the uv image), lock (recipes/qa: requirements.in and .lock), folivox
# (Folivox's src/ at a pinned commit). Arguments: BASE (the digest-pinned build image), PYTHON (the CPython version).
ARG BASE

FROM ${BASE} AS qa
ARG PYTHON
ENV UV_PYTHON_INSTALL_DIR=/opt/qa/python UV_NO_CACHE=1 UV_PYTHON_PREFERENCE=only-managed
COPY --from=uv /uv /usr/local/bin/uv
RUN uv python install "${PYTHON}" && uv venv /opt/qa/venv --python "${PYTHON}"
COPY --from=lock requirements.lock /opt/qa/requirements.lock
RUN uv pip install --python /opt/qa/venv/bin/python --require-hashes -r /opt/qa/requirements.lock
COPY --from=folivox . /opt/folivox/src
COPY --from=lock --chmod=0755 python.sh /opt/qa/bin/python
RUN /opt/qa/bin/python -c "import faster_whisper, onnxruntime, numpy, soundfile, torch; from folivox import qa, audio; from folivox.voices import likeness; from folivox.tts import native, native_setup"
