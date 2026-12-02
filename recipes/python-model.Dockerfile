# Recipe: a Python/PyTorch model run from its upstream source. A model's model.hcl sets the arguments and two named
# contexts:
#   src     the upstream repository at a pinned commit (a git URL), copied to /opt/src, never pip-installed
#   model   the model's folder here: REQUIREMENTS (.in), LOCK (uv pip compile of it) and start.sh, copied to /opt/model
# The lock's versions are installed as constraints, except torch, torchaudio, triton and the nvidia-* CUDA wheels, which
# stay the base image's (EXPECT_TORCH checks it); pip freeze is kept in /opt/model/pip-freeze.txt. No weights and no
# server code of the trial's: start.sh fetches the weights at start and runs the server the trial passes in.
#   BASE                 the digest-pinned PyTorch image
#   SRC_PYTHONPATH       the folder of src put on PYTHONPATH (relative to /opt/src)
#   IMPORT_CHECK         a Python statement that must run once the image is built
#   APT, PORT            apt packages, and the server's port (MODEL_PORT; the HEALTHCHECK polls /readyz there)
ARG BASE
FROM ${BASE}
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ARG REQUIREMENTS=requirements.in
ARG LOCK=requirements.lock
ARG EXPECT_TORCH
ARG SRC_PYTHONPATH=.
ARG IMPORT_CHECK="pass"
ARG APT="ffmpeg"
ARG PORT=8080
ENV DEBIAN_FRONTEND=noninteractive PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN if [ -n "$APT" ]; then apt-get update && apt-get install -y --no-install-recommends $APT && rm -rf /var/lib/apt/lists/*; fi
COPY --from=model ${REQUIREMENTS} ${LOCK} /opt/model/
RUN grep -E '^[A-Za-z0-9]' "/opt/model/$LOCK" | grep -v -E '^(torch|torchaudio|triton|nvidia-[a-z0-9-]+)==' \
        > /opt/model/constraints.txt && \
    python -m pip install --no-cache-dir -c /opt/model/constraints.txt -r "/opt/model/$REQUIREMENTS" && \
    python -c "import sys, torch; v = torch.__version__; sys.exit(0 if v == '$EXPECT_TORCH' else 'torch ' + v)" && \
    python -m pip list --format=freeze > /opt/model/pip-freeze.txt
COPY --from=src . /opt/src
ENV PYTHONPATH=/opt/src/${SRC_PYTHONPATH} MODEL_PORT=${PORT}
RUN python -c "$IMPORT_CHECK"
COPY --from=model --chmod=0755 start.sh /opt/model/start.sh
WORKDIR /opt/src
EXPOSE ${PORT}
HEALTHCHECK --interval=30s --start-period=1800s CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/readyz' % os.environ['MODEL_PORT'], timeout=5)"]
ENTRYPOINT ["/opt/model/start.sh"]
