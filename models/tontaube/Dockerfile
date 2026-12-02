# TontaubeV1.1 inference server (craitech/tontaube v1.1.0), for the 2026-12-02 owner-only model trial. Upstream's own
# Dockerfile at that tag, with the base image pinned by digest (model.hcl) and libopus0 added (the README's requirement). The
# server runs the default "lite" backend: the 4-bit TontaubeV1.1-int4 weights, which it fetches (with DualCodec,
# W2V-BERT, VibeVoice and MossFormer2 at the revisions app/model_sources.py pins) into the HF cache mounted at run time.
#
# models/tontaube/model.hcl sets BASE and the named context "src", upstream's repository at the tag's commit, which
# upstream's COPY lines read from.
# Licence: Tontaube Community Model Licence 1.0 for the weights (owner-only use, never a service for others, §3a);
# Apache-2.0 for this server code.
ARG BASE
FROM ${BASE}

ENV VOICE_PATH=/srv/voices
ENV TTS_HOST=0.0.0.0

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    LD_LIBRARY_PATH=/lib/x86_64-linux-gnu:/usr/local/nvidia/lib64:/usr/local/cuda/lib64 \
    PYTHONPATH=/srv \
    VLLM_WORKER_MULTIPROC_METHOD=spawn \
    REQUIRE_API_KEY=0 \
    ENABLE_VERBALIZATION=0

RUN apt-get update && apt-get install -y --no-install-recommends \
    ffmpeg libopus0 && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /srv
COPY --from=src pyproject.toml uv.lock requirements.txt requirements-pip.lock /srv/
RUN python3 -m pip install --no-cache-dir --no-deps --require-hashes \
        -r /srv/requirements-pip.lock

COPY --from=src README.md LICENSE NOTICE THIRD_PARTY_NOTICES /srv/
COPY --from=src app /srv/app
COPY --from=src VibeVoice /srv/VibeVoice
COPY --from=src voices /srv/voices
RUN pip install --no-cache-dir --no-deps --no-build-isolation /srv
COPY --from=src entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

EXPOSE 8080
HEALTHCHECK --interval=30s --start-period=1800s CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/readyz', timeout=5)"]
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
