# tts-trial-tontaube: the TontaubeV1.1 server (craitech/tontaube v1.1.0) built by upstream's own Dockerfile (Dockerfile
# here, with its base pinned and libopus0 added), for the owner-only model trial. Its default "lite" backend fetches the
# 4-bit TontaubeV1.1-int4 weights and the codecs at start (app/model_sources.py pins their revisions): the Tontaube Community
# Model Licence does not allow redistributing them, so no image here holds them.
target "tontaube" {
  context    = "."
  dockerfile = "models/tontaube/Dockerfile"
  contexts = {
    # renovate: datasource=git-tags depName=https://github.com/craitech/tontaube currentValue=v1.1.0
    src = "https://github.com/craitech/tontaube.git#ef254ca3d7dcbf536e83b04fd38798aea6b5e759"
  }
  args = {
    # renovate: datasource=docker depName=vllm/vllm-openai
    BASE = "vllm/vllm-openai:v0.16.0@sha256:d940d90815c6b282337bdffb2cd2a6b32de9efa15456ae72e2633271147e4baa"
  }
}

target "tts-trial-tontaube" {
  inherits = ["_publish", "_with-qa"]
  contexts = {
    base = "target:tontaube"
  }
  labels = {
    # The vLLM base and the QA layer outgrow a runner's free disk (it ran out on 2026-12-02): free it first.
    "tts-trial-images.free-disk" = "true"
    # What the owner controls in this image (the private scan reads these): Folivox (the owner's fork) and the QA
    # wrapper from recipes/qa. Tontaube and vLLM are third-party.
    "tts-trial-images.owned-paths" = "/opt/folivox /opt/qa/bin"
  }
}
