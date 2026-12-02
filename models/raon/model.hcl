# tts-trial-raon: Raon-OpenTTS-1B (KRAFTON) with its official inference code, for the owner-only model trial. The image
# is the inference environment only: start.sh fetches the weights at start (CC-BY-NC-4.0: no image holds them) and runs
# the server file the trial passes in (MODEL_SERVER), so the trial's code has one copy, the trial's own.
target "raon" {
  context    = "."
  dockerfile = "recipes/python-model.Dockerfile"
  contexts = {
    # renovate: datasource=git-refs depName=https://github.com/krafton-ai/Raon-OpenTTS currentValue=main
    src   = "https://github.com/krafton-ai/Raon-OpenTTS.git#0dd28405c9348e9505c2a1c92a250cb3beffd950"
    model = "models/raon"
  }
  args = {
    # renovate: datasource=docker depName=pytorch/pytorch
    BASE = "pytorch/pytorch:2.7.1-cuda12.8-cudnn9-runtime@sha256:c16f4c749e2d9e96878875cdf6cc45cddda1d1a36fddd371dd6f2360f1b6e2a2"
    EXPECT_TORCH   = "2.7.1+cu128"
    SRC_PYTHONPATH = "src"
    # the repository's pyproject names a build backend setuptools lacks, so its package runs from src/
    IMPORT_CHECK = "import f5_tts.infer.utils_infer, f5_tts.model"
  }
}

target "tts-trial-raon" {
  inherits = ["_publish", "_with-qa"]
  contexts = {
    base = "target:raon"
  }
  labels = {
    # What the owner controls in this image (the private scan reads these): /opt/model (this folder's requirements and
    # start.sh, and what the build writes from them), Folivox (the owner's fork) and the QA wrapper from recipes/qa.
    # Raon's source in /opt/src and the PyTorch base are third-party.
    "tts-trial-images.owned-paths" = "/opt/model /opt/folivox /opt/qa/bin"
  }
}
