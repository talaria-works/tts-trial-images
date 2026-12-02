#!/usr/bin/env bash
# tts-trial-raon's entrypoint: make sure ${RAON_WEIGHTS:-/w} holds Raon-OpenTTS-1B's weights and the 16 kHz HiFi-GAN
# vocoder at their pinned revisions, each file checked by its sha256, fetching them from their official repositories
# when any is missing or differs; then run the trial's server (MODEL_SERVER, a file the trial passes in) on MODEL_PORT.
# The weights' licence (CC-BY-NC-4.0) does not allow redistributing them, so no image holds them.
set -euo pipefail
weights=${RAON_WEIGHTS:-/w}
server=${MODEL_SERVER:-/workflow/raon_server.py}
if [ ! -f "$server" ]; then
  echo "start.sh: no server at $server: pass the trial's server file and set MODEL_SERVER" >&2
  exit 2
fi
# Every required file at its pinned revision (Hugging Face's LFS sha256, or the sha256 of the file at that revision).
# RAON_SUMS names another list in the same format (tests use it).
pinned() {
  if [ -n "${RAON_SUMS:-}" ]; then
    cat "$RAON_SUMS"
    return
  fi
  cat <<'SUMS'
4d645f1a999386f156cec8c4d5e0c620114474df8cd7841be01633b469b2a31b  config.yaml
c34cb24b075b03913fe0a9219049ca34f453dae08e0edab6033c8045301f0e34  vocab.txt
3813ce8f2c376726e1eb143eff91c4224da8f3b5d6e875e80a866def42602ad3  model_520000.pt
2d92a97446467ae5b7ec561df1b1103793a92f0cab40db0aab5e8fdb9721646d  vocoder/generator.ckpt
SUMS
}
complete() {
  (cd "$weights" && pinned | sha256sum --check --quiet --strict - >/dev/null 2>&1)
}
mkdir -p "$weights/vocoder"
if ! complete; then
  # a file missing, cut short or changed: fetch all of them again (a partial cache can't be trusted)
  hf download KRAFTON/Raon-OpenTTS-1B config.yaml vocab.txt model_520000.pt \
    --revision 42dcf596fca22ecdec0a7555a3e2179ef7548971 --local-dir "$weights" --force-download
  hf download speechbrain/tts-hifigan-libritts-16kHz generator.ckpt \
    --revision 4d32c6f19e7ff9316c5c56d7903d3d345ddcace4 --local-dir "$weights/vocoder" --force-download
  if ! complete; then
    echo "start.sh: the weights in $weights do not match their pinned sha256 after a fresh download" >&2
    (cd "$weights" && pinned | sha256sum --check - >&2) || true
    exit 3
  fi
fi
(cd "$weights" && pinned >SHA256SUMS)
exec python "$server" --weights "$weights" --ckpt model_520000.pt --port "$MODEL_PORT"
