#!/usr/bin/env bash
# tts-trial-raon's entrypoint: fetch Raon-OpenTTS-1B's weights and the 16 kHz HiFi-GAN vocoder from their official
# repositories at pinned revisions into ${RAON_WEIGHTS:-/w} if they are not there, then run the trial's server
# (MODEL_SERVER, a file the trial passes in) on MODEL_PORT. The weights' licence (CC-BY-NC-4.0) does not allow
# redistributing them, so no image holds them.
set -euo pipefail
weights=${RAON_WEIGHTS:-/w}
server=${MODEL_SERVER:-/workflow/raon_server.py}
if [ ! -f "$server" ]; then
  echo "start.sh: no server at $server: pass the trial's server file and set MODEL_SERVER" >&2
  exit 2
fi
mkdir -p "$weights/vocoder"
if [ ! -s "$weights/model_520000.pt" ]; then
  hf download KRAFTON/Raon-OpenTTS-1B config.yaml vocab.txt model_520000.pt \
    --revision 42dcf596fca22ecdec0a7555a3e2179ef7548971 --local-dir "$weights"
fi
if [ ! -s "$weights/vocoder/generator.ckpt" ]; then
  hf download speechbrain/tts-hifigan-libritts-16kHz generator.ckpt \
    --revision 4d32c6f19e7ff9316c5c56d7903d3d345ddcace4 --local-dir "$weights/vocoder"
fi
(cd "$weights" && sha256sum config.yaml vocab.txt model_520000.pt vocoder/generator.ckpt | tee SHA256SUMS)
exec python "$server" --weights "$weights" --ckpt model_520000.pt --port "$MODEL_PORT"
