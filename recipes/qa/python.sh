#!/bin/sh
# /opt/qa/bin/python: the QA venv's Python with the venv's CUDA libraries (cuBLAS, cuDNN for ctranslate2) and Folivox's
# src/ on the paths, so the image's own Python and environment stay as they were.
libs=$(find /opt/qa/venv/lib -mindepth 5 -maxdepth 5 -type d -path '*/site-packages/nvidia/*/lib' | sort | paste -sd: -)
LD_LIBRARY_PATH="$libs${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
PYTHONPATH="/opt/folivox/src${PYTHONPATH:+:$PYTHONPATH}"
export LD_LIBRARY_PATH PYTHONPATH
exec /opt/qa/venv/bin/python "$@"
