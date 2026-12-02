# Overlay: a model's image (named context "base") with Folivox's QA beside it (named context "qa", recipes/qa.Dockerfile).
# /opt/qa/bin/python runs the QA and the trial harness in its own venv, so the model's Python, PATH, entrypoint and working
# folder stay the base's. /xall is where the harness looks for Folivox (/xall/src/folivox/voices).
FROM base
COPY --from=qa /opt/qa /opt/qa
COPY --from=qa /opt/folivox /opt/folivox
RUN ln -s /opt/folivox /xall && /opt/qa/bin/python -c "from folivox import qa; import faster_whisper, onnxruntime"
ENV PY=/opt/qa/bin/python
