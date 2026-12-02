#!/bin/sh
# /opt/convert/bin/python: the converter venv's Python (a symlink to it would run the base interpreter without the venv's
# packages, since Python finds pyvenv.cfg beside the path it was started from).
exec /opt/convert/venv/bin/python "$@"
