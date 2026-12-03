#!/bin/zsh
set -eu
cd -- "${0:A:h}"
exec .venv/bin/python -E -s edp_mount.py "$@"
