#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
PYTHON=.venv-integration/bin/python
if [ ! -x "$PYTHON" ]; then PYTHON=python3; fi
exec "$PYTHON" benchmark/finish_r1.py "$@"
