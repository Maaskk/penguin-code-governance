#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
py="$PWD/.venv-integration/bin/python"
[ -x "$py" ] || py=python3
exec "$py" benchmark/compare_vps_models.py "$@"
