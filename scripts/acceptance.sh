#!/usr/bin/env bash
# No destructive reset, checkout, installation or external publication.
set -euo pipefail
cd "$HOME/penguin-code-governance"
if [ "$(git branch --show-current)" != "integration/r1-platform" ]; then
  echo "Switch to integration/r1-platform yourself; no automatic branch change." >&2
  exit 1
fi
if ! git diff --quiet || ! git diff --cached --quiet; then
  echo "Tracked local changes found. Preserve them before pulling." >&2
  exit 1
fi
git pull --ff-only origin integration/r1-platform
if [ -x .venv-integration/bin/python ]; then
  PYTHON=.venv-integration/bin/python
else
  PYTHON=python3
fi
exec "$PYTHON" benchmark/run_acceptance.py "$@"
