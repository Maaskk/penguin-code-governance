#!/usr/bin/env bash
# Final offline engine regression plus read-only prerequisite inventory.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
if [ "$(git branch --show-current)" != "integration/r1-platform" ] || ! git diff --quiet || ! git diff --cached --quiet; then
  echo "Use a clean tracked integration/r1-platform checkout" >&2; exit 1
fi
if [ "$#" -ne 0 ]; then
  echo "Usage: bash scripts/release_candidate_gate.sh" >&2; exit 2
fi
PYTHON=.venv-integration/bin/python
if [ ! -x "$PYTHON" ]; then PYTHON=python3; fi
export APPSEC_HOSTED_OPT_IN=no PYTHONPATH=.
unset GROQ_API_KEY OPENROUTER_API_KEY GEMINI_API_KEY GOOGLE_API_KEY DASHSCOPE_API_KEY ALIBABA_API_KEY APPSEC_HOSTED_LEDGER REVIEW_PUBLISH_PASSWORD
out=$(mktemp -d "$HOME/.penguin-experiments/release-candidate.XXXXXX")
echo "Release candidate results: $out"
# Only GET against local Ollama; does not start or pull any model.
"$PYTHON" benchmark/release_preflight.py --inspect-local-models | tee "$out/preflight.json"
# Run the entire existing offline suite at the current revision; no scan replay via Docker.
"$PYTHON" benchmark/run_acceptance.py --output-root "$out" 
echo "Release candidate results: $out"
