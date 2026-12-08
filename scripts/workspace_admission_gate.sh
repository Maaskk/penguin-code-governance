#!/usr/bin/env bash
# Validate new API integration against the already-recorded real receipts.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
if [ "$(git branch --show-current)" != "integration/r1-platform" ]; then
  echo "Use integration/r1-platform" >&2
  exit 1
fi
if ! git diff --quiet || ! git diff --cached --quiet; then
  echo "Tracked local changes found; preserve them before validation." >&2
  exit 1
fi
PYTHON=.venv-integration/bin/python
if [ ! -x "$PYTHON" ]; then PYTHON=python3; fi
acceptance="${PENGUIN_ACCEPTANCE_DIR:-$HOME/.penguin-experiments/acceptance-es5mizj1}"
hosted="${PENGUIN_DELEGATION_DIR:-$HOME/.penguin-experiments/groq-v2.MeCrhH/delegation-live.iABP62}"
for path in "$acceptance/delegate_coverage_gap-receipt.json" "$acceptance/delegate_argument_shape-receipt.json" "$hosted/receipt.json"; do
  if [ ! -f "$path" ]; then echo "Missing saved receipt: $path" >&2; exit 2; fi
done
unset GROQ_API_KEY OPENROUTER_API_KEY GEMINI_API_KEY GOOGLE_API_KEY DASHSCOPE_API_KEY ALIBABA_API_KEY APPSEC_HOSTED_LEDGER REVIEW_PUBLISH_PASSWORD APPSEC_DOJO_TOKEN
export APPSEC_HOSTED_OPT_IN=no PYTHONPATH=.
out=$(mktemp -d "$HOME/.penguin-experiments/workspace-admission.XXXXXX")
echo "Acceptance directory: $out"
for suite in test_delegation_receipt_schema.py test_delegation_admission.py test_hosted_ingestion.py test_workspace_api.py test_integration_api.py; do
  "$PYTHON" -m unittest discover -s tests -p "$suite" -v 2>&1 | tee "$out/${suite%.py}.log"
done
"$PYTHON" benchmark/replay_delegation_admission.py \
  "$acceptance/delegate_coverage_gap-receipt.json" \
  "$acceptance/delegate_argument_shape-receipt.json" \
  "$hosted/receipt.json" --output "$out/summary.json"
echo "Summary: $out/summary.json"
