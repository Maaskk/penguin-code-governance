#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
if [ "$(git branch --show-current)" != "integration/r1-platform" ] || ! git diff --quiet || ! git diff --cached --quiet; then
  echo "Use a clean tracked integration/r1-platform checkout" >&2; exit 1
fi
if [ "$#" -gt 1 ] || { [ "$#" -eq 1 ] && [ "$1" != "--scan" ]; }; then
  echo "Usage: bash scripts/confirmation_gate.sh [--scan]" >&2; exit 2
fi
PYTHON=.venv-integration/bin/python
if [ ! -x "$PYTHON" ]; then PYTHON=python3; fi
export PYTHONPATH=. APPSEC_HOSTED_OPT_IN=no
unset GROQ_API_KEY OPENROUTER_API_KEY GEMINI_API_KEY GOOGLE_API_KEY DASHSCOPE_API_KEY ALIBABA_API_KEY APPSEC_HOSTED_LEDGER APPSEC_DOJO_TOKEN REVIEW_PUBLISH_PASSWORD
out=$(mktemp -d "$HOME/.penguin-experiments/confirmation-gate.XXXXXX")
echo "Results: $out"
for suite in test_sql_review_confirmation.py test_sql_review_ranking.py test_defectdojo_adapter.py test_defectdojo_reconcile.py; do
  "$PYTHON" -m unittest discover -s tests -p "$suite" -v 2>&1 | tee "$out/${suite%.py}.log"
done
if [ "$#" -eq 1 ]; then
  "$PYTHON" benchmark/evaluate_sqli_disjoint.py "${PENGUIN_BENCHMARK_CHECKOUT:-$HOME/owasp-benchmark-java}" "$out/confirmation" --confirmation --scan
else
  echo "Tests only; prospective scanner run not requested."
fi
echo "Results: $out"
