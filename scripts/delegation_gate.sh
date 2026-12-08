#!/usr/bin/env bash
# Focused last-mile engine gate. No network unless --hosted and explicit consent.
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
state="${PENGUIN_EXPERIMENT_STATE:-$HOME/.penguin-experiments/groq-v2.MeCrhH}"
checkout="${PENGUIN_BENCHMARK_CHECKOUT:-$HOME/owasp-benchmark-java}"
baseline="$state/sql-role-report.json"
if [ "$#" -gt 1 ] || { [ "$#" -eq 1 ] && [ "$1" != "--hosted" ]; }; then
  echo "Usage: bash scripts/delegation_gate.sh [--hosted]" >&2
  exit 2
fi
# Isolate real credentials from tests even if the operator has loaded them.
for suite in test_delegation_provider.py test_delegation_receipt_schema.py test_task_delegation.py; do
  env -u GROQ_API_KEY -u APPSEC_HOSTED_LEDGER APPSEC_HOSTED_OPT_IN=no PYTHONPATH=. \
    "$PYTHON" -m unittest discover -s tests -p "$suite" -v
done
if [ "$#" -eq 0 ]; then
  echo "Focused offline delegation gate passed. No hosted request."
  exit 0
fi
if [ "${APPSEC_GROQ_FREE_CONFIRMED:-}" != yes ] || [ "${APPSEC_PUBLIC_BENCHMARK_CONSENT:-}" != yes ] || [ "${APPSEC_HOSTED_OPT_IN:-}" != yes ] || [ -z "${GROQ_API_KEY:-}" ]; then
  echo "Explicit free-tier confirmation, public benchmark consent, hosted opt-in and key required." >&2
  exit 2
fi
[ -f "$baseline" ] && [ -d "$checkout" ]
out=$(mktemp -d "$state/delegation-live.XXXXXX")
echo "Experiment directory: $out"
export APPSEC_FREE_MODEL="qwen/qwen3.8-27b"
export APPSEC_HOSTED_MAX_REQUESTS=1
export APPSEC_HOSTED_LEDGER="$out/ledger.sqlite"
export PYTHONPATH=.
"$PYTHON" benchmark/replay_task_delegation.py "$checkout" "$baseline" "$out/agent.sqlite" \
  --goal evidence_gap --mode hosted --output "$out/result.json"
# Export is read-only and verifies a completed ledger, accepted response and exact source evidence.
APPSEC_HOSTED_OPT_IN=no "$PYTHON" -m app.delegation_receipt "$checkout" "$baseline" "$out/agent.sqlite" \
  --ledger "$out/ledger.sqlite" --output "$out/receipt.json"
echo "Verified hosted receipt: $out/receipt.json"
echo "No retries or fallback. Keep this ledger even if validation fails."
