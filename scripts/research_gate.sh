#!/usr/bin/env bash
# Consolidated research gate. No hosted calls, scanner reruns or deployment.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
if [ "$(git branch --show-current)" != "integration/r1-platform" ]; then
  echo "Use integration/r1-platform" >&2; exit 1
fi
if ! git diff --quiet || ! git diff --cached --quiet; then
  echo "Tracked local changes; preserve them first." >&2; exit 1
fi
PYTHON=.venv-integration/bin/python
if [ ! -x "$PYTHON" ]; then PYTHON=python3; fi
export APPSEC_HOSTED_OPT_IN=no PYTHONPATH=.
unset GROQ_API_KEY GEMINI_API_KEY GOOGLE_API_KEY OPENROUTER_API_KEY DASHSCOPE_API_KEY ALIBABA_API_KEY APPSEC_HOSTED_LEDGER REVIEW_PUBLISH_PASSWORD APPSEC_DOJO_TOKEN
state="${PENGUIN_EXPERIMENT_STATE:-$HOME/.penguin-experiments/groq-v2.MeCrhH}"
acceptance="${PENGUIN_ACCEPTANCE_DIR:-$HOME/.penguin-experiments/acceptance-es5mizj1}"
checkout="${PENGUIN_BENCHMARK_CHECKOUT:-$HOME/owasp-benchmark-java}"
out=$(mktemp -d "$HOME/.penguin-experiments/research-gate.XXXXXX")
echo "Research output: $out"
for suite in test_sql_review_ranking.py test_local_role_model.py test_adaptive_delegation.py; do
  "$PYTHON" -m unittest discover -s tests -p "$suite" -v 2>&1 | tee "$out/${suite%.py}.log"
done
"$PYTHON" benchmark/evaluate_review_ranking.py "$checkout" "$acceptance/disjoint-sql" --output "$out/ranking.json"
"$PYTHON" benchmark/replay_adaptive_delegation.py "$checkout" "$state/sql-role-report.json" "$out/control.sqlite" --output "$out/control.json"
if [ "$#" -eq 0 ]; then
  echo "Offline gate complete. Local model not requested."
elif [ "$#" -eq 1 ] && [ "$1" = "--local-model" ]; then
  : "${PENGUIN_LOCAL_MODEL:?Existing local model name required}"
  : "${PENGUIN_LOCAL_MODEL_DIGEST:?Existing installed model digest required}"
  if [ "${APPSEC_LOCAL_MODEL_OPT_IN:-}" != yes ] || [ "${APPSEC_LOCAL_MODEL_OFFLINE_CONFIRMED:-}" != yes ]; then
    echo "Explicit local-only model consent and offline service confirmation required." >&2; exit 2
  fi
  "$PYTHON" benchmark/replay_adaptive_delegation.py "$checkout" "$state/sql-role-report.json" "$out/model.sqlite" \
    --local-model "$PENGUIN_LOCAL_MODEL" --model-digest "$PENGUIN_LOCAL_MODEL_DIGEST" --output "$out/model.json"
  "$PYTHON" benchmark/replay_adaptive_delegation.py "$checkout" "$state/sql-role-report.json" "$out/model.sqlite" \
    --local-model "$PENGUIN_LOCAL_MODEL" --model-digest "$PENGUIN_LOCAL_MODEL_DIGEST" | tee "$out/model-resume.json"
else
  echo "Usage: bash scripts/research_gate.sh [--local-model]" >&2; exit 2
fi
echo "Research reports: $out"
