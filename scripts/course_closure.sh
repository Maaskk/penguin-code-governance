#!/usr/bin/env bash
# One course-alignment batch, intended for a trusted Linux VPS operator.
set -euo pipefail
cd "$(dirname "$0")/.."
PY="${PYTHON:-python3}"
if [[ $# -lt 1 ]]; then
    echo "Usage: bash scripts/course_closure.sh PUBLIC_OWASP_CHECKOUT [--baseline DIR] [--multi-provider] [--codeql EXECUTABLE]" >&2
    exit 2
fi
checkout="$1"; shift
baseline=""
hosted=0
codeql=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --baseline) baseline="$2"; shift 2 ;;
        --multi-provider) hosted=1; shift ;;
        --codeql) codeql="$2"; shift 2 ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done
umask 077
"$PY" -c 'import pydantic; assert pydantic.VERSION.startswith("2.")'
"$PY" -m unittest discover -s tests -p test_native_sast_tools.py -v
"$PY" -m unittest discover -s tests -p test_sast_feedback_baseline.py -v
"$PY" -m unittest discover -s tests -p test_course_sast.py -v
"$PY" -m unittest discover -s tests -p test_codeql_public_pilot.py -v
if [[ -z "$baseline" ]]; then
    capture="$(mktemp)"
    trap 'rm -f "$capture"' EXIT
    "$PY" -m benchmark.sast_feedback_baseline "$checkout" | tee "$capture"
    baseline="$(sed -n 's/^Evidence: //p' "$capture")"
    [[ -n "$baseline" && -f "$baseline/receipt.json" ]]
fi
status=0
echo "CHECK consolidated offline course workflow"
"$PY" -m benchmark.course_sast_acceptance "$checkout" --baseline "$baseline" || status=1
if [[ "$hosted" -eq 1 ]]; then
    echo "CHECK explicitly authorized four-provider workflow"
    "$PY" -m benchmark.course_sast_acceptance "$checkout" --baseline "$baseline" \
      --authorize-hosted --multi-provider --skip-parallel || status=1
fi
if [[ -n "$codeql" ]]; then
    echo "CHECK independent public CodeQL pilot"
    "$PY" -m benchmark.codeql_public_pilot "$checkout" --codeql "$codeql" \
      --authorize-public-scan || status=1
fi
exit "$status"
