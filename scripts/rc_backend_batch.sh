#!/usr/bin/env bash
# One acceptance batch. No installs, external model requests or unrelated changes.
set -uo pipefail
umask 077
cd "$(dirname "$0")/.."
: "${RC_PYTHON:=python3}"
export APPSEC_HOSTED_OPT_IN=no
out="$(mktemp -d "${RC_RUN_PARENT:-${HOME}/.penguin-experiments}/rc-batch.XXXXXXXX")"
failed=0
run_step() {
  local name="$1"; shift
  echo "===== $name ====="
  if "$@" >"$out/$name.log" 2>&1; then
    echo "PASS $name"
    tail -n 5 "$out/$name.log"
    printf '%s PASS\n' "$name" >>"$out/status.txt"
  else
    echo "FAIL $name"
    tail -n 30 "$out/$name.log"
    printf '%s FAIL\n' "$name" >>"$out/status.txt"
    failed=1
  fi
}
git rev-parse HEAD >"$out/commit.txt"
run_step rc_tests "$RC_PYTHON" -m unittest discover -s tests -p 'test_rc_*.py' -v
for suite in test_operational_pipeline test_native_sast_tools test_course_sast test_course_evidence_report test_review test_product_dojo test_ci_status
do
  # Fail rather than claim an absent suite passed.
  if [[ -f "tests/$suite.py" ]]; then
    run_step "$suite" "$RC_PYTHON" -m unittest discover -s tests -p "$suite.py" -v
  else
    echo "$suite MISSING" >>"$out/status.txt"
    failed=1
  fi
done
if [[ "${RC_ECOSYSTEM:-0}" = 1 ]]; then
  prep=(--output "$out/ecosystem-preparation")
  if [[ "${RC_ECOSYSTEM_DOWNLOADS:-0}" = 1 ]]; then prep+=(--authorize-downloads); fi
  if [[ -n "${RC_OSV_CACHE:-}" ]]; then prep+=(--osv-cache "$RC_OSV_CACHE"); fi
  run_step ecosystem_prepare "$RC_PYTHON" -m app.ecosystem_prepare "${prep[@]}"
fi
if [[ -n "${RC_TRIVY_CACHE:-}" ]]; then
  args=(--output "$out/full-worker" --trivy-cache "$RC_TRIVY_CACHE")
  if [[ -n "${RC_BANDIT_IMAGE:-}" ]]; then args+=(--bandit-image "$RC_BANDIT_IMAGE"); fi
  if [[ "${RC_OTEL:-0}" = 1 ]]; then args+=(--otel); fi
  if [[ -f "$out/ecosystem-preparation/config.json" ]]; then args+=(--ecosystem-config "$out/ecosystem-preparation/config.json"); fi
  run_step full_worker "$RC_PYTHON" -m benchmark.rc_full_worker_acceptance "${args[@]}"
else
  echo "full_worker BLOCKED missing RC_TRIVY_CACHE" >>"$out/status.txt"
  failed=1
fi
echo "Evidence: $out"
cat "$out/status.txt"
exit "$failed"
