#!/usr/bin/env bash
set -eu
# Run from disposable workspace with base/ and head/. Download public DB only; scan offline.
IMAGE=aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
mkdir -p input
cache="${TRIVY_CACHE_DIR:-$RUNNER_TEMP/trivy-db}"
mkdir -p "$cache"
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then docker pull "$IMAGE"; fi
has_db=false
if docker run --rm -v "$cache:/cache" "$IMAGE" --cache-dir /cache fs --download-db-only; then
  has_db=true
fi
capture() {
  local dest="$1" code=0
  shift
  "$@" > "$dest" || code=$?
  printf '%s\n' "$code" > "${dest%.*}.exitcode"
}
for side in base head; do
  runner=(docker run --rm --network none --cpus=2 --memory=2g --cap-drop ALL
    -v "$cache:/cache" -v "$PWD/$side:/src:ro" "$IMAGE" --cache-dir /cache fs
    --disable-telemetry --offline-scan --skip-db-update --skip-java-db-update
    --skip-check-update --ignorefile /dev/null --skip-dirs /src/.git)
  if "$has_db"; then
    capture "input/$side-trivy.native.json" "${runner[@]}" --scanners vuln --format json /src
    if [[ "$(cat "input/$side-trivy.native.exitcode")" == 0 ]]; then
      capture "input/$side-trivy.sarif" docker run --rm --network none --cpus=1 --memory=1g --cap-drop ALL \
        -v "$PWD/input:/input:ro" "$IMAGE" convert --format sarif "/input/$side-trivy.native.json"
    fi
  fi
  capture "input/$side-trivy-iac.sarif" "${runner[@]}" --scanners misconfig --format sarif /src
  if [[ "$side" == head ]]; then
    capture input/dependencies.cdx.json "${runner[@]}" --format cyclonedx /src
  fi
done
