#!/usr/bin/env bash
# On the trusted Docker host. A new, isolated state directory for every execution.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
: "${RC_PYTHON:?Set to an interpreter with the course requirements, FastAPI and httpx}"
: "${RC_PUBLIC_CHECKOUT:?Set to the existing pinned public Java checkout}"
: "${RC_PUBLIC_REPORT:?Set to the trusted public three-scanner report.json}"
root="$(mktemp -d "${RC_RUN_PARENT:-/tmp}/appsec-audit-rc.XXXXXXXX")"
mkdir "$root/database"
chown 65534:65534 "$root/database"
export AUDIT_DB="$root/database/audit.db" PYTHONPATH="deploy:app" RC_RUN="$root"
tag="appsec-audit-rc:$(git rev-parse --short=12 HEAD)"
docker build -q -f deploy/Dockerfile -t "$tag" . >"$root/image"
container="$(docker run -d --read-only --cap-drop ALL --security-opt no-new-privileges --memory 512m --cpus 1 \
  -e PENGUIN_AUTH=accounts -p 127.0.0.1::8080 -v "$root/database:/state" "$tag")"
finish() {
  if [[ "${RC_KEEP:-0}" != 1 ]]; then docker stop "$container" >/dev/null; docker rm "$container" >/dev/null; fi
}
trap finish EXIT
export RC_PORT="$(docker port "$container" 8080/tcp | cut -d: -f2)"
echo "Acceptance evidence directory $root"
echo "Isolated HTTP port $RC_PORT (container $container)"
"$RC_PYTHON" -m scripts.rc_audit_acceptance
