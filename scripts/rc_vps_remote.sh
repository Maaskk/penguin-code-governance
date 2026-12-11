#!/usr/bin/env bash
# Streamed by rc_vps_smoke.sh over strict SSH. This script uses one local Docker
# socket and only the generated acceptance directory.
set -euo pipefail
umask 077
phase=arguments
root=
snapshotted=no
finished=no
on_exit() {
    rc=$?
    trap - EXIT
    if [[ "$finished" == yes ]]; then
        exit "$rc"
    fi
    snapshot_status=unavailable
    if [[ "$snapshotted" == yes ]]; then
        if snapshot > "$root/after.txt" && cmp -s "$root/before.txt" "$root/after.txt"; then
            snapshot_status=unchanged
        else
            snapshot_status=changed_or_unreadable
        fi
    fi
    printf -v receipt '{"schema":"appsec.rc-vps-failure.v1","status":"incomplete","phase":"%s","exit_code":%d,"service_snapshot":"%s"}' "$phase" "$rc" "$snapshot_status"
    if [[ -n "$root" ]]; then
        (set -o noclobber; printf '%s\n' "$receipt" > "$root/failure.json") || :
    fi
    printf '%s\n' "$receipt"
    if [[ "$rc" == 0 ]]; then rc=2; fi
    exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mode="${1:-}"
case "$mode:$#" in
    preflight:1|run:4) ;;
    *) exit 2 ;;
esac
[[ "$(id -u)" == 0 ]] || exit 2
if [[ "$mode" == run ]]; then
    phase=remote_directory
    directory="$2"; revision="$3"; expected="$4"
    [[ "$directory" =~ ^/var/tmp/appsec-rc-vps\.[A-Za-z0-9]{8}$ && "$revision" =~ ^[a-f0-9]{40}$ && "$expected" =~ ^[a-f0-9]{64}$ ]] || exit 2
    [[ -d "$directory" && ! -L "$directory" && "$(realpath -- "$directory")" == "$directory" ]] || exit 2
    [[ "$(stat -c '%a:%u' "$directory")" == 700:0 ]] || exit 2
    root="$directory"
    exec 2> "$root/runner.log"
    cd "$root"
fi

phase=dependencies
for exe in bash git tar stat sha256sum timeout docker awk df grep cmp curl python3; do
    command -v "$exe" >/dev/null
done
python3 -I -B -c 'import ensurepip, sys, venv; assert sys.version_info >= (3, 10)'
phase=docker_socket
context=$(timeout 15 docker context show)
[[ "$context" =~ ^[A-Za-z0-9_.-]{1,100}$ ]] || exit 2
endpoint=$(timeout 15 docker context inspect "$context" --format '{{.Endpoints.docker.Host}}')
[[ "$endpoint" == unix:///* && -S "${endpoint#unix://}" ]] || exit 2
[[ -z "${DOCKER_HOST:-}" || "$DOCKER_HOST" == "$endpoint" ]] || exit 2
unset DOCKER_HOST DOCKER_CONTEXT
docker_cmd=(timeout 15 docker --host "$endpoint")

phase=capacity
[[ "$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)" -ge 2097152 ]] || exit 2
[[ "$(df -Pk "${root:-/var/tmp}" | awk 'NR==2 {print $4}')" -ge 5242880 ]] || exit 2
docker_root=$("${docker_cmd[@]}" info --format '{{.DockerRootDir}}')
[[ "$docker_root" == /* && -d "$docker_root" ]] || exit 2
[[ "$(df -Pk "$docker_root" | awk 'NR==2 {print $4}')" -ge 5242880 ]] || exit 2
if [[ "$mode" == preflight ]]; then
    finished=yes
    exit 0
fi

phase=archive_integrity
[[ -f source.tar && ! -L source.tar && "$(stat -c '%a:%u:%h' source.tar)" == '600:0:1' ]] || exit 2
[[ "$(sha256sum source.tar)" == "$expected  source.tar" ]] || exit 2
[[ "$(git get-tar-commit-id < source.tar)" == "$revision" ]] || exit 2

snapshot() {
    "${docker_cmd[@]}" inspect --type container --format '{{.Id}} {{.Image}} {{.State.Running}} {{.State.StartedAt}} {{.RestartCount}}' penguin-review-reports-1 || return
    local containers
    containers=$("${docker_cmd[@]}" ps -a --filter 'name=^/penguin-model$' --format '{{.Names}}') || return
    if [[ "$containers" == penguin-model ]]; then
        "${docker_cmd[@]}" inspect --type container --format '{{.Id}} {{.Image}} {{.State.Running}} {{.State.StartedAt}} {{.RestartCount}}' penguin-model || return
    else
        echo 'model_absent'
    fi
    curl --noproxy '*' -sS --max-time 5 -o /dev/null -w 'HTTP %{http_code}\n' http://127.0.0.1:18793/
}

phase=before_snapshot
snapshot > before.txt
grep -Eq '^[a-f0-9]{64} sha256:[a-f0-9]{64} true ' before.txt
grep -Eq '^HTTP (200|401|403)$' before.txt
snapshotted=yes

phase=extract_archive
mkdir -m 700 source
tar -xf source.tar -C source --no-same-owner --no-same-permissions
phase=create_venv
python3 -I -B -m venv "$root/venv" > "$root/venv.log" 2>&1
py="$root/venv/bin/python"
cd source
export APPSEC_HOSTED_OPT_IN=no
phase=install_dependencies
timeout 360 "$py" -m pip --isolated install --index-url https://pypi.org/simple \
    -r requirements-course.txt -r requirements-intelligence.txt \
    -r requirements-telemetry.txt fastapi==0.115.12 httpx==0.28.1 uvicorn==0.34.3 \
    > "$root/install.log" 2>&1

phase=deployment_smoke
[[ -S "${endpoint#unix://}" ]] || exit 2
"${docker_cmd[@]}" info --format '{{.DockerRootDir}}' | grep -Fxq -- "$docker_root"
[[ "$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)" -ge 2097152 ]] || exit 2
[[ "$(df -Pk "$root" | awk 'NR==2 {print $4}')" -ge 5242880 ]] || exit 2
[[ "$(df -Pk "$docker_root" | awk 'NR==2 {print $4}')" -ge 5242880 ]] || exit 2
"$py" -m benchmark.rc_deployment_smoke --revision "$revision" --docker-endpoint "$endpoint" \
    --output "$root/deployment" > "$root/smoke.log" 2>&1

phase=after_snapshot
snapshot > "$root/after.txt"
cmp -s "$root/before.txt" "$root/after.txt"
phase=final_receipt
"$py" -I -B - "$revision" "$expected" "$root" <<'PY'
import hashlib, json, re, sys
from pathlib import Path

revision, archive, root = sys.argv[1:]
folder = Path(root)
with (folder / "deployment/receipt.json").open("rb") as source:
    raw = source.read(65537)
assert len(raw) <= 65536
receipt = json.loads(raw)
assert receipt["status"] == "verified_container_restart" and receipt["release_revision"] == revision
checks = ("container_replaced", "state_persisted", "repository_isolation",
          "human_review_persisted", "idempotence", "backup_restore", "worker_process_restarted",
          "nonroot_runtime_modes_verified")
assert all(receipt[key] is True for key in checks)
assert all(receipt[key] == 0 for key in ("new_scans", "model_requests", "automatic_decisions"))
assert re.fullmatch(r"sha256:[0-9a-f]{64}", receipt["image_id"])
assert receipt["production_approved"] is False
result = {
    "schema": "appsec.rc-vps-smoke.v2", "status": "verified_isolated_vps_restart",
    "revision": revision, "source_archive_sha256": archive,
    "deployment_receipt_sha256": hashlib.sha256(raw).hexdigest(),
    "image_id": receipt["image_id"], **{key: True for key in checks},
    "existing_service_snapshot_unchanged": True, "new_scans": 0, "model_requests": 0,
    "production_approved": False,
    "limitations": ["synthetic_admitted_input", "same_image_restore", "no_production_cutover",
                    "no_live_ci_publication", "build_inputs_not_fully_reproducible"],
}
with (folder / "receipt.json").open("x") as output:
    json.dump(result, output, indent=2)
print(json.dumps(result, indent=2))
PY
finished=yes
