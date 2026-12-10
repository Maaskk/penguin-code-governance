#!/usr/bin/env bash
# C03 isolated VPS acceptance. Explicitly authorizes one image build and
# isolated dependency installation, not production replacement or PR export.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
if [[ $# != 4 || "$4" != --authorize-isolated-build ]]; then
    echo "Usage: bash scripts/rc_vps_smoke.sh user@host port FULL_REVISION --authorize-isolated-build" >&2
    exit 2
fi
target="$1"; port="$2"; revision="$3"
[[ "$target" =~ ^[A-Za-z0-9_.-]+(@[A-Za-z0-9_.-]+)?$ && "$target" != -* ]]
[[ "$port" =~ ^[0-9]{1,5}$ && "$((10#$port))" -ge 1 && "$((10#$port))" -le 65535 ]]
[[ "$revision" =~ ^[a-f0-9]{40}$ ]]
[[ "$(git rev-parse HEAD)" == "$revision" ]]
git diff --quiet && git diff --cached --quiet
# The archive contains only committed engine files, not jobs, credentials,
# private workspace databases, working-tree overrides or untracked files.
local_dir=$(mktemp -d)
trap 'rm -f "$local_dir/source.tar"; rmdir "$local_dir"' EXIT
git archive --format=tar "$revision" > "$local_dir/source.tar"
[[ "$(git get-tar-commit-id < "$local_dir/source.tar")" == "$revision" ]]
digest=$(python3 - "$local_dir/source.tar" <<'PY'
import hashlib,sys
with open(sys.argv[1],"rb") as f:
    h=hashlib.sha256()
    for chunk in iter(lambda:f.read(1048576),b""):
        h.update(chunk)
print(h.hexdigest())
PY
)
sshcmd=(ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes -o ClearAllForwardings=yes -o ConnectTimeout=10 -p "$port" "$target")
remote=$("${sshcmd[@]}" 'set -eu; umask 077; test "$(id -u)" = 0; d=$(mktemp -d /var/tmp/appsec-rc-vps.XXXXXXXX); cat > "$d/source.tar"; printf "%s\n" "$d"' < "$local_dir/source.tar")
[[ "$remote" =~ ^/var/tmp/appsec-rc-vps\.[A-Za-z0-9]{8}$ ]]
echo "Private VPS acceptance directory: $remote"
"${sshcmd[@]}" bash -s -- "$remote" "$revision" "$digest" <<'REMOTE'
set -euo pipefail
umask 077
root="$1"; revision="$2"; expected="$3"
[[ "$root" =~ ^/var/tmp/appsec-rc-vps\.[A-Za-z0-9]{8}$ && "$revision" =~ ^[a-f0-9]{40}$ && "$expected" =~ ^[a-f0-9]{64}$ ]]
[[ "$(id -u)" == 0 && -d "$root" && ! -L "$root" ]]
[[ "$(stat -c '%a:%u' "$root")" == 700:0 ]]
cd "$root"
[[ "$(sha256sum source.tar | cut -d' ' -f1)" == "$expected" ]]
[[ "$(git get-tar-commit-id < source.tar)" == "$revision" ]]
# Refuse a nonlocal Docker context before resource checks/build.
context=$(docker context show)
endpoint=$(docker context inspect "$context" --format '{{.Endpoints.docker.Host}}')
[[ "$endpoint" == unix:///* && -S "${endpoint#unix://}" ]]
[[ -z "${DOCKER_HOST:-}" || "$DOCKER_HOST" == "$endpoint" ]]
unset DOCKER_HOST DOCKER_CONTEXT
[[ "$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)" -ge 2097152 ]]
[[ "$(df -Pk "$root" | awk 'NR==2 {print $4}')" -ge 5242880 ]]
[[ "$(df -Pk "$(docker info --format '{{.DockerRootDir}}')" | awk 'NR==2 {print $4}')" -ge 5242880 ]]
python3 -c 'import sys; assert sys.version_info >= (3,10)'
# Only record stable identity/running state of the existing project services.
snapshot() {
    docker inspect --format '{{.Id}} {{.Image}} {{.State.Running}} {{.State.StartedAt}} {{.RestartCount}}' penguin-review-reports-1
    if docker inspect --type container penguin-model >/dev/null 2>&1; then
        docker inspect --format '{{.Id}} {{.Image}} {{.State.Running}} {{.State.StartedAt}} {{.RestartCount}}' penguin-model
    else
        echo 'model_absent'
    fi
    curl --noproxy '*' -sS --max-time 5 -o /dev/null -w 'HTTP %{http_code}\n' http://127.0.0.1:18793/
}
snapshot > before.txt
head -n 1 before.txt | grep -Eq ' true '
grep -Eq '^HTTP (200|401|403)$' before.txt
postflight() {
    rc=$?
    trap - EXIT
    if ! snapshot > "$root/after.txt" || ! cmp -s "$root/before.txt" "$root/after.txt"; then
        echo 'Existing service identity/health changed; manual inspection required' >&2
        exit 2
    fi
    exit "$rc"
}
trap postflight EXIT
mkdir -m 700 source
tar -xf source.tar -C source --no-same-owner --no-same-permissions
python3 -m venv "$root/venv"
py="$root/venv/bin/python"
cd source
export APPSEC_HOSTED_OPT_IN=no
"$py" -m pip --isolated install --index-url https://pypi.org/simple \
    -r requirements-course.txt -r requirements-intelligence.txt \
    -r requirements-telemetry.txt fastapi==0.115.12 httpx==0.28.1 uvicorn==0.34.3 \
    > "$root/install.log" 2>&1
if "$py" -m benchmark.rc_deployment_smoke --revision "$revision" --output "$root/deployment" \
    > "$root/smoke.log" 2>&1; then
    :
else
    rc=$?
    echo "Isolated startup failed; private logs retained in $root" >&2
    # Only print the bounded structured classifier, not raw application logs.
    "$py" - "$root/deployment" <<'PYDIAG'
import json,sys
from pathlib import Path
for p in sorted(Path(sys.argv[1]).glob("startup-*.json"))[:2]:
    if p.is_file() and not p.is_symlink() and p.stat().st_size <= 8192:
        print(json.dumps(json.loads(p.read_text()),indent=2))
PYDIAG
    exit "$rc"
fi
cd "$root"
snapshot > after.txt
cmp -s before.txt after.txt
"$py" - "$revision" "$expected" "$root" <<'PY'
import hashlib,json,sys
from pathlib import Path
revision,archive,root=sys.argv[1:]
p=Path(root)
raw=(p/"deployment/receipt.json").read_bytes()
r=json.loads(raw)
assert r["status"]=="verified_container_restart" and r["release_revision"]==revision
assert all(r[k] is True for k in ("container_replaced","state_persisted","repository_isolation","human_review_persisted","idempotence"))
assert all(r[k]==0 for k in ("new_scans","model_requests","automatic_decisions"))
assert r["production_approved"] is False and (p/"before.txt").read_bytes()==(p/"after.txt").read_bytes()
result={"schema":"appsec.rc-vps-smoke.v1","status":"verified_isolated_vps_restart","revision":revision,
        "source_archive_sha256":archive,"deployment_receipt_sha256":hashlib.sha256(raw).hexdigest(),
        "image_id":r["image_id"],"container_replaced":True,"state_persisted":True,
        "repository_isolation":True,"human_review_persisted":True,"idempotence":True,
        "existing_service_snapshot_unchanged":True,"new_scans":0,"model_requests":0,
        "production_approved":False,"limitations":["synthetic_admitted_input","no_production_cutover",
        "not_live_ci_publication","local_operator_receipt_not_attestation","build_inputs_not_fully_reproducible"]}
with (p/"receipt.json").open("x") as f:
    json.dump(result,f,indent=2)
print(json.dumps(result,indent=2))
PY
REMOTE
