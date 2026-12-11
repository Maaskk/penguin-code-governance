#!/usr/bin/env bash
# One explicitly authorized build on the team VPS. The working directory and
# private logs are retained for diagnosis. Never rerun automatically.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."

phase=arguments
local_dir=
finished=no
on_exit() {
    rc=$?
    trap - EXIT
    if [[ -n "$local_dir" ]]; then
        rm -f -- "$local_dir/source.tar" "$local_dir/remote.out" "$local_dir/private.err" || :
        rmdir -- "$local_dir" || :
    fi
    if [[ "$finished" != yes ]]; then
        printf '{"schema":"appsec.rc-vps-launch.v1","status":"incomplete","phase":"%s","exit_code":%d}\n' "$phase" "$rc" >&2
    fi
    exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
if [[ $# != 4 || "$4" != --authorize-isolated-build ]]; then
    echo "Usage: bash scripts/rc_vps_smoke.sh user@host port FULL_REVISION --authorize-isolated-build" >&2
    exit 2
fi
target="$1"; port="$2"; revision="$3"
[[ "$target" =~ ^[A-Za-z0-9_.-]+(@[A-Za-z0-9_.-]+)?$ && "$target" != -* ]] || exit 2
[[ "$port" =~ ^[0-9]{1,5}$ && "$((10#$port))" -ge 1 && "$((10#$port))" -le 65535 ]] || exit 2
[[ "$revision" =~ ^[a-f0-9]{40}$ ]] || exit 2

phase=local_revision
[[ "$(git rev-parse HEAD)" == "$revision" ]] || exit 2
git diff --quiet
git diff --cached --quiet
local_dir=$(mktemp -d)
runner=scripts/rc_vps_remote.sh
sshcmd=(ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes -o ClearAllForwardings=yes -o ConnectTimeout=10 -p "$port" "$target")

report_failure() {
    python3 -I -B - "$local_dir/remote.out" <<'PYFAIL' || :
import json, sys
from pathlib import Path

phases = {"arguments", "remote_directory", "dependencies", "docker_socket", "capacity",
          "archive_integrity", "before_snapshot", "extract_archive", "create_venv",
          "install_dependencies", "deployment_smoke", "after_snapshot", "final_receipt"}
try:
    with Path(sys.argv[1]).open("rb") as source:
        data = json.loads(source.read(4097))
    if (data.get("schema") == "appsec.rc-vps-failure.v1" and data.get("status") == "incomplete"
            and data.get("phase") in phases and type(data.get("exit_code")) is int
            and 0 < data["exit_code"] <= 255
            and data.get("service_snapshot") in {"unavailable", "unchanged", "changed_or_unreadable"}):
        print(json.dumps({key: data[key] for key in
                          ("schema", "status", "phase", "exit_code", "service_snapshot")}))
except (AttributeError, OSError, TypeError, ValueError):
    pass
PYFAIL
}

phase=remote_preflight
# Keep SSH stderr private. Only known receipt fields may leave the launcher.
"${sshcmd[@]}" bash -s -- preflight < "$runner" > "$local_dir/remote.out" 2> "$local_dir/private.err" || {
    rc=$?
    report_failure
    exit "$rc"
}

phase=local_archive
git --no-replace-objects archive --format=tar "$revision" > "$local_dir/source.tar"
[[ "$(git get-tar-commit-id < "$local_dir/source.tar")" == "$revision" ]] || exit 2
digest=$(python3 - "$local_dir/source.tar" <<'PY'
import hashlib, sys
with open(sys.argv[1], "rb") as archive:
    digest = hashlib.sha256()
    for block in iter(lambda: archive.read(1048576), b""):
        digest.update(block)
print(digest.hexdigest())
PY
)

phase=remote_allocation
remote=$("${sshcmd[@]}" 'set -eu; umask 077; test "$(id -u)" = 0; mktemp -d /var/tmp/appsec-rc-vps.XXXXXXXX' 2> "$local_dir/private.err")
[[ "$remote" =~ ^/var/tmp/appsec-rc-vps\.[A-Za-z0-9]{8}$ ]] || exit 2
printf 'Private VPS acceptance directory %s\n' "$remote" >&2

phase=archive_transfer
"${sshcmd[@]}" "umask 077; set -o noclobber; cat > '$remote/source.tar'" < "$local_dir/source.tar" 2> "$local_dir/private.err"

phase=remote_execution
"${sshcmd[@]}" bash -s -- run "$remote" "$revision" "$digest" < "$runner" > "$local_dir/remote.out" 2> "$local_dir/private.err" || {
    rc=$?
    report_failure
    exit "$rc"
}
phase=receipt_verification
python3 -I -B - "$local_dir/remote.out" "$revision" "$digest" <<'PY'
import json, re, sys
from pathlib import Path

path, revision, digest = sys.argv[1:]
with Path(path).open("rb") as source:
    raw = source.read(65537)
if len(raw) > 65536:
    raise SystemExit("Remote receipt exceeds budget")
try:
    receipt = json.loads(raw)
    valid = (
        receipt["schema"] == "appsec.rc-vps-smoke.v2"
        and receipt["status"] == "verified_isolated_vps_restart"
        and receipt["revision"] == revision
        and receipt["source_archive_sha256"] == digest
        and re.fullmatch(r"sha256:[0-9a-f]{64}", receipt["image_id"])
        and receipt["backup_restore"] is True
        and receipt["existing_service_snapshot_unchanged"] is True
        and receipt["production_approved"] is False
    )
except (ValueError, KeyError, TypeError):
    valid = False
if not valid:
    raise SystemExit("Remote success receipt missing or invalid")
print(json.dumps(receipt, indent=2))
PY
finished=yes
