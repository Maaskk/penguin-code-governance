#!/usr/bin/env bash
# One consolidated VPS research batch. Explicit cleanup of the two identified TP paths.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
if [ "$#" -ne 3 ] || [ "$3" != "--cleanup-jannate" ]; then
    echo "Usage: bash scripts/vps_r1_live.sh user@host port --cleanup-jannate" >&2; exit 2
fi
target="$1"
port="$2"
if ! [[ "$target" =~ ^[A-Za-z0-9_.-]+(@[A-Za-z0-9_.-]+)?$ && "$target" != -* && "$port" =~ ^[0-9]{1,5}$ ]]; then
    echo "Invalid SSH target" >&2; exit 2
fi
if [ "$(git branch --show-current)" != integration/r1-platform ] || ! git diff --quiet || ! git diff --cached --quiet; then
    echo "Use clean integration/r1-platform" >&2; exit 1
fi
py="$PWD/.venv-integration/bin/python"
[ -x "$py" ] || py=python3
export PYTHONPATH="$PWD" APPSEC_HOSTED_OPT_IN=no
unset GROQ_API_KEY OPENROUTER_API_KEY GEMINI_API_KEY GOOGLE_API_KEY DASHSCOPE_API_KEY ALIBABA_API_KEY OPENAI_API_KEY ANTHROPIC_API_KEY APPSEC_HOSTED_LEDGER APPSEC_DOJO_TOKEN REVIEW_PUBLISH_PASSWORD
out=$(mktemp -d "$HOME/.penguin-experiments/vps-r1-live.XXXXXX")
worker="penguin-r1-isolated-$("$py" -c 'import secrets;print(secrets.token_hex(8))')"
sshcmd=(ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes -o ClearAllForwardings=yes -o ConnectTimeout=10 -p "$port" "$target")
echo "Results: $out"
for suite in test_vps_model_transport.py test_local_role_model.py test_adaptive_delegation.py; do
    "$py" -m unittest discover -s tests -p "$suite" -v 2>&1 | tee "$out/${suite%.py}.log"
done
# Only remove this run's worker, never the existing model or reports container.
cleanup_worker() {
    "${sshcmd[@]}" "if [ \"\$(docker inspect --format '{{index .Config.Labels \"appsec.r1.isolated\"}}' '$worker' 2>/dev/null)\" = yes ]; then docker rm -f '$worker' >/dev/null; fi" || {
        echo "Worker cleanup could not be verified: $worker" >&2; return 1;
    }
}
trap cleanup_worker EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
"${sshcmd[@]}" bash -s -- "$worker" <<'REMOTE' | tee "$out/setup.log"
set -euo pipefail
worker="$1"
command -v nsenter >/dev/null
command -v python3 >/dev/null
[ "$(id -u)" = 0 ]
echo "=== Exact Jannate cleanup ==="
python3 - <<'PY'
import json,os,subprocess
from pathlib import Path
paths=[Path("/opt/tp1-cloud-jannate"),Path("/root/TP4_Jannate")]
ids=subprocess.check_output(["docker","ps","-aq"],text=True).split()
mounts=[]
if ids:
    for c in json.loads(subprocess.check_output(["docker","inspect",*ids])):
        mounts.extend(Path(m["Source"]).resolve() for m in c.get("Mounts",[]) if m.get("Source"))
# Refuse any mount under, above, or at a target. No symlink or wildcard deletion.
live_mounts=[Path(x).resolve() for x in subprocess.check_output(["findmnt","-rn","-o","TARGET"],text=True).splitlines() if x.startswith("/") and x!="/"]
for path in paths:
    if path.is_symlink():
        raise SystemExit("Refusing symlink "+str(path))
    if not path.exists():
        print("Already absent:",path)
        continue
    if not path.is_dir() or path.resolve()!=path:
        raise SystemExit("Unexpected TP path "+str(path))
    if any(path==m or path in m.parents or m in path.parents for m in mounts+live_mounts):
        raise SystemExit("Mounted/shared TP path; refusing deletion: "+str(path))
    subprocess.run(["rm","-rf","--one-file-system","--",str(path)],check=True)
    if path.exists(): raise SystemExit("TP path remains "+str(path))
    print("Deleted:",path)
PY
echo "=== Existing services and capacity ==="
docker inspect -f '{{.State.Running}}' penguin-review-reports-1 | grep -qx true
docker inspect -f '{{.State.Running}}' penguin-model | grep -qx true
available=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)
[ "$available" -ge 2097152 ] || { echo "Insufficient free RAM for isolated model"; exit 2; }
docker exec penguin-model ollama list
image=$(docker inspect -f '{{.Image}}' penguin-model)
source=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/root/.ollama"}}{{.Source}}{{end}}{{end}}' penguin-model)
[ -n "$source" ] && [ -d "$source/models/manifests" ] && [ -d "$source/models/blobs" ]
# Existing weights read-only; isolated temporary server uses its own ephemeral home.
docker run -d --rm --name "$worker" --label appsec.r1.isolated=yes \
    --pull=never --network none --memory=1200m --cpus=1 --pids-limit=128 \
    --security-opt=no-new-privileges --cap-drop=ALL \
    --mount "type=bind,src=$source/models,dst=/models,readonly" \
    -e OLLAMA_MODELS=/models -e OLLAMA_HOST=127.0.0.1:11434 \
    -e OLLAMA_NUM_PARALLEL=1 -e OLLAMA_MAX_LOADED_MODELS=1 -e OLLAMA_NO_CLOUD=1 \
    "$image" serve
echo "=== Isolated worker ready check ==="
for i in $(seq 1 45); do
    if docker exec -e OLLAMA_HOST=127.0.0.1:11434 "$worker" ollama list >/dev/null 2>&1; then
        echo "Isolated model API ready"; exit 0
    fi
    sleep 1
done
echo "Worker startup failed" >&2
docker logs --tail 15 "$worker" >&2 || true
exit 2
REMOTE
checksum=$("$py" - "$target" "$port" "$worker" <<'PY'
import re,sys
from app.vps_model_transport import read_vps
d=read_vps(sys.argv[1],int(sys.argv[2]),sys.argv[3],"GET","/api/tags")
rows=[r for r in d["models"] if r.get("name")=="qwen2.5:0.5b"]
if len(rows)!=1: raise SystemExit("Expected installed Qwen model missing")
digest=rows[0]["digest"].removeprefix("sha256:")
if not re.fullmatch(r"[0-9a-f]{64}",digest) or not digest.startswith("a8b0c5157701"):
    raise SystemExit("Installed model does not match inventory")
print(digest)
PY
)
export APPSEC_LOCAL_MODEL_OPT_IN=yes APPSEC_LOCAL_MODEL_OFFLINE_CONFIRMED=yes
checkout="${PENGUIN_BENCHMARK_CHECKOUT:-$HOME/owasp-benchmark-java}"
state="${PENGUIN_EXPERIMENT_STATE:-$HOME/.penguin-experiments/groq-v2.MeCrhH}"
cmd=("$py" benchmark/replay_adaptive_delegation.py "$checkout" "$state/sql-role-report.json" "$out/model.sqlite"
     --local-model qwen2.5:0.5b --model-digest "$checksum" --vps-target "$target" --vps-port "$port" --vps-worker "$worker")
"${cmd[@]}" --output "$out/model.json" | tee "$out/model-result.json"
"${cmd[@]}" | tee "$out/model-resume.json"
"$py" - "$out" "$checksum" <<'PY'
import json,sys
from pathlib import Path
p=Path(sys.argv[1])
a,b=(json.loads((p/n).read_text()) for n in ("model-result.json","model-resume.json"))
if not (a["status"]==b["status"]=="review_ready" and a["review_required"] is True and
        b["local_model_invocations_this_invocation"]==[] and b["executed_tools_this_invocation"]==[]):
    raise SystemExit("Recovery verification failed")
r=a["review"]
d={"schema":"appsec.vps-r1-live.v1","model":"qwen2.5:0.5b","model_digest":sys.argv[2],
   "model_decisions":r["model_invocations"],"tool_executions":r["tool_executions"],
   "tokens":r["local_model_tokens"],"citations":len(r["citation_ids"]),
   "two_role_decisions_observed":r["model_invocations"]==2,"review_required":True,
   "resume_no_new_work":True,"hosted_requests":0,"production_approved":False}
(p/"summary.json").write_text(json.dumps(d,indent=2)+"\n")
print(json.dumps(d,indent=2))
PY
cleanup_worker
trap - EXIT
"${sshcmd[@]}" 'docker stats --no-stream penguin-model penguin-review-reports-1; free -h; curl --noproxy "*" -sS --max-time 5 -o /dev/null -w "Dashboard HTTP %{http_code}\n" http://127.0.0.1:18793/' | tee "$out/postflight.log"
echo "Summary: $out/summary.json"
