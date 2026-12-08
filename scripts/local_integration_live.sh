#!/usr/bin/env bash
# Opt-in local provisioning and actual integration smoke checks, no hosted calls.
set -u -o pipefail
umask 077
cd "$(dirname "$0")/.." || exit 1
if [ "$#" -ne 1 ] || { [ "$1" != "--provision-local" ] && [ "$1" != "--model-only" ]; }; then
  echo "Usage: bash scripts/local_integration_live.sh --provision-local|--model-only"
  echo "Downloads public artifacts for the selected checks if absent; no paid inference."
  exit 2
fi
if [ "$(git branch --show-current)" != "integration/r1-platform" ] || ! git diff --quiet || ! git diff --cached --quiet; then
  echo "Use a clean tracked integration/r1-platform checkout" >&2; exit 1
fi
PYTHON="$PWD/.venv-integration/bin/python"
if [ ! -x "$PYTHON" ]; then PYTHON=python3; fi
export PYTHONPATH="$PWD" APPSEC_HOSTED_OPT_IN=no
unset GROQ_API_KEY OPENROUTER_API_KEY GEMINI_API_KEY GOOGLE_API_KEY DASHSCOPE_API_KEY ALIBABA_API_KEY OPENAI_API_KEY ANTHROPIC_API_KEY APPSEC_HOSTED_LEDGER APPSEC_DOJO_TOKEN REVIEW_PUBLISH_PASSWORD OLLAMA_API_KEY
out=$(mktemp -d "$HOME/.penguin-experiments/live-integrations.XXXXXX") || exit 1
echo "Live integration results: $out"
image="ghcr.io/gitleaks/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"
model="qwen2.5:1.5b"
state="${PENGUIN_EXPERIMENT_STATE:-$HOME/.penguin-experiments/groq-v2.MeCrhH}"
checkout="${PENGUIN_BENCHMARK_CHECKOUT:-$HOME/owasp-benchmark-java}"

run_gitleaks() (
    echo "=== Gitleaks v8.30.1 synthetic smoke ==="
    if ! docker image inspect "$image" >/dev/null 2>&1; then
        docker pull "$image" || return 1
    fi
    "$PYTHON" -m app.gitleaks_scan --image "$image" --smoke --output "$out/gitleaks" | tee "$out/gitleaks-result.json" || return 1
    "$PYTHON" - "$out/gitleaks-result.json" <<'PY'
import json,sys
r=json.load(open(sys.argv[1]))
if not (r["status"]=="selected_scope_scanned" and r["synthetic_positive_detected"] is True and r["synthetic_negative_unflagged"] is True):
    raise SystemExit("Synthetic scanner verification failed")
PY
)

run_local_model() (
    echo "=== Separate local A2/A4 model decisions ==="
    if ! command -v ollama >/dev/null 2>&1; then
        echo "Ollama executable missing; no generation."
        return 1
    fi
    ollama --version >"$out/ollama-version.log" 2>&1 || true
    # Do not trust or stop a service started by someone else.
    if curl --noproxy '*' -fsS --max-time 2 http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
        echo "An existing Ollama service is running. Quit it yourself before this isolated check."
        return 1
    fi
    export OLLAMA_HOST=127.0.0.1:11434 OLLAMA_NO_CLOUD=1 OLLAMA_NUM_PARALLEL=1 OLLAMA_DEBUG=INFO
    export NO_PROXY="127.0.0.1,localhost" no_proxy="127.0.0.1,localhost"
    ollama serve >"$out/ollama.log" 2>&1 &
    pid=$!
    trap 'kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    ready=no
    for i in $(seq 1 60); do
        kill -0 "$pid" 2>/dev/null || break
        if curl --noproxy '*' -fsS --max-time 2 http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
            ready=yes
            if grep -Fq 'Ollama cloud disabled: true' "$out/ollama.log"; then
                break
            fi
        fi
        sleep 1
    done
    if ! kill -0 "$pid" 2>/dev/null; then
        echo "Ollama process exited during startup; inspect $out/ollama.log. No generation."
        return 1
    fi
    if [ "$ready" != yes ]; then
        echo "Ollama loopback API never became ready; inspect $out/ollama.log. No generation."
        return 1
    fi
    if ! grep -Fq 'Ollama cloud disabled: true' "$out/ollama.log"; then
        echo "Ollama API ready but required cloud-disable confirmation missing; inspect $out/ollama.log and ollama-version.log. No generation."
        return 1
    fi
    if ! ollama show "$model" >/dev/null 2>&1; then
        ollama pull "$model" || return 1
    fi
    curl --noproxy '*' -fsS --max-time 10 http://127.0.0.1:11434/api/tags >"$out/local-models.json" || return 1
    checksum=$("$PYTHON" - "$out/local-models.json" "$model" <<'PY'
import json,re,sys
rows=json.load(open(sys.argv[1]))["models"]
matches=[r for r in rows if r.get("name")==sys.argv[2] or r.get("model")==sys.argv[2]]
if len(matches)!=1:
    raise SystemExit("Installed model identity unavailable")
digest=matches[0]["digest"].removeprefix("sha256:")
if not re.fullmatch(r"[0-9a-f]{64}",digest) or not digest.startswith("65ec06548149"):
    raise SystemExit("Model digest differs from the selected public artifact")
print(digest)
PY
    ) || return 1
    export APPSEC_LOCAL_MODEL_OPT_IN=yes APPSEC_LOCAL_MODEL_OFFLINE_CONFIRMED=yes
    cmd=( "$PYTHON" benchmark/replay_adaptive_delegation.py "$checkout" "$state/sql-role-report.json" "$out/model.sqlite"
          --local-model "$model" --model-digest "$checksum" )
    "${cmd[@]}" --output "$out/model.json" | tee "$out/model-result.json" || return 1
    # Completed replay must not dispatch additional model or analyzer calls.
    "${cmd[@]}" | tee "$out/model-resume.json" || return 1
    "$PYTHON" - "$out/model-result.json" "$out/model-resume.json" <<'PY'
import json,sys
a,b=(json.load(open(p)) for p in sys.argv[1:])
if not (a["status"]==b["status"]=="review_ready" and a["review_required"] is True and
        b["local_model_invocations_this_invocation"]==[] and b["executed_tools_this_invocation"]==[]):
    raise SystemExit("Completed recovery verification failed")
print("Actual local model decisions:",a["review"]["model_invocations"])
print("Actual local tools:",a["review"]["tool_executions"])
print("Review status:",a["review"]["status"])
PY
)
gitleaks_status=not_requested
model_status=failed
if [ "$1" = "--provision-local" ]; then
    gitleaks_status=failed
    if run_gitleaks; then gitleaks_status=passed; fi
fi
if run_local_model; then model_status=passed; fi
"$PYTHON" - "$out" "$gitleaks_status" "$model_status" <<'PY'
import json,sys
from pathlib import Path
out=Path(sys.argv[1])
data={"schema":"appsec.local-integration-live.v1","gitleaks":sys.argv[2],"local_model":sys.argv[3],
      "hosted_requests":0,"production_approved":False,"defectdojo":"not_configured"}
if data["local_model"]=="passed":
    r=json.loads((out/"model-result.json").read_text())
    data["local_model_decisions"]=r["review"]["model_invocations"]
    data["local_tools"]=r["review"]["tool_executions"]
    data["local_model_tokens"]=r["review"]["local_model_tokens"]
    data["two_role_decisions_observed"]=data["local_model_decisions"]==2
(out/"summary.json").write_text(json.dumps(data,indent=2)+"\n")
print(json.dumps(data,indent=2))
PY
echo "Summary: $out/summary.json"
{ [ "$gitleaks_status" = passed ] || [ "$gitleaks_status" = not_requested ]; } && [ "$model_status" = passed ]
