"""One bounded VPS model comparison, no production changes or Mac inference."""
import argparse
import json
import os
from pathlib import Path
import secrets
import shlex
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from app.vps_model_transport import ssh_args,read_vps

MODELS={"qwen2.5:0.5b":"a8b0c51577010a279d933d14c2a8ab4b268079d44c5c8830c0a93900f1827c67",
        "qwen2.5:1.5b":"65ec06548149"}
GOALS=("coverage_gap","argument_shape")
SETUP=r'''
set -euo pipefail
worker="$1"
model="$2"
puller="$3"
[ "$(id -u)" = 0 ]
command -v nsenter >/dev/null
command -v python3 >/dev/null
docker inspect -f '{{.State.Running}}' penguin-review-reports-1 | grep -qx true
docker inspect -f '{{.State.Running}}' penguin-model | grep -qx true
image=$(docker inspect -f '{{.Image}}' penguin-model)
available=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)
if [ "$model" = qwen2.5:0.5b ]; then
    [ "$available" -ge 2097152 ]
    memory=1200m
    source=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/root/.ollama"}}{{.Source}}{{end}}{{end}}' penguin-model)
else
    [ "$model" = qwen2.5:1.5b ]
    [ "$available" -ge 2621440 ] || { echo "Need at least 2.5 GiB available before 1.5B run"; exit 2; }
    [ "$(df -Pk /var/lib/docker | awk 'NR==2 {print $4}')" -ge 3145728 ] || { echo "Insufficient Docker disk space"; exit 2; }
    memory=1800m
    volume=penguin-r1-public-model-cache
    if ! docker volume inspect "$volume" >/dev/null 2>&1; then
        docker volume create --label appsec.r1.public-model-cache=yes "$volume" >/dev/null
    fi
    [ "$(docker volume inspect -f '{{index .Labels "appsec.r1.public-model-cache"}}' "$volume")" = yes ]
    source=$(docker volume inspect -f '{{.Mountpoint}}' "$volume")
    # Download public weights only, no prompt dispatch, no host port.
    if [ ! -f "$source/models/manifests/registry.ollama.ai/library/qwen2.5/1.5b" ]; then
        docker run -d --rm --name "$puller" --label appsec.r1.public-puller=yes --pull=never \
          --memory=512m --cpus=1 --cap-drop=ALL --security-opt=no-new-privileges \
          -v "$volume:/root/.ollama" -e OLLAMA_HOST=127.0.0.1:11434 -e OLLAMA_NO_CLOUD=1 "$image" serve >/dev/null
        trap 'docker rm -f "$puller" >/dev/null 2>&1 || true' EXIT
        ready=no
        for i in $(seq 1 45); do
            if docker exec "$puller" ollama list >/dev/null 2>&1; then ready=yes; break; fi
            sleep 1
        done
        [ "$ready" = yes ]
        timeout 600 docker exec "$puller" ollama pull "$model"
        docker rm -f "$puller" >/dev/null
        trap - EXIT
    fi
fi
[ -n "$source" ] && [ -d "$source/models/manifests" ] && [ -d "$source/models/blobs" ]
docker run -d --rm --name "$worker" --label appsec.r1.isolated=yes --label "appsec.r1.model=$model" \
    --pull=never --network none --memory="$memory" --cpus=1 --pids-limit=128 \
    --security-opt=no-new-privileges --cap-drop=ALL \
    --mount "type=bind,src=$source/models,dst=/models,readonly" \
    -e OLLAMA_MODELS=/models -e OLLAMA_HOST=127.0.0.1:11434 \
    -e OLLAMA_NUM_PARALLEL=1 -e OLLAMA_MAX_LOADED_MODELS=1 -e OLLAMA_NO_CLOUD=1 \
    "$image" serve >/dev/null
for i in $(seq 1 45); do
    if docker exec "$worker" ollama list >/dev/null 2>&1; then echo "Isolated worker ready"; exit 0; fi
    sleep 1
done
exit 2
'''
CLEAN=r'''
set -eu
name="$1"
label="$2"
if docker inspect "$name" >/dev/null 2>&1; then
    [ "$(docker inspect -f "{{index .Config.Labels \"$label\"}}" "$name")" = yes ]
    docker rm -f "$name" >/dev/null
fi
'''
POST=r'''
set -eu
docker stats --no-stream penguin-model penguin-review-reports-1
free -h
df -h /
code=$(curl --noproxy '*' -sS --max-time 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:18793/)
echo "Dashboard HTTP $code"
[ "$code" = 200 ]
'''


def require(ok,message):
    if not ok:
        raise ValueError(message)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("target")
    p.add_argument("port",type=int)
    p.add_argument("--allow-public-model-download",action="store_true",required=True)
    a=p.parse_args()
    ssh=ssh_args(a.target,a.port)
    def git(*args):
        return subprocess.check_output(["git","-C",str(ROOT),*args],text=True).strip()
    require(git("branch","--show-current")=="integration/r1-platform" and not git("status","--porcelain","--untracked-files=no"),"Clean integration branch required")
    env=os.environ.copy()
    for k in ("GROQ_API_KEY","OPENROUTER_API_KEY","GEMINI_API_KEY","GOOGLE_API_KEY","DASHSCOPE_API_KEY",
              "ALIBABA_API_KEY","OPENAI_API_KEY","ANTHROPIC_API_KEY","APPSEC_HOSTED_LEDGER","APPSEC_DOJO_TOKEN",
              "REVIEW_PUBLISH_PASSWORD","OLLAMA_API_KEY"):
        env.pop(k,None)
    env.update(PYTHONPATH=str(ROOT),APPSEC_HOSTED_OPT_IN="no",APPSEC_LOCAL_MODEL_OPT_IN="yes",
               APPSEC_LOCAL_MODEL_OFFLINE_CONFIRMED="yes")
    checkout=Path(env.get("PENGUIN_BENCHMARK_CHECKOUT",str(Path.home()/"owasp-benchmark-java")))
    state=Path(env.get("PENGUIN_EXPERIMENT_STATE",str(Path.home()/".penguin-experiments/groq-v2.MeCrhH")))
    require(checkout.is_dir() and (state/"sql-role-report.json").is_file(),"Prior public benchmark artifacts missing")
    os.umask(0o077)
    out=Path(tempfile.mkdtemp(prefix="vps-model-comparison-",dir=Path.home()/".penguin-experiments"))
    print("Results:",out,flush=True)
    results=[]
    summary={"schema":"appsec.vps-model-comparison.v1","engine_commit":git("rev-parse","HEAD"),
             "protocol":"compact-menu-v2","goals":list(GOALS),"planned_runs":4,"max_generation_attempts":8,
             "results":results,"hosted_requests":0,"production_approved":False,
             "limitations":["development_cohort","two_goals_on_same_catalog_not_independent",
                            "not_model_accuracy_evaluation","previous_prompt_not_directly_comparable",
                            "abstention_permitted","failed_calls_may_have_consumed_local_compute"]}
    def save():
        tmp=out/"summary.tmp"
        tmp.write_text(json.dumps(summary,indent=2)+"\n")
        tmp.replace(out/"summary.json")
    save()
    def remote(script,args,log,seconds):
        with log.open("w") as f:
            subprocess.run(ssh+[shlex.join(["bash","-s","--",*args])],input=script,text=True,
                           stdout=f,stderr=subprocess.STDOUT,check=True,timeout=seconds,env=env)
    def run(cmd,log):
        with log.open("w") as f:
            subprocess.run([str(v) for v in cmd],cwd=ROOT,env=env,stdout=f,stderr=subprocess.STDOUT,
                           check=True,timeout=420)
    for suite in ("test_local_role_model","test_vps_model_transport","test_adaptive_delegation"):
        run([sys.executable,"-m","unittest","discover","-s","tests","-p",suite+".py","-v"],out/(suite+".log"))
        print("Passed:",suite,flush=True)
    for i,(model,expected) in enumerate(MODELS.items()):
        tag=("small","larger")[i]
        worker="penguin-r1-isolated-"+secrets.token_hex(8)
        puller="penguin-r1-public-pull-"+secrets.token_hex(8)
        summary.setdefault("workers",[]).append({"name":worker,"puller":puller,"model":model})
        save()
        print("Starting",model,flush=True)
        try:
            remote(SETUP,[worker,model,puller],out/(tag+"-setup.log"),740)
            tags=read_vps(a.target,a.port,worker,"GET","/api/tags")
            rows=[r for r in tags["models"] if r.get("name")==model]
            require(len(rows)==1,"Model unavailable")
            checksum=rows[0]["digest"].removeprefix("sha256:")
            require(len(checksum)==64 and all(c in "0123456789abcdef" for c in checksum) and checksum.startswith(expected),"Unexpected model identity")
            for goal in GOALS:
                name=tag+"-"+goal
                record={"model":model,"digest":checksum,"goal":goal,"status":"started"}
                results.append(record)
                save()
                cmd=[sys.executable,"benchmark/replay_adaptive_delegation.py",checkout,state/"sql-role-report.json",
                     out/(name+".sqlite"),"--goal",goal,"--local-model",model,"--model-digest",checksum,
                     "--vps-target",a.target,"--vps-port",a.port,"--vps-worker",worker]
                try:
                    run(cmd+["--output",out/(name+".json")],out/(name+"-result.json"))
                    run(cmd,out/(name+"-resume.json"))
                    x=json.loads((out/(name+"-result.json")).read_text())
                    y=json.loads((out/(name+"-resume.json")).read_text())
                    r=x["review"]
                    require(x["status"]==y["status"]=="review_ready" and x["review_required"] is True
                            and y["local_model_invocations_this_invocation"]==[] and y["executed_tools_this_invocation"]==[]
                            and r["status"]=="insufficient_evidence" and 0<=r["model_invocations"]<=2
                            and 0<=r["tool_executions"]<=2,"Invalid review or replay")
                    record.update(status="completed",first_action=x["first_action"],feedback_action=x["feedback"]["action"],
                                  model_decisions=r["model_invocations"],tools=r["tools"],
                                  citations=len(r["citation_ids"]),tokens=r["local_model_tokens"],
                                  resume_no_new_work=True)
                except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as exc:
                    record.update(status="failed",reason=type(exc).__name__)
                save()
                print(json.dumps(record),flush=True)
        except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as exc:
            for goal in GOALS:
                if not any(r["model"]==model and r["goal"]==goal for r in results):
                    results.append({"model":model,"goal":goal,"status":"blocked","reason":type(exc).__name__})
            save()
            print("Blocked:",model,"see",tag+"-setup.log",flush=True)
        finally:
            for name,label in ((worker,"appsec.r1.isolated"),(puller,"appsec.r1.public-puller")):
                try:
                    remote(CLEAN,[name,label],out/(name+"-cleanup.log"),30)
                except (OSError,subprocess.SubprocessError):
                    summary.setdefault("cleanup_unverified",[]).append(name)
                    save()
            if summary.get("cleanup_unverified"):
                break
    try:
        remote(POST,[],out/"postflight.log",30)
        summary["dashboard_http_200"]=True
    except (OSError,subprocess.SubprocessError):
        summary["dashboard_http_200"]=False
    summary["completed_runs"]=sum(r["status"]=="completed" for r in results)
    summary["two_role_runs"]=sum(r.get("model_decisions")==2 for r in results)
    summary["two_tool_runs"]=sum(len(r.get("tools",[]))==2 for r in results)
    save()
    print(json.dumps(summary,indent=2),flush=True)
    print("Summary:",out/"summary.json",flush=True)
    return 0 if summary["completed_runs"]==4 and summary["dashboard_http_200"] and not summary.get("cleanup_unverified") else 1


if __name__=="__main__":
    raise SystemExit(main())
