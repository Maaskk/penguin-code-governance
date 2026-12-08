"""Run an evidence-dependent local feedback loop on the SQL development cohort."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
from functools import partial

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from app.sqli_benchmark import PIN,LABEL_BLOB,select_cohort
from app.sqli_audit import read_bound
from app.source_evidence import GitEvidence
from app.sql_role_control import SOURCE,investigate,require
from app.sql_selection import digest
from app.collection_evidence import inventory
from app.sql_read_flow import trace
from app.sql_argument_shape import inspect_argument
from app.evidence_memory import private_path
from app.task_delegation import catalog,decision_view,TOOLS
from app.adaptive_delegation import advance_adaptive,STAGES,GOALS
from app.local_role_model import model_identity,choose
from app.vps_model_transport import read_vps,ssh_args,WORKER,MODELS
import re


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("checkout","baseline","database"):
        p.add_argument(name,type=Path)
    p.add_argument("--goal",choices=GOALS,default="coverage_gap")
    p.add_argument("--output",type=Path)
    p.add_argument("--local-model")
    p.add_argument("--model-digest")
    p.add_argument("--vps-target")
    p.add_argument("--vps-port",type=int,default=2222)
    p.add_argument("--vps-worker")
    a=p.parse_args()
    if a.output and a.output.exists():
        p.error("output exists")
    local=None
    if a.local_model or a.model_digest:
        require(os.getenv("APPSEC_LOCAL_MODEL_OPT_IN")=="yes" and os.getenv("APPSEC_LOCAL_MODEL_OFFLINE_CONFIRMED")=="yes")
        local=model_identity(a.local_model,a.model_digest)
    remote=None
    if a.vps_target or a.vps_worker:
        require(local is not None and local["model"] in MODELS)
        ssh_args(a.vps_target,a.vps_port)
        require(isinstance(a.vps_worker,str) and re.fullmatch(WORKER,a.vps_worker) is not None)
        remote=partial(read_vps,a.vps_target,a.vps_port,a.vps_worker)
    source=GitEvidence(a.checkout,PIN)
    require(source._git("rev-parse",PIN+":expectedresults-1.2.csv").decode().strip()==LABEL_BLOB)
    names=sorted(select_cohort(source._git("cat-file","blob",LABEL_BLOB)))
    raw=read_bound(a.baseline,16*1024*1024)
    tasks=catalog(json.loads(raw),names,source)
    view=decision_view(tasks,a.goal)
    files=sorted([*(ROOT/"app").rglob("*.py"),*(ROOT/"app/java").glob("*.java"),Path(__file__).resolve()])
    contract={"schema":"appsec.adaptive-delegation.v1","commit":PIN,
              "repository":"OWASP-Benchmark/BenchmarkJava","mode":"local_model" if local else "local_policy",
              "goal":a.goal,"catalog_sha256":digest(tasks),"view_sha256":digest(view),
              "baseline_sha256":hashlib.sha256(raw).hexdigest(),"checkout":str(a.checkout.resolve()),
              "runtime_hashes":{str(f.relative_to(ROOT)):hashlib.sha256(f.read_bytes()).hexdigest() for f in files}}
    if local:
        contract["local_model"]=local
        if remote:
            contract["execution_location"]="vps_network_isolated_ssh"
            contract["worker_id"]=a.vps_worker
    executed=[]
    decisions=[]
    def model_decide(role,view):
        decisions.append(role)
        return choose(role,view,local["model"],local["model_digest"],read=remote)
    def dependency(t):
        executed.append(t["tool"])
        name=t["file"]
        anchor=source.lookup(SOURCE+name,1,1)
        body=source._git("cat-file","blob",anchor["blob"])
        require(hashlib.sha256(body).hexdigest()==t["source_sha256"])
        scope=[{"file":name,"sha256":t["source_sha256"]}]
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp)/name).write_bytes(body)
            reads=inventory(tmp,scope)
            links=trace(tmp,scope)
        return investigate({"role":"A2","commit":PIN,"calls":t["calls"]},
                           reads,links,source,{name:t["source_sha256"]})["links"]
    def argument(t):
        executed.append(t["tool"])
        return inspect_argument(source,t["calls"][0],t["source_sha256"])
    db=private_path(a.database,create=True)
    for _ in STAGES:
        state=advance_adaptive(db,contract,tasks,source,{TOOLS[0]:dependency,TOOLS[1]:argument},
                               model_choose=model_decide if local else None)
        if state["status"]!="paused":
            break
    result={"schema":"appsec.adaptive-delegation-result.v1","commit":PIN,"goal":a.goal,
            "state":state,"hosted_requests":0,"review_required":True,
            "mode":contract["mode"],"execution_location":contract.get("execution_location","local"),
            "limitations":["separate_role_calls_not_independent_autonomous_agents" if local else "local_policy_feedback_not_independent_autonomous_agents",
                           "development_cohort","no_vulnerability_verdict"]}
    if a.output and state["status"]=="review_ready":
        with a.output.open("x") as f:
            json.dump(result,f,indent=2,allow_nan=False)
            f.write("\n")
    o=state["outputs"]
    print(json.dumps({"status":state["status"],"completed":state["completed"],
                      "first_action":o.get("A2_plan",{}).get("action"),
                      "feedback":o.get("A4_feedback"),"review":o.get("A4_final"),
                      "executed_tools_this_invocation":executed,"local_model_invocations_this_invocation":decisions,"hosted_requests":0,
                      "review_required":True},indent=2))
    return 0 if state["status"]=="review_ready" else 2

if __name__=="__main__":
    raise SystemExit(main())
