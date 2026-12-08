"""Offline typed delegation on the existing public SQL development cohort."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import tempfile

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
from app.task_delegation import catalog,decision_view,advance_delegation,ROLES,TOOLS,GOALS
from app.claim_provider import configured_model
from app.hosted_budget import GROQ_MODEL,settings
from app.delegation_provider import choose


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("checkout","baseline","database"):
        p.add_argument(name,type=Path)
    p.add_argument("--goal",choices=GOALS,required=True)
    p.add_argument("--output",type=Path)
    p.add_argument("--mode",choices=("local_policy","hosted"),default="local_policy")
    args=p.parse_args()
    if args.output and args.output.exists():
        p.error("output exists")
    source=GitEvidence(args.checkout,PIN)
    require(source._git("rev-parse",PIN+":expectedresults-1.2.csv").decode().strip()==LABEL_BLOB)
    names=sorted(select_cohort(source._git("cat-file","blob",LABEL_BLOB)))
    raw=read_bound(args.baseline,16*1024*1024)
    report=json.loads(raw)
    tasks=catalog(report,names,source)
    view=decision_view(tasks,args.goal)
    model,budget=None,None
    if args.mode=="hosted":
        model=configured_model()
        ledger,limit=settings(model)
        require(model==GROQ_MODEL and limit==1)
        budget=[str(ledger),limit]
    files=sorted([*(ROOT/"app").rglob("*.py"),*(ROOT/"app/java").glob("*.java"),Path(__file__).resolve()])
    contract={"schema":"appsec.task-delegation.v1","repository":"OWASP-Benchmark/BenchmarkJava",
              "commit":PIN,"mode":args.mode,"model":model,"budget":budget,"goal":args.goal,"catalog_sha256":digest(tasks),
              "view_sha256":digest(view),"baseline_sha256":hashlib.sha256(raw).hexdigest(),
              "checkout":str(args.checkout.resolve()),
              "runtime_hashes":{str(f.relative_to(ROOT)):hashlib.sha256(f.read_bytes()).hexdigest() for f in files}}
    executed=[]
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
        return investigate({"role":"A2","commit":PIN,"calls":t["calls"]},reads,links,source,
                           {name:t["source_sha256"]})["links"]
    def argument(t):
        executed.append(t["tool"])
        return inspect_argument(source,t["calls"][0],t["source_sha256"])
    db=private_path(args.database,create=True)
    for _ in ROLES:
        state=advance_delegation(db,contract,tasks,source,{TOOLS[0]:dependency,TOOLS[1]:argument},
                                 hosted_choose=(lambda v:choose(v,model)) if model else None)
        if state["status"]!="paused":
            break
    o=state["outputs"]
    result={"schema":"appsec.task-delegation-result.v1","commit":PIN,"view":view,"state":state,
            "model_invocations":o.get("A2",{}).get("decision",{}).get("model_invocations",0),"model":model,"review_required":True,
            "limitations":["bounded_roles_not_autonomous_agents","development_cohort_not_held_out",
                           "argument_shape_not_parameter_binding_proof","no_vulnerability_verdict"]}
    if args.output and state["status"]=="review_ready":
        with args.output.open("x") as out:
            json.dump(result,out,indent=2,allow_nan=False)
            out.write("\n")
    o=state["outputs"]
    print(json.dumps({"status":state["status"],"completed":state["completed"],"view":view,
                      "A2":o.get("A2"),"A3":o.get("A3"),"A4":o.get("A4"),
                      "executed_tools_this_invocation":executed,"model_invocations":o.get("A2",{}).get("decision",{}).get("model_invocations",0),
                      "review_required":True},indent=2))
    return 0 if state["status"]=="review_ready" else 2


if __name__=="__main__":
    raise SystemExit(main())
