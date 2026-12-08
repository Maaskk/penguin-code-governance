"""Run a fresh local selection workflow with explicit historical/current scope."""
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
from app.sql_role_control import SOURCE,investigate
from app.sql_selection import candidate_view,digest
from app.evidence_memory import receipt_scope,require,private_path
from app.memory_dispatch import advance_dispatch,STAGES
from app.collection_evidence import inventory
from app.sql_read_flow import trace


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("checkout","baseline","receipt","memory","database"):
        p.add_argument(name,type=Path)
    p.add_argument("--mode",choices=("historical","current"),required=True)
    p.add_argument("--output",type=Path)
    args=p.parse_args()
    if args.output and args.output.exists():
        p.error("output exists")
    source=GitEvidence(args.checkout,PIN)
    require(source._git("rev-parse",PIN+":expectedresults-1.2.csv").decode().strip()==LABEL_BLOB)
    names=sorted(select_cohort(source._git("cat-file","blob",LABEL_BLOB)))
    raw=read_bound(args.baseline,16*1024*1024)
    report=json.loads(raw)
    view,mapping=candidate_view(report,names)
    anchors={n:source.lookup(SOURCE+n,1,1) for n in mapping.values()}
    hashes={n:c["sha256"] for n,c in anchors.items()}
    receipt=json.loads(read_bound(args.receipt,1024*1024))
    historical=receipt_scope(receipt)
    require(historical["repository"]=="OWASP-Benchmark/BenchmarkJava" and historical["commit"]==PIN)
    require(historical["baseline_sha256"]==hashlib.sha256(raw).hexdigest()
            and historical["source_scope_sha256"]==digest(hashes))
    require(receipt["payload"]["view_sha256"]==digest(view) and receipt["payload"]["mapping_sha256"]==digest(mapping))
    files=sorted([*(ROOT/"app").rglob("*.py"),*(ROOT/"app/java").glob("*.java"),
                  ROOT/"benchmark/replay_sql_selection.py",Path(__file__).resolve()])
    runtime={str(f.relative_to(ROOT)):hashlib.sha256(f.read_bytes()).hexdigest() for f in files}
    current=dict(historical,runtime_sha256=digest(runtime))
    scope=historical if args.mode=="historical" else current
    memory=private_path(args.memory)
    require(args.database.resolve()!=memory.resolve())
    if args.database.exists():
        require(not args.database.samefile(memory))
    database=private_path(args.database,create=True)
    contract={"schema":"appsec.memory-dispatch.v1","mode":args.mode,"scope":scope,
              "current_scope":current,"source_hashes":hashes,"view_sha256":digest(view),
              "mapping_sha256":digest(mapping),"memory_path":str(memory.resolve()),
              "checkout":str(args.checkout.resolve()),"reference_receipt_sha256":receipt["sha256"]}
    executed=[]
    def tool(name):
        executed.append(name)
        anchor=anchors[name]
        body=source._git("cat-file","blob",anchor["blob"])
        require(hashlib.sha256(body).hexdigest()==hashes[name])
        scope=[{"file":name,"sha256":hashes[name]}]
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp)/name).write_bytes(body)
            reads=inventory(tmp,scope)
            links=trace(tmp,scope)
        a2=report["state"]["outputs"]["A2"]
        restricted={"role":"A2","commit":PIN,"calls":[c for c in a2["calls"] if c["file"]==name]}
        return investigate(restricted,reads,links,source,{name:hashes[name]})["links"]
    for _ in STAGES:
        state=advance_dispatch(database,memory,contract,view,mapping,source,tool)
        if state["status"]!="paused":
            break
    outputs=state["outputs"]
    result={"schema":"appsec.memory-dispatch-result.v1","mode":args.mode,"scope":scope,
            "current_runtime_sha256":current["runtime_sha256"],"state":state,
            "hosted_requests":0,"review_required":True,
            "limitations":["historical_recall_not_current_analysis","trusted_local_memory",
                           "fresh_results_not_automatically_cached","completed_replay_returns_saved_snapshot"]}
    if args.output and state["status"]=="review_ready":
        with args.output.open("x") as out:
            json.dump(result,out,indent=2,allow_nan=False)
            out.write("\n")
    print(json.dumps({"status":state["status"],"mode":args.mode,"completed":state["completed"],
                      "scope":scope,"current_runtime_sha256":current["runtime_sha256"],
                      "decision":outputs.get("decision"),
                      "investigation":{k:v for k,v in outputs.get("investigate",{}).items() if k!="links"},
                      "review":outputs.get("review"),"executed_tools_this_invocation":executed,
                      "hosted_requests":0,"review_required":True},indent=2))
    return 0 if state["status"]=="review_ready" else 2


if __name__=="__main__":
    raise SystemExit(main())
