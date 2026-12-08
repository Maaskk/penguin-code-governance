"""Offline-first SQL selection; hosted mode requires explicit separate opt-in."""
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
from app.collection_evidence import inventory
from app.sql_read_flow import trace
from app.sql_selection import candidate_view,digest,advance_selection,STAGES
from app.hosted_budget import GROQ_MODEL,settings
from app.claim_provider import configured_model
from app.sql_selection_provider import choose_sql


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("checkout",type=Path)
    p.add_argument("baseline_report",type=Path)
    p.add_argument("database",type=Path)
    p.add_argument("--output",type=Path)
    p.add_argument("--mode",choices=("local_policy","hosted"),default="local_policy")
    args=p.parse_args()
    if args.output and args.output.exists():
        p.error("output exists")
    source=GitEvidence(args.checkout,PIN)
    if source._git("rev-parse",PIN+":expectedresults-1.2.csv").decode().strip()!=LABEL_BLOB:
        raise ValueError("Unexpected label revision")
    names=sorted(select_cohort(source._git("cat-file","blob",LABEL_BLOB)))
    raw=read_bound(args.baseline_report,16*1024*1024)
    report=json.loads(raw)
    view,mapping=candidate_view(report,names)
    anchors={n:source.lookup(SOURCE+n,1,1) for n in mapping.values()}
    hashes={n:c["sha256"] for n,c in anchors.items()}
    model,budget=None,None
    if args.mode=="hosted":
        model=configured_model()
        if model!=GROQ_MODEL:
            p.error("This experimental adapter only supports the verified Groq route")
        ledger,limit=settings(model)
        if limit!=1:
            p.error("A dedicated one-request ledger is required")
        budget=[str(ledger),limit]
    files=[*(ROOT/"app").rglob("*.py"),*(ROOT/"app/java").glob("*.java"),Path(__file__).resolve()]
    contract={"schema":"appsec.sql-selection.v1","commit":PIN,"mode":args.mode,
              "baseline_sha256":hashlib.sha256(raw).hexdigest(),"view_sha256":digest(view),
              "mapping_sha256":digest(mapping),"source_hashes":hashes,
              "model":model,"budget":budget,"checkout":str(args.checkout.resolve()),
              "runtime_hashes":{str(f.relative_to(ROOT)):hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted(files)}}
    executed=[]
    def tool(name):
        executed.append(name)
        anchor=anchors[name]
        body=source._git("cat-file","blob",anchor["blob"])
        if hashlib.sha256(body).hexdigest()!=hashes[name]:
            raise ValueError("Source hash changed")
        scope=[{"file":name,"sha256":hashes[name]}]
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp)/name).write_bytes(body)
            reads=inventory(tmp,scope)
            links=trace(tmp,scope)
        a2=report["state"]["outputs"]["A2"]
        restricted={"role":"A2","commit":PIN,"calls":[c for c in a2["calls"] if c["file"]==name]}
        return investigate(restricted,reads,links,source,{name:hashes[name]})["links"]
    for _ in STAGES:
        state=advance_selection(args.database,contract,view,mapping,tool,
                                hosted_choose=(lambda v:choose_sql(v,model)) if model else None)
        if state["status"]!="paused":
            break
    result={"schema":"appsec.sql-selection-result.v1","commit":PIN,"mode":args.mode,
            "view":view,"mapping":mapping,"state":state,"model":model,
            "review_required":True,"limitations":["development_cohort_previously_measured",
              "baseline_report_trusted_local_artifact","case_selection_not_multi_tool_autonomy",
              "dependency_witness_not_vulnerability","provider_invocation_not_network_request_count"]}
    if args.output and state["status"]=="review_ready":
        with args.output.open("x") as out:
            json.dump(result,out,indent=2,allow_nan=False)
            out.write("\n")
    print(json.dumps({"status":state["status"],"mode":args.mode,"view":view,
                      "decision":state["outputs"].get("decision"),
                      "investigation":{k:v for k,v in state["outputs"].get("investigate",{}).items() if k!="links"},
                      "review":state["outputs"].get("review"),
                      "executed_tools_this_invocation":executed},indent=2))
    return 0 if state["status"] in ("paused","review_ready") else 2


if __name__=="__main__":
    raise SystemExit(main())
