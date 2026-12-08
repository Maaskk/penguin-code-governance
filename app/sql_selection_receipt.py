"""Offline paired receipt for the completed SQL selection experiment.

Private trusted checkpoints, not provider attestation. No network, rerun,
database mutation, provider credentials or source text in the receipt.
"""
import argparse
from contextlib import closing
import hashlib
import json
from pathlib import Path
import re
import sqlite3

from .durable_workflow import MAX_BYTES
from .hosted_budget import GROQ_MODEL, RESERVED_TOKENS
from .sqli_audit import read_bound
from .sqli_benchmark import PIN
from .sql_selection import (STAGES, canonical, digest, candidate_view, choose_local,
                            validate_view, ORIGINS)
from .sql_selection_provider import request_body


def require(ok):
    if not ok:
        raise ValueError("SQL mixed receipt contract mismatch")


def hex_id(value):
    return isinstance(value,str) and re.fullmatch(r"[0-9a-f]{64}",value) is not None


def equal(left,right):
    return canonical(left)==canonical(right)


def open_readonly(path):
    path=Path(path)
    require(path.is_file() and not path.is_symlink())
    db=sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True)
    db.execute("PRAGMA query_only=ON")
    return db


def read_checkpoint(path):
    with closing(open_readonly(path)) as db:
        db.execute("BEGIN")
        jobs=db.execute("SELECT id,contract FROM job LIMIT 2").fetchall()
        rows=db.execute("SELECT position,status,body,sha256 FROM stages ORDER BY position LIMIT 4").fetchall()
    require(len(jobs)==1 and jobs[0][0]==1)
    raw=jobs[0][1]
    require(isinstance(raw,bytes) and len(raw)<=MAX_BYTES)
    wrapper=json.loads(raw)
    require(set(wrapper)=={"stage_order","execution_contract"} and wrapper["stage_order"]==list(STAGES))
    require(len(rows)==len(STAGES))
    outputs={}
    for i,(position,status,body,checksum) in enumerate(rows):
        require(position==i and status=="completed" and isinstance(body,bytes) and len(body)<=MAX_BYTES)
        require(hashlib.sha256(body).hexdigest()==checksum)
        outputs[STAGES[i]]=json.loads(body)
    return wrapper["execution_contract"],outputs


def request_digest(view):
    # f92d665 advance_selection passes json.loads(canonical(view)) to
    # the hosted chooser. The provider embeds that object as a JSON string.
    # Canonicalizing only the outer request cannot reorder the inner string.
    return digest(request_body(json.loads(canonical(view)), GROQ_MODEL))


def read_usage(path, view):
    with closing(open_readonly(path)) as db:
        db.execute("BEGIN")
        budgets=db.execute("SELECT id,model,request_limit FROM budget LIMIT 2").fetchall()
        requests=db.execute("SELECT id,digest,status,reserved_tokens,prompt_tokens,completion_tokens FROM requests LIMIT 2").fetchall()
    require(budgets==[(1,GROQ_MODEL,1)] and len(requests)==1)
    ident,request,status,reserved,prompt,completion=requests[0]
    require(ident==1 and status=="completed" and reserved==RESERVED_TOKENS)
    require(type(prompt) is int and type(completion) is int and 0<=prompt<=RESERVED_TOKENS
            and 0<=completion<=50 and prompt+completion<=RESERVED_TOKENS)
    require(request==request_digest(view))
    return {"scope":"dedicated_one_request_experiment","request_sha256":request,
            "requests":1,"prompt_tokens":prompt,"completion_tokens":completion,
            "total_tokens":prompt+completion}


def check_contract(contract,mode,baseline_sha,view,mapping):
    require(set(contract)=={"schema","commit","mode","baseline_sha256","view_sha256",
                            "mapping_sha256","source_hashes","model","budget","checkout","runtime_hashes"})
    require(contract["schema"]=="appsec.sql-selection.v1" and contract["commit"]==PIN and contract["mode"]==mode)
    require(contract["baseline_sha256"]==baseline_sha and contract["view_sha256"]==digest(view)
            and contract["mapping_sha256"]==digest(mapping))
    hashes=contract["source_hashes"]
    require(set(hashes)==set(mapping.values()) and all(hex_id(v) for v in hashes.values()))
    runtime=contract["runtime_hashes"]
    require(isinstance(runtime,dict) and bool(runtime) and all(hex_id(v) for v in runtime.values()))
    if mode=="local_policy":
        require(contract["model"] is None and contract["budget"] is None)
    else:
        require(contract["model"]==GROQ_MODEL and isinstance(contract["budget"],list)
                and len(contract["budget"])==2 and type(contract["budget"][1]) is int and contract["budget"][1]==1)
    require(isinstance(contract["checkout"],str) and Path(contract["checkout"]).is_absolute())


def validate_arm(outputs,mode,view,mapping,reference):
    require(set(outputs)==set(STAGES))
    decision,tool,review=(outputs[k] for k in STAGES)
    action=decision["action"]
    require(action in validate_view(view))
    require(decision["status"]=="accepted" and decision["origin"]==mode)
    count=int(mode=="hosted")
    require(equal(decision,{"status":"accepted","action":action,"origin":mode,
                            "decision_invocations":count,"accepted_responses":count}))
    if mode=="local_policy":
        require(action==choose_local(view))
    links=tool["links"]
    require(isinstance(links,list) and len(links)<=100)
    name=mapping.get(action)
    if action=="stop":
        require(equal(tool,{"status":"not_executed","tool_executions":0,"links":[]}))
    else:
        require(set(tool)=={"status","tool","case","tool_executions","links"})
        require(tool["status"]=="executed" and tool["tool"]=="trace_collection_to_sql"
                and tool["case"]==action and type(tool["tool_executions"]) is int and tool["tool_executions"]==1)
    for row in links:
        require(set(row)=={"file","read_line","sink_line","call_id","origin","status",
                           "candidate_alert_ids","citation_ids","review_required"})
        require(row["file"]==name and row["status"]=="local_may_dependency" and row["origin"] in ORIGINS
                and row["review_required"] is True)
        require(all(type(row[k]) is int and row[k]>0 for k in ("read_line","sink_line")))
        refs=row["citation_ids"]
        require(isinstance(refs,list) and bool(refs) and all(hex_id(r) for r in refs)
                and refs==sorted(set(refs)))
    require(equal(review,{"status":"insufficient_evidence","review_required":True,
                           "new_local_dependency_witnesses":len(links),
                           "question":"evaluate_source_origin_and_sql_argument_semantics"}))
    expected=[r for r in reference if r["file"]==name] if name else []
    matches=equal(sorted(links,key=canonical),sorted(expected,key=canonical)) if name else None
    return {"mode":mode,"decision":action,"accepted_model_responses":count,
            "tool_executions":tool["tool_executions"],"subject":name,
            "dependency_witnesses":len(links),"reference_reproduced":matches,
            "evidence_sha256":digest(links),"citation_ids":sorted({r for l in links for r in l["citation_ids"]}),
            "review_required":True,"status":"insufficient_evidence"}


def compare(baseline_raw,local,hosted,usage):
    report=json.loads(baseline_raw)
    names=report["state"]["outputs"]["A1"]["files"]
    view,mapping=candidate_view(report,names)
    baseline_sha=hashlib.sha256(baseline_raw).hexdigest()
    lc,lo=local
    hc,ho=hosted
    check_contract(lc,"local_policy",baseline_sha,view,mapping)
    check_contract(hc,"hosted",baseline_sha,view,mapping)
    for key in ("checkout","runtime_hashes","source_hashes"):
        require(equal(lc[key],hc[key]))
    require(set(usage)=={"scope","request_sha256","requests","prompt_tokens","completion_tokens","total_tokens"})
    require(usage["scope"]=="dedicated_one_request_experiment" and type(usage["requests"]) is int and usage["requests"]==1
            and usage["request_sha256"]==request_digest(view))
    p,c,t=(usage[k] for k in ("prompt_tokens","completion_tokens","total_tokens"))
    require(all(type(n) is int for n in (p,c,t)) and 0<=p<=RESERVED_TOKENS and 0<=c<=50 and t==p+c<=RESERVED_TOKENS)
    reference=report["state"]["outputs"]["A3"]["links"]
    control=validate_arm(lo,"local_policy",view,mapping,reference)
    agent=validate_arm(ho,"hosted",view,mapping,reference)
    payload={"schema":"appsec.sql-selection-pair.v1","repository":"OWASP-Benchmark/BenchmarkJava",
             "commit":PIN,"role":"A3","provider":"groq","model":GROQ_MODEL,
             "baseline_sha256":baseline_sha,"view_sha256":digest(view),"mapping_sha256":digest(mapping),
             "runtime_sha256":digest(lc["runtime_hashes"]),"source_scope_sha256":digest(lc["source_hashes"]),
             "local":dict(control,total_tokens=0),"hosted":dict(agent,total_tokens=t),
             "usage":usage,"same_action":control["decision"]==agent["decision"],
             "same_evidence":control["evidence_sha256"]==agent["evidence_sha256"],
             "review_required":True,
             "limitations":["trusted_local_artifacts_not_attestation","previously_measured_development_case",
                            "no_independent_vulnerability_labels","no_model_superiority_claim",
                            "ledger_binds_request_not_signed_provider_response"]}
    return {"payload":payload,"sha256":digest(payload)}


def export(baseline,local_db,hosted_db,ledger):
    raw=read_bound(baseline,16*1024*1024)
    report=json.loads(raw)
    view,_=candidate_view(report,report["state"]["outputs"]["A1"]["files"])
    local=read_checkpoint(local_db)
    hosted=read_checkpoint(hosted_db)
    require(Path(hosted[0]["budget"][0]).resolve()==Path(ledger).resolve())
    return compare(raw,local,hosted,read_usage(ledger,view))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline",type=Path)
    parser.add_argument("local_db",type=Path)
    parser.add_argument("hosted_db",type=Path)
    parser.add_argument("ledger",type=Path)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    result=export(args.baseline,args.local_db,args.hosted_db,args.ledger)
    with args.output.open("x") as out:
        json.dump(result,out,indent=2,allow_nan=False)
        out.write("\n")
    print(json.dumps(result,indent=2))


if __name__=="__main__":
    main()
