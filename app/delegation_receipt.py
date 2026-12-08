"""Read-only, source-revalidated delegation receipt for a coordinated UI handoff.

Successful local or hosted decisions only. Trusted local checkpoints; not a
signed provider receipt. No provider/worker invocation or application mutation.
"""
import argparse
from contextlib import closing
import hashlib
import json
from pathlib import Path

from .durable_workflow import MAX_BYTES
from .delegation_receipt_schema import verify_delegation
from .sql_selection import canonical,digest
from .sql_selection_receipt import open_readonly
from .sqli_audit import read_bound
from .sqli_benchmark import PIN,LABEL_BLOB,select_cohort
from .source_evidence import GitEvidence
from .task_delegation import catalog,decision_view,choose_local_task,verify_result,ROLES,TOOLS
from .delegation_provider import body_for
from .hosted_budget import GROQ_MODEL,RESERVED_TOKENS
from .sql_role_control import SOURCE,require

SCHEMA="appsec.delegation-receipt.v1"


def read_job(path):
    with closing(open_readonly(path)) as db:
        db.execute("BEGIN")
        jobs=db.execute("SELECT id,contract FROM job LIMIT 2").fetchall()
        rows=db.execute("SELECT position,status,body,sha256 FROM stages ORDER BY position LIMIT 4").fetchall()
    require(len(jobs)==1 and jobs[0][0]==1 and len(rows)==len(ROLES))
    raw=jobs[0][1]
    require(isinstance(raw,bytes) and len(raw)<=MAX_BYTES)
    wrapper=json.loads(raw)
    require(set(wrapper)=={"stage_order","execution_contract"} and wrapper["stage_order"]==list(ROLES))
    outputs={}
    for i,(pos,status,body,checksum) in enumerate(rows):
        require(pos==i and status=="completed" and isinstance(body,bytes) and len(body)<=MAX_BYTES
                and hashlib.sha256(body).hexdigest()==checksum)
        outputs[ROLES[i]]=json.loads(body)
    return wrapper["execution_contract"],outputs


def usage_for(path,model,view):
    with closing(open_readonly(path)) as db:
        db.execute("BEGIN")
        budget=db.execute("SELECT id,model,request_limit FROM budget LIMIT 2").fetchall()
        rows=db.execute("SELECT id,digest,status,reserved_tokens,prompt_tokens,completion_tokens FROM requests LIMIT 2").fetchall()
    require(budget==[(1,model,1)] and len(rows)==1)
    i,request,status,reserved,p,c=rows[0]
    require(i==1 and status=="completed" and reserved==RESERVED_TOKENS)
    require(request==digest(body_for(view,model)))
    require(type(p) is int and type(c) is int and 0<=p and 0<=c<=50 and p+c<=RESERVED_TOKENS)
    return {"requests":1,"prompt_tokens":p,"completion_tokens":c,"total_tokens":p+c,"request_sha256":request}


def project(contract,outputs,tasks,source,baseline_sha,ledger=None):
    require(contract["schema"]=="appsec.task-delegation.v1" and contract["repository"]=="OWASP-Benchmark/BenchmarkJava")
    require(contract["commit"]==source.commit==PIN and contract["baseline_sha256"]==baseline_sha)
    require(contract["catalog_sha256"]==digest(tasks))
    view=decision_view(tasks,contract["goal"])
    require(contract["view_sha256"]==digest(view))
    mode=contract["mode"]
    require(mode in ("local_policy","hosted"))
    a2,a3,a4=(outputs[k] for k in ROLES)
    action=a2["action"]
    require(a2["role"]=="A2" and a2["origin"]==mode)
    expected={"model_invocations":int(mode=="hosted"),"accepted_responses":int(mode=="hosted"),"status":"accepted"}
    require(canonical(a2["decision"])==canonical(expected))
    if mode=="hosted":
        require(contract["model"]==GROQ_MODEL and ledger is not None and
                contract["budget"]==[str(ledger.resolve()),1])
        usage=usage_for(ledger,contract["model"],view)
    else:
        require(ledger is None and contract["model"] is None and contract["budget"] is None)
        require(action==choose_local_task(view))
        usage={"requests":0,"prompt_tokens":0,"completion_tokens":0,"total_tokens":0,"request_sha256":None}
    require(a3["role"]=="A3" and a4["role"]=="A4")
    require(a4["status"]=="insufficient_evidence" and a4["review_required"] is True)
    if action=="stop":
        require(a2["task"] is None and a3=={"role":"A3","status":"not_selected","tool_executions":0,"result":None})
        require(a4["result_sha256"] is None and a4["citation_ids"]==[])
        subject=None
        tool=None
        result=None
        task_hash=None
        result_hash=None
        question="obtain_investigation_evidence"
    else:
        t=next((t for t in tasks if t["id"]==action),None)
        require(t is not None)
        msg={"sender":"A2","recipient":"A3","commit":PIN,"budget":1,"task":t}
        require(a2["task"]==msg and a2["task_sha256"]==digest(msg))
        require(a3["status"]=="executed" and type(a3["tool_executions"]) is int and a3["tool_executions"]==1)
        response=a3["result"]
        require(response["sender"]=="A3" and response["recipient"]=="A4" and response["commit"]==PIN
                and response["task_sha256"]==a2["task_sha256"] and response["tool"]==t["tool"])
        require(digest(response)==a3["result_sha256"]==a4["result_sha256"])
        tool=t["tool"]
        r=response["result"]
        raw=r["links"] if tool==TOOLS[0] else {k:v for k,v in r.items() if k!="kind"}
        require(canonical(verify_result(t,raw,source))==canonical(r))
        require(a4["citation_ids"]==r["citation_ids"])
        subject={"path":SOURCE+t["file"],"source_sha256":t["source_sha256"],
                 "call_lines":[c["line"] for c in t["calls"]]}
        result=({"kind":r["kind"],"dependency_witnesses":len(r["links"]),"citation_ids":r["citation_ids"]}
                if tool==TOOLS[0] else {"kind":r["kind"],"status":r["status"],"observation":r["observation"],
                   "argument_range":r["argument_range"],"citation_ids":r["citation_ids"]})
        task_hash=a2["task_sha256"]
        result_hash=a3["result_sha256"]
        question="assess_dependency_origin_and_sql_semantics" if tool==TOOLS[0] else "assess_query_construction_and_actual_parameter_binding"
    require(a4["question"]==question)
    payload={"schema":SCHEMA,"repository":contract["repository"],"commit":PIN,
             "mode":mode,"model":contract["model"],"goal":contract["goal"],"action":action,
             "tool":tool,"subject":subject,"result":result,"task_sha256":task_hash,
             "result_sha256":result_hash,"baseline_sha256":baseline_sha,
             "view_sha256":contract["view_sha256"],"runtime_sha256":digest(contract["runtime_hashes"]),
             "tool_executions":a3["tool_executions"],"usage":usage,"review_required":True,
             "status":"insufficient_evidence","question":question,
             "limitations":["trusted_local_records_not_attestation","no_vulnerability_verdict",
                            "development_cohort","not_independent_autonomous_agents"]}
    require(len(canonical(payload))<=65536)
    envelope={"payload":payload,"sha256":digest(payload)}
    verify_delegation(envelope,repository=payload["repository"],commit=payload["commit"])
    return envelope


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("checkout","baseline","database"):
        p.add_argument(name,type=Path)
    p.add_argument("--ledger",type=Path)
    p.add_argument("--output",required=True,type=Path)
    a=p.parse_args()
    source=GitEvidence(a.checkout,PIN)
    require(source._git("rev-parse",PIN+":expectedresults-1.2.csv").decode().strip()==LABEL_BLOB)
    names=sorted(select_cohort(source._git("cat-file","blob",LABEL_BLOB)))
    raw=read_bound(a.baseline,16*1024*1024)
    tasks=catalog(json.loads(raw),names,source)
    contract,outputs=read_job(a.database)
    envelope=project(contract,outputs,tasks,source,hashlib.sha256(raw).hexdigest(),a.ledger)
    with a.output.open("x") as f:
        json.dump(envelope,f,indent=2,allow_nan=False)
        f.write("\n")
    print(json.dumps(envelope,indent=2))


if __name__=="__main__":
    main()
