"""Read-only inspection of an exact acknowledged DefectDojo import.

No latest-record guessing, retries, or remote writes. A missing import ID
leaves the outcome uncertain. Server metadata is not artifact attestation.
"""
import argparse
from collections import Counter
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import urllib.request

from .defectdojo_adapter import build_plan,validate_endpoint,NoRedirect
from .sql_role_control import recorded_scan
from .sql_selection import digest
from .evidence_memory import private_path,require

STATES=("acknowledged_needs_reconciliation","uncertain_needs_reconciliation","in_flight")
ACTIONS={"N":"created","C":"closed","R":"reactivated","U":"untouched"}


def get_record(base,token,resource,identity):
    require(resource in ("tests","test_imports") and type(identity) is int and identity>0)
    require(isinstance(token,str) and bool(token) and all(33<=ord(c)<=126 for c in token))
    req=urllib.request.Request(base+f"/api/v2/{resource}/{identity}/",
        headers={"Authorization":"Token "+token,"Accept":"application/json"},method="GET")
    with urllib.request.build_opener(NoRedirect,urllib.request.ProxyHandler({})).open(req,timeout=30) as reply:
        data=reply.read(1024*1024+1)
    require(len(data)<=1024*1024)
    return json.loads(data)


def inspect(database,base,token,plan,raw,read=get_record):
    base=validate_endpoint(base)
    p=plan["payload"]
    require(plan==build_plan(raw,p["operation"],p["engagement"],p["test"]))
    key=digest({"destination":base,"plan":plan["sha256"]})
    path=private_path(database)
    with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True)) as db:
        db.execute("PRAGMA query_only=ON")
        row=db.execute("SELECT status,response FROM outbox WHERE id=?",(key,)).fetchone()
    require(row is not None and row[0] in STATES)
    status,body=row
    result={"schema":"appsec.defectdojo-reconciliation.v1","job":key,"outbox_status":status,
            "status":"manual_reconciliation_required","remote_reads":0,"remote_writes":0,
            "retry_authorized":False,"review_required":True,"artifact_sha256":p["artifact_sha256"],
            "limitations":["remote_metadata_not_artifact_attestation","no_automatic_retry_or_closure"]}
    if status!="acknowledged_needs_reconciliation":
        return dict(result,reason="no_bound_remote_acknowledgement")
    ack=json.loads(body)
    require(ack["engagement_id"]==p["engagement"] and type(ack["test_id"]) is int and ack["test_id"]>0)
    require(p["test"] is None or p["test"]==ack["test_id"])
    tid,iid=ack["test_id"],ack["test_import_id"]
    if iid is None:
        return dict(result,reason="no_bound_import_history_id",test_id=tid)
    require(type(iid) is int and iid>0)
    try:
        result["remote_reads"]+=1
        test=read(base,token,"tests",tid)
        require(type(test["id"]) is int and test["id"]==tid and type(test["engagement"]) is int and test["engagement"]==p["engagement"])
        result["remote_reads"]+=1
        imported=read(base,token,"test_imports",iid)
        require(type(imported["id"]) is int and imported["id"]==iid and type(imported["test"]) is int and imported["test"]==tid)
        require(imported["commit_hash"]==p["commit"])
        require(imported["type"]==p["operation"])
        rows=imported["test_import_finding_action_set"]
        require(isinstance(rows,list) and len(rows)<=10000)
        counts=Counter()
        for r in rows:
            require(type(r["finding"]) is int and r["finding"]>0 and r["action"] in ACTIONS)
            counts[ACTIONS[r["action"]]]+=1
        counts={v:counts[v] for v in ACTIONS.values()}
        return dict(result,status="unexpected_lifecycle_actions" if counts["closed"] or counts["reactivated"] else
                    "bound_history_observed",test_id=tid,test_import_id=iid,action_counts=counts)
    except Exception:
        return dict(result,reason="remote_history_unavailable_or_mismatch")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("artifact",type=Path)
    p.add_argument("outbox",type=Path)
    p.add_argument("--engagement",type=int,required=True)
    p.add_argument("--operation",choices=("import","reimport"),default="import")
    p.add_argument("--test",type=int)
    p.add_argument("--read-remote",action="store_true",required=True)
    a=p.parse_args()
    require(os.getenv("APPSEC_DOJO_PUBLIC_EXPORT_CONSENT")=="yes")
    raw=recorded_scan(a.artifact)
    result=inspect(a.outbox,os.environ["APPSEC_DOJO_BASE_URL"],os.environ["APPSEC_DOJO_TOKEN"],
        build_plan(raw,a.operation,a.engagement,a.test),raw)
    print(json.dumps(result,indent=2))
    return 0 if result["status"]=="bound_history_observed" else 2

if __name__=="__main__":
    raise SystemExit(main())
