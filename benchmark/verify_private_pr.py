"""Read-only cross-check of an admitted PR against its independently loaded job.

Run on the trusted operator machine with the workspace stopped/quiescent.
Never prints source, paths inside reports, credentials, raw findings or raw
receipts. No network, scanners, admission, or automatic security decision.
"""
import argparse
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sqlite3

from app.product_pr import load_completed
from app.product_receipt import encode, binding, validate
from app.pr_remote import scope, currentness_receipt
from app.trusted_pr import minimal_metadata, worker_environment
from app.workspace_recovery import private_file, inspect, connect_read, file_identity


def require(ok,message):
    if not ok:
        raise ValueError(message)


def historical(dossier, raw, checksum):
    require(isinstance(raw,str) and 0<len(raw)<=4096,"Currentness receipt size")
    doc=json.loads(raw)
    expected=scope(dossier["pr"])
    template=currentness_receipt(expected,minimal_metadata(expected))
    stamp=doc["checked_at"]
    require(isinstance(stamp,str) and re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?\+00:00",stamp),
        "Invalid historical UTC timestamp")
    checked=datetime.fromisoformat(stamp)
    require(checked<=datetime.now(timezone.utc),"Historical receipt is future dated")
    template["checked_at"]=stamp
    require(encode(doc)==encode(template) and raw==encode(doc).decode()
            and hashlib.sha256(encode(doc)).hexdigest()==checksum,
            "Historical receipt differs from bound identity")
    return stamp


def verify_admission(job,database,repo,number,head,review_id):
    require(re.fullmatch(r"[0-9a-f]{64}",review_id),"Exact workspace review ID required")
    database=private_file(database)
    require(database.stat().st_nlink==1,"Workspace aliases another file")
    require(not any(Path(str(database)+s).exists() for s in ("-wal","-shm","-journal")),
            "Quiescent standalone database required")
    original=file_identity(database)
    counts=inspect(database)["table_counts"]
    with worker_environment():
        dossier,reports=load_completed(job,repo,number,head)
    require(hashlib.sha256(encode(dossier)).hexdigest()==review_id,
            "Job and workspace review identity differ")
    require(dossier["review_required"] is True and dossier["production_approved"] is False
            and dossier.get("synthetic_secret_policy") is False,
            "Expected private non-synthetic review")
    summary={}
    with closing(connect_read(database)) as db:
        db.execute("BEGIN")
        row=db.execute("SELECT repo,number,head,restricted_run,ordinary_run,body FROM pr_reviews WHERE id=?",
                       (review_id,)).fetchone()
        require(row is not None and row[:3]==(repo,number,head),"Workspace PR scope differs")
        run_ids={"restricted":row[3],"ordinary":row[4]}
        require(len(set(run_ids.values()))==2 and all(re.fullmatch(r"[0-9a-f]{24}",k)
                   for k in run_ids.values()),"Report run identities differ")
        expected=dict(dossier,id=review_id,run_ids=run_ids,admission="trusted_local_operator",
                      remote_attestation=False)
        require(row[5]==encode(expected).decode(),"Stored dossier differs")
        for label,key in run_ids.items():
            report,envelope=reports[label]
            data=db.execute("SELECT body FROM reports WHERE id=?",(key,)).fetchone()
            require(data is not None,"Admitted report missing")
            stored=json.loads(data[0])
            require(hashlib.sha256(json.dumps(stored,sort_keys=True).encode()).hexdigest()[:24]==key
                    and binding(stored)==binding(report),"Stored report binding differs")
            validate(envelope,stored)
            receipt=db.execute("SELECT body,publisher FROM product_reviews WHERE run=? AND digest=?",
                               (key,envelope["sha256"])).fetchone()
            require(receipt==(encode(envelope).decode(),"local-pr-operator"),
                    "Admitted product receipt differs")
            r=dossier["reports"][label]
            summary[label]={k:r[k] for k in ("observations","cases","deferred_cases","tools")}
            summary[label]["run_id"]=key
        rows=db.execute("SELECT digest,body FROM pr_currentness WHERE pr_review=? ORDER BY rowid LIMIT 1001",
                        (review_id,)).fetchall()
        require(1<=len(rows)<=1000,"Historical currentness evidence missing or exceeds budget")
        times=[historical(dossier,body,checksum) for checksum,body in rows]
        events=db.execute("SELECT count(*) FROM events WHERE run IN (?,?)",
                          (run_ids["restricted"],run_ids["ordinary"])).fetchone()[0]
    require(file_identity(database)==original and not any(
        Path(str(database)+s).exists() for s in ("-wal","-shm","-journal")),"Workspace changed during audit")
    return {"schema":"appsec.private-pr-admission-audit.v1","status":"verified",
            "workspace_review_id":review_id,"pr":scope(dossier["pr"]),
            "merge_base":dossier["pr"]["merge_base"],"reports":summary,
            "scope":dossier["scope"],"selected_secret_execution":dossier["selected_secret_execution"],
            "historical_currentness_receipts":len(times),"last_recorded_check":max(times),
            "human_events":events,"workspace_table_counts":counts,"database_unchanged":True,
            "original_scanner_invocations":sum(x["scanner_invocations"] for x in dossier["scope"].values()),
            "new_scanner_invocations":0,"remote_reads":0,"external_writes":0,"model_requests":0,
            "production_approved":False,"remote_attestation":False,"review_required":True,
            "limitations":["historical_not_live_currentness","local_consistency_not_attestation",
                           "selected_secret_scope_only","no_automatic_closure_or_merge"]}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--job",type=Path,required=True)
    p.add_argument("--database",type=Path,required=True)
    p.add_argument("--repo",required=True)
    p.add_argument("--number",type=int,required=True)
    p.add_argument("--head",required=True)
    p.add_argument("--review-id",required=True)
    a=p.parse_args()
    try:
        r=verify_admission(a.job,a.database,a.repo,a.number,a.head,a.review_id)
    except Exception as exc:
        r={"status":"incomplete","reason":type(exc).__name__,"production_approved":False}
    print(json.dumps(r,indent=2))
    return 0 if r["status"]=="verified" else 2


if __name__=="__main__":
    raise SystemExit(main())
