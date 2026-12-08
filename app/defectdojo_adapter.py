"""Explicit, non-closing DefectDojo v2 export and once-only local outbox.

The initial adapter accepts only the exact archived PUBLIC SQL Semgrep report.
No private repository upload, automatic scope creation, closure, or reactivation.
Operator must provision a correctly scoped Test/Engagement in their instance.
"""
import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import urllib.parse
import urllib.request
import uuid

from .sql_role_control import recorded_scan
from .sqli_benchmark import PIN, RULES, normalized_path
from .sqli_audit import ARTIFACT_SHA256, POLICY_SHA256
from .sql_selection import digest, canonical
from .evidence_memory import private_path, require

SCHEMA="appsec.defectdojo-outbox.v1"


def build_plan(raw, operation, engagement, test=None):
    require(hashlib.sha256(raw).hexdigest()==ARTIFACT_SHA256)
    require(operation in ("import","reimport") and type(engagement) is int and engagement>0)
    require((operation=="reimport" and type(test) is int and test>0) or (operation=="import" and test is None))
    doc=json.loads(raw)
    require(isinstance(doc.get("errors"),list) and not doc["errors"] and not doc.get("skipped_rules"))
    scanned=[normalized_path(p) for p in doc["paths"]["scanned"]]
    require(len(scanned)==len(set(scanned))==100)
    require(isinstance(doc["results"],list) and len(doc["results"])==130)
    for row in doc["results"]:
        require(normalized_path(row["path"]) in scanned and row["check_id"].rsplit(".",1)[-1] in RULES)
    fields={"scan_type":"Semgrep JSON Report","minimum_severity":"Info",
            "active":"true","verified":"false","close_old_findings":"false",
            "auto_create_context":"false","do_not_reactivate":"true","background_import":"false",
            "commit_hash":PIN}
    if operation=="import":
        fields.update(engagement=str(engagement),test_title="Penguin public OWASP SQL development")
    else:
        fields["test"]=str(test)
    payload={"schema":SCHEMA,"repository":"OWASP-Benchmark/BenchmarkJava",
             "commit":PIN,"policy_sha256":POLICY_SHA256,"artifact_sha256":ARTIFACT_SHA256,
             "coverage":"100_file_development_cohort","operation":operation,"engagement":engagement,
             "test":test,"fields":fields,"raw_alerts":len(doc["results"]),
             "review_required":True}
    return {"payload":payload,"sha256":digest(payload)}


def validate_endpoint(base):
    u=urllib.parse.urlsplit(base)
    require(u.scheme in ("https","http") and bool(u.hostname) and not u.username and not u.password
            and not u.query and not u.fragment and u.path in ("","/"))
    require(u.scheme=="https" or u.hostname in ("localhost","127.0.0.1","::1"))
    return base.rstrip("/")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def transport(base, token, plan, raw):
    p=plan["payload"]
    endpoint=base+"/api/v2/"+("import-scan/" if p["operation"]=="import" else "reimport-scan/")
    boundary="penguin-"+uuid.uuid4().hex
    parts=[]
    for key,value in p["fields"].items():
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n{value}\r\n'.encode())
    parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="semgrep.json"\r\nContent-Type: application/json\r\n\r\n'.encode()+raw+b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode())
    request=urllib.request.Request(endpoint,data=b"".join(parts),headers={
        "Authorization":"Token "+token,"Content-Type":"multipart/form-data; boundary="+boundary,
        "Accept":"application/json"},method="POST")
    with urllib.request.build_opener(NoRedirect,urllib.request.ProxyHandler({})).open(request,timeout=60) as response:
        data=response.read(1024*1024+1)
    require(len(data)<=1024*1024)
    return json.loads(data)


def send_once(database,base,token,plan,raw,send=transport,*,product=None,scope_read=None):
    base=validate_endpoint(base)
    p=plan["payload"]
    require(plan==build_plan(raw,p["operation"],p["engagement"],p["test"]))
    require(isinstance(token,str) and bool(token) and not any(ord(c)<33 or ord(c)>126 for c in token))
    # The production transport always requires a pre-verified destination hierarchy.
    if send is transport:
        require(type(product) is int and product>0)
    if product is not None:
        from .defectdojo_scope import verify_scope, get_scope_record
        verify_scope(base,token,plan,product,read=scope_read or get_scope_record)
    # One job per destination and exact plan. Never retry ambiguous outcomes.
    path=private_path(database,create=True)
    key=digest({"destination":base,"plan":plan["sha256"]})
    with closing(sqlite3.connect(path,timeout=15)) as db:
        db.execute("PRAGMA synchronous=FULL")
        with db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS outbox (id TEXT PRIMARY KEY,status TEXT NOT NULL,response BLOB)")
            previous=db.execute("SELECT status,response FROM outbox WHERE id=?",(key,)).fetchone()
            if previous:
                return {"job":key,"status":previous[0],"response":json.loads(previous[1]) if previous[1] else None,"replayed":True}
            db.execute("INSERT INTO outbox VALUES (?,'in_flight',NULL)",(key,))
        try:
            response=send(base,token,plan,raw)
            tid=response.get("test_id")
            eid=response.get("engagement_id")
            require(type(tid) is int and tid>0 and type(eid) is int and eid==p["engagement"])
            require(p["test"] is None or p["test"]==tid)
            iid=response.get("test_import_id")
            require(iid is None or type(iid) is int and iid>0)
            # Acknowledgement is not an assertion of lifecycle completion.
            result={"test_id":tid,"engagement_id":eid,"test_import_id":iid,
                    "background_import":response.get("background_import") is True}
            status="acknowledged_needs_reconciliation"
        except Exception:
            result=None
            status="uncertain_needs_reconciliation"
        with db:
            require(db.execute("UPDATE outbox SET status=?,response=? WHERE id=? AND status='in_flight'",
                      (status,canonical(result) if result else None,key)).rowcount==1)
    return {"job":key,"status":status,"response":result,"replayed":False}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("artifact",type=Path)
    p.add_argument("--operation",choices=("import","reimport"),default="import")
    p.add_argument("--engagement",required=True,type=int)
    p.add_argument("--test",type=int)
    p.add_argument("--product",type=int,help="Explicit existing product ID required for --send")
    p.add_argument("--check-scope",action="store_true",help="Read-only destination verification")
    p.add_argument("--output",type=Path)
    p.add_argument("--send",action="store_true")
    p.add_argument("--outbox",type=Path)
    a=p.parse_args()
    raw=recorded_scan(a.artifact)
    plan=build_plan(raw,a.operation,a.engagement,a.test)
    if a.output:
        with a.output.open("x") as f:
            json.dump(plan,f,indent=2)
    if a.send or a.check_scope:
        require(not (a.send and a.check_scope))
        require(type(a.product) is int and a.product>0 and os.getenv("APPSEC_DOJO_PUBLIC_EXPORT_CONSENT")=="yes")
        base,token=os.environ["APPSEC_DOJO_BASE_URL"],os.environ["APPSEC_DOJO_TOKEN"]
        if a.send:
            require(a.outbox is not None)
            result=send_once(a.outbox,base,token,plan,raw,product=a.product)
        else:
            from .defectdojo_scope import verify_scope
            result=verify_scope(base,token,plan,a.product)
    else:
        result={"status":"dry_run","plan":plan,"network_requests":0}
    print(json.dumps(result,indent=2))
    return 0 if result["status"] in ("dry_run","acknowledged_needs_reconciliation","scope_verified") else 2


if __name__=="__main__":
    raise SystemExit(main())
