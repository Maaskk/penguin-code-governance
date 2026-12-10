"""Exact accepted synthetic SARIF interoperability: plan, scope, outbox, history.

This does not authorize arbitrary private source export. Only the original
operational acceptance receipt is eligible, and SARIF bytes are independently
reconstructed from its verified bundle. Explicit operator action for any send.
"""
import argparse
from collections import Counter
from contextlib import closing
import json
import os
from pathlib import Path
import re
import sqlite3
import urllib.request
import uuid

from .durable_workflow import digest,encode
from .product_export import project,REPO,TOOLS
from .product_receipt import validate,binding
from .product_runtime import load_bundle,hashfile,private_db
from .defectdojo_adapter import validate_endpoint,NoRedirect
from .defectdojo_scope import get_scope_record
from .defectdojo_reconcile import get_record,ACTIONS

# Exact receipt printed by the accepted 3fe38f3 local operational gate.
ACCEPTED_RECEIPT="04826e7636b9b8be12d9fc18fe6f25add8d901f987206644c13c70587afc5a89"
ACCEPTED_SNAPSHOT="42fd4f531ee3d306038389bf2cf39cefd3fe38dd6f56e0edab7af314904f3d6e"
RC_ACCEPTED_RECEIPT="639f785505fcff3c0c40de414dd7af1a75e3e7944537240a8c566b932de9e914"
MAX_FILE=1024*1024
SCHEMA="appsec.dojo-sarif-plan.v1"
STATES=("in_flight","uncertain_needs_reconciliation","acknowledged_needs_reconciliation")


def require(ok,message="Invalid synthetic SARIF export contract"):
    if not ok:
        raise ValueError(message)


def read(path):
    require(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<=MAX_FILE)
    with path.open("rb") as f:
        raw=f.read(MAX_FILE+1)
    require(len(raw)<=MAX_FILE)
    return raw


def load_rc_fixture(job,tool):
    """Admit only the operator-accepted RC's exact synthetic core bundle.

    All original outbox, scope and reconciliation checks still apply.
    New/private repositories are not eligible merely by using a similar name.
    """
    from benchmark.rc_ecosystem_retry import load_core
    from .workspace_recovery import private_dir, private_file
    job=private_dir(job)
    require(tool in TOOLS)
    receipt=private_file(job/"receipt.json",MAX_FILE)
    require(hashfile(receipt)==RC_ACCEPTED_RECEIPT,"Unapproved RC export receipt")
    old,trace,item,report=load_core(job)
    require(old["job"]=="c63db3c07bdb47939057e8454fee0f13"
            and item["head"]=="14ac375311632c338591d86cba836b8a78198ab9",
            "Unexpected RC fixture identity")
    collect=trace["collect"]
    folder=private_dir(job/"worker"/old["job"]/collect["artifact_directory"]/"ordinary")
    verified=load_bundle(folder/"bundle.zip",REPO,item["head"])
    require(verified==report,"Detached RC report differs from verified bundle")
    # Verify the stored publication of these core findings. Companion rows
    # remain separate; never export dependency or restricted scanner data.
    with closing(sqlite3.connect((job/"workspace.db").as_uri()+"?mode=ro",uri=True)) as db:
        row=db.execute("SELECT body FROM reports WHERE id=?",(collect["report_id"],)).fetchone()
        require(row is not None,"Original admitted report missing")
        admitted=json.loads(row[0])
        from .product_receipt import digest as body_digest
        require(body_digest(admitted)==collect["report_sha"],"Admitted RC report changed")
        require(admitted["repo"]==REPO and admitted["commit"]==item["head"]
                and admitted["tools"][tool]==verified["tools"][tool]
                and admitted["coverage"][tool]==verified["coverage"][tool]
                and [x for x in admitted["findings"] if x["tool"]==tool]==
                    [x for x in verified["findings"] if x["tool"]==tool],
                "Admitted scanner evidence differs")
    raw=encode(project(verified,tool))
    count=len(json.loads(raw)["runs"][0]["results"])
    require(count>0 and len(raw)<=MAX_FILE,"Nonempty synthetic projection required")
    return {"repository":REPO,"commit":item["head"],"receipt":RC_ACCEPTED_RECEIPT,
            "report_binding":binding(verified),"tool":tool,"artifact_sha256":digest(raw),
            "expected_test_type":tool+" Scan (SARIF)","observations":count},raw


def load_fixture(job,tool):
    job=Path(job).absolute()
    require(job.is_dir() and not job.is_symlink() and not job.stat().st_mode&0o077 and tool in TOOLS)
    if (job/"registry.json").exists():
        return load_rc_fixture(job,tool)
    folder=job/"review_introduced/ordinary";exports=job/"dojo-dry-run"
    require(all(p.is_dir() and not p.is_symlink() for p in (job/"review_introduced",folder,exports)))
    envelope=json.loads(read(folder/"receipt.json"))
    require(envelope["sha256"]==ACCEPTED_RECEIPT,"Only the accepted synthetic receipt is authorized")
    body=envelope["receipt"]
    require(body["repo"]==REPO and body["snapshot"]==ACCEPTED_SNAPSHOT)
    bundle=folder/"bundle.zip"
    require(bundle.is_file() and not bundle.is_symlink() and hashfile(bundle)==body["bundle_sha256"])
    report=load_bundle(bundle,REPO,body["commit"])
    validate(envelope,report)
    raw=encode(project(report,tool))
    doc=json.loads(raw)
    count=len(doc["runs"][0]["results"])
    require(count>0 and len(raw)<=MAX_FILE,"Nonempty accepted tool projection required")
    plan=json.loads(read(exports/"plan.json"))
    record={"file":tool+".sarif","sha256":digest(raw),"tool":tool,
            "expected_test_type":tool+" (SARIF)","observations":count}
    require(plan["schema"]=="appsec.dojo-product-dry-run.v1" and plan["commit"]==body["commit"]
            and plan["report_binding"]==binding(report) and record in plan["files"]
            and read(exports/record["file"])==raw,"Export differs from accepted projection")
    # The historic dry-run label is preserved above; the actual importer
    # derives "{driver name} Scan (SARIF)" for these simple driver names.
    return {"repository":REPO,"commit":body["commit"],"receipt":ACCEPTED_RECEIPT,
            "report_binding":binding(report),"tool":tool,"artifact_sha256":record["sha256"],
            "expected_test_type":tool+" Scan (SARIF)","observations":count},raw


def positive(n):
    return type(n) is int and 0<n<=2**63-1


def name(s):
    return isinstance(s,str) and 1<=len(s)<=160 and s.strip()==s and all(32<=ord(c)<127 for c in s)


def build_plan(job,tool,product,product_name,engagement,engagement_name,operation="import",test=None):
    require(positive(product) and positive(engagement) and name(product_name) and name(engagement_name))
    require((operation=="import" and test is None) or (operation=="reimport" and positive(test)))
    fixture,raw=load_fixture(job,tool)
    fields={"scan_type":"SARIF","minimum_severity":"Info","verified":"false","active":"true",
            "close_old_findings":"false","close_old_findings_product_scope":"false",
            "auto_create_context":"false","do_not_reactivate":"true","background_import":"false",
            "commit_hash":fixture["commit"]}
    if operation=="import":
        fields.update(engagement=str(engagement),test_title="Penguin synthetic "+tool)
    else:
        fields["test"]=str(test)
    body=dict(fixture,schema=SCHEMA,product=product,product_name=product_name,engagement=engagement,
              engagement_name=engagement_name,operation=operation,test=test,fields=fields,
              review_required=True,private_repository_export=False)
    return {"payload":body,"sha256":digest(encode(body))},raw


def rebuild(job,plan):
    p=plan["payload"]
    expected,raw=build_plan(job,p["tool"],p["product"],p["product_name"],p["engagement"],
                            p["engagement_name"],p["operation"],p["test"])
    require(plan==expected,"Changed export plan")
    return p,raw


def credentials(base,token):
    base=validate_endpoint(base)
    require(isinstance(token,str) and bool(token) and all(33<=ord(c)<=126 for c in token))
    return base


def scope_check(base,token,p,read_scope=get_scope_record,*,test_override=None):
    base=credentials(base,token)
    reads=0
    def fetch(kind,ident):
        nonlocal reads
        reads+=1
        row=read_scope(base,token,kind,ident)
        require(type(row["id"]) is int and row["id"]==ident,"Destination ID mismatch")
        return row
    product=fetch("products",p["product"])
    require(product["name"]==p["product_name"],"Destination product name mismatch")
    engagement=fetch("engagements",p["engagement"])
    require(engagement["name"]==p["engagement_name"] and type(engagement["product"]) is int
            and engagement["product"]==p["product"],"Destination engagement mismatch")
    test=p["test"] if test_override is None else test_override
    if test is not None:
        row=fetch("tests",test)
        require(type(row["engagement"]) is int and row["engagement"]==p["engagement"]
                and positive(row["test_type"]),"Destination test scope mismatch")
        kind=fetch("test_types",row["test_type"])
        require(kind["name"]==p["expected_test_type"],"Destination SARIF test type mismatch")
    return {"status":"scope_verified","remote_reads":reads,"remote_writes":0,
            "product":p["product"],"engagement":p["engagement"],"test":test,
            "expected_test_type":p["expected_test_type"],"review_required":True}


def transport(base,token,plan,raw):
    p=plan["payload"]
    boundary="penguin-"+uuid.uuid4().hex
    parts=[]
    for k,v in p["fields"].items():
        require(re.fullmatch(r"[a-z_]+",k) and isinstance(v,str) and "\r" not in v and "\n" not in v)
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
    parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{p["tool"]}.sarif"\r\nContent-Type: application/json\r\n\r\n'.encode()+raw+b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode())
    endpoint=base+"/api/v2/"+("import-scan/" if p["operation"]=="import" else "reimport-scan/")
    request=urllib.request.Request(endpoint,data=b"".join(parts),headers={
        "Authorization":"Token "+token,"Content-Type":"multipart/form-data; boundary="+boundary,
        "Accept":"application/json"},method="POST")
    with urllib.request.build_opener(NoRedirect,urllib.request.ProxyHandler({})).open(request,timeout=60) as reply:
        data=reply.read(MAX_FILE+1)
    require(len(data)<=MAX_FILE)
    return json.loads(data)


def key_for(base,p):
    # Changing a destination display name cannot silently permit another import.
    return digest(encode({"destination":base,"product":p["product"],"engagement":p["engagement"],
                         "tool":p["tool"],"artifact":p["artifact_sha256"],"operation":p["operation"],"test":p["test"]}))


def table(db):
    db.execute("""CREATE TABLE IF NOT EXISTS sarif_outbox (
        id TEXT PRIMARY KEY, plan_sha256 TEXT NOT NULL, status TEXT NOT NULL, response BLOB)""")


def prior(db,key,plan):
    row=db.execute("SELECT plan_sha256,status,response FROM sarif_outbox WHERE id=?",(key,)).fetchone()
    if row is None:
        return None
    checksum,status,raw=row
    require(checksum==plan["sha256"] and status in STATES,"Existing outbox contract differs")
    return {"job":key,"status":status,"response":json.loads(raw) if raw else None,"replayed":True,
            "remote_write_attempts_this_invocation":0,"review_required":True}


def send_once(database,base,token,job,plan,*,read_scope=get_scope_record,send=transport):
    base=credentials(base,token)
    p,raw=rebuild(job,plan)
    path=private_db(Path(database).absolute())
    key=key_for(base,p)
    with closing(sqlite3.connect(path,timeout=15)) as db:
        db.execute("PRAGMA synchronous=FULL")
        with db:
            db.execute("BEGIN IMMEDIATE");table(db)
            r=prior(db,key,plan)
            if r is not None:
                return r
        scope=scope_check(base,token,p,read_scope)
        with db:
            db.execute("BEGIN IMMEDIATE")
            r=prior(db,key,plan)
            if r is not None:
                return r
            db.execute("INSERT INTO sarif_outbox VALUES (?,?,'in_flight',NULL)",(key,plan["sha256"]))
        try:
            response=send(base,token,plan,raw)
            tid=response.get("test_id");eid=response.get("engagement_id");iid=response.get("test_import_id")
            require(positive(tid) and type(eid) is int and eid==p["engagement"] and
                    (p["test"] is None or tid==p["test"]) and (iid is None or positive(iid)))
            ack={"test_id":tid,"engagement_id":eid,"test_import_id":iid,
                 "background_import":response.get("background_import") is True}
            status="acknowledged_needs_reconciliation"
        except Exception:
            ack=None;status="uncertain_needs_reconciliation"
        with db:
            require(db.execute("UPDATE sarif_outbox SET status=?,response=? WHERE id=? AND status='in_flight'",
                               (status,encode(ack) if ack else None,key)).rowcount==1)
    return {"job":key,"status":status,"response":ack,"replayed":False,
            "remote_write_attempts_this_invocation":1,"scope":scope,"review_required":True}


def reconcile(database,base,token,job,plan,*,read_scope=get_scope_record,read_import=get_record):
    base=credentials(base,token)
    p,_=rebuild(job,plan)
    path=Path(database).absolute()
    require(path.is_file() and not path.is_symlink() and not path.stat().st_mode&0o077,"Private outbox required")
    key=key_for(base,p)
    with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True)) as db:
        db.execute("PRAGMA query_only=ON")
        saved=prior(db,key,plan)
    require(saved is not None,"Unknown export job")
    result={"job":key,"outbox_status":saved["status"],"status":"manual_reconciliation_required",
            "remote_writes":0,"retry_authorized":False,"review_required":True}
    ack=saved["response"]
    if (saved["status"]!="acknowledged_needs_reconciliation" or not ack
            or ack.get("background_import") is not False or not positive(ack.get("test_import_id"))):
        return dict(result,reason="no_bound_import_history",remote_reads=0)
    tid=ack["test_id"];iid=ack["test_import_id"]
    try:
        require(positive(tid) and ack["engagement_id"]==p["engagement"] and (p["test"] is None or p["test"]==tid))
        scope=scope_check(base,token,p,read_scope,test_override=tid)
        record=read_import(base,token,"test_imports",iid)
        require(type(record["id"]) is int and record["id"]==iid and type(record["test"]) is int and record["test"]==tid
                and record["commit_hash"]==p["commit"] and record["type"]==p["operation"])
        actions=record["test_import_finding_action_set"]
        require(isinstance(actions,list) and len(actions)<=10000)
        counts=Counter()
        identities={kind:[] for kind in ACTIONS.values()}
        seen=set()
        for row in actions:
            finding=row["finding"]
            require(positive(finding) and finding not in seen and row["action"] in ACTIONS,
                    "Repeated or invalid import finding action")
            seen.add(finding)
            action=ACTIONS[row["action"]]
            counts[action]+=1
            identities[action].append(finding)
        counts={v:counts[v] for v in ACTIONS.values()}
        identity_digests={kind:digest(encode(sorted(ids))) for kind,ids in identities.items()}
        return dict(result,status="unexpected_lifecycle_actions" if counts["closed"] or counts["reactivated"]
                    else "bound_history_observed",test_id=tid,test_import_id=iid,action_counts=counts,
                    action_identity_sha256=identity_digests,remote_reads=scope["remote_reads"]+1,remote_metadata_not_artifact_attestation=True)
    except Exception:
        return dict(result,reason="remote_history_unavailable_or_mismatch",remote_reads=None)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--job",type=Path,required=True)
    p.add_argument("--tool",choices=TOOLS,required=True)
    p.add_argument("--product",type=int,required=True);p.add_argument("--product-name",required=True)
    p.add_argument("--engagement",type=int,required=True);p.add_argument("--engagement-name",required=True)
    p.add_argument("--operation",choices=("import","reimport"),default="import")
    p.add_argument("--test",type=int)
    p.add_argument("--outbox",type=Path)
    group=p.add_mutually_exclusive_group()
    group.add_argument("--check-scope",action="store_true")
    group.add_argument("--send",action="store_true")
    group.add_argument("--reconcile",action="store_true")
    a=p.parse_args()
    os.umask(0o077)
    plan,_=build_plan(a.job,a.tool,a.product,a.product_name,a.engagement,a.engagement_name,a.operation,a.test)
    if not (a.check_scope or a.send or a.reconcile):
        result={"status":"dry_run","plan":plan,"remote_writes":0,"remote_reads":0}
    else:
        require(os.getenv("APPSEC_DOJO_PUBLIC_EXPORT_CONSENT")=="yes","Explicit synthetic export consent required")
        base,token=os.environ["APPSEC_DOJO_BASE_URL"],os.environ["APPSEC_DOJO_TOKEN"]
        if a.check_scope:
            result=scope_check(base,token,plan["payload"])
        else:
            require(a.outbox is not None,"Explicit private outbox required")
            result=(send_once if a.send else reconcile)(a.outbox,base,token,a.job,plan)
    print(json.dumps(result,indent=2))
    return 0 if result["status"] in ("dry_run","scope_verified","acknowledged_needs_reconciliation","bound_history_observed") else 2


if __name__=="__main__":
    raise SystemExit(main())
