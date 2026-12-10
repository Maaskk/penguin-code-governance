"""Read-only independent audit of the completed synthetic Dojo lifecycle.

Reconstruct the exact six plans and outbox keys from accepted SARIF bytes.
Compare saved history/action identities and acknowledged import IDs. Optional
local runtime binding checks use Docker inspection and unauthenticated HTTP,
not a token issuance or a repeated export. Historical evidence is not a new
authenticated read of current findings.
"""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import re

from app.dojo_install import bound_plan, read_json, MAX_PLAN
from app.dojo_live_acceptance import live_instance, names, api, lifecycle_folder, original_lifecycle_digest
from app.dojo_pilot import local_endpoint
from app.product_dojo import (TOOLS,build_plan,load_fixture,key_for,prior,positive,
                              encode,digest,reconcile,ACCEPTED_RECEIPT,RC_ACCEPTED_RECEIPT)
from app.workspace_recovery import private_dir,private_file,connect_read,file_identity

ACTIONS=("created","untouched","closed","reactivated")
HASH=re.compile(r"[a-f0-9]{64}")
EMPTY=digest(encode([]))
ACK="acknowledged_needs_reconciliation"


def require(ok,message):
    if not ok:
        raise ValueError(message)


def quiet(path):
    require(path.stat().st_nlink==1 and not any(
        Path(str(path)+suffix).exists() for suffix in ("-wal","-shm","-journal")),
        "Independent quiescent outbox required")


def lifecycle(job,base,saved,outbox):
    base=local_endpoint(base)
    outbox=private_file(outbox,16*1024*1024)
    quiet(outbox)
    identity=file_identity(outbox)
    product,engagement=(saved["scope"][k] for k in ("products","engagements"))
    scope=(product["id"],product["name"],engagement["id"],engagement["name"])
    require(all(positive(x) for x in (scope[0],scope[2])),"Invalid bound scope")
    doc=saved["lifecycle"]
    require(doc["schema"]=="appsec.dojo-local-pilot.v1"
            and doc["status"]=="synthetic_lifecycle_verified"
            and doc["remote_writes_attempted"]==6 and doc["production_approved"] is False
            and doc["review_required"] is True and len(doc["steps"])==6,
            "Expected initial completed six-operation lifecycle")
    artifacts=[]
    initial=[]
    for tool in TOOLS:
        fixture,_=load_fixture(job,tool)
        artifacts.append({k:fixture[k] for k in ("tool","artifact_sha256","observations")})
        initial.append(build_plan(job,tool,*scope)[0])
    require(saved["accepted_artifacts"]==artifacts
            and doc["plans"]==[{"tool":p["payload"]["tool"],"sha256":p["sha256"],
                               "observations":p["payload"]["observations"]} for p in initial],
            "Initial artifact or plan inventory differs")
    tests={}
    imports=set()
    keys=set()
    first_digests={}
    output=[]
    with closing(connect_read(outbox)) as db:
        db.execute("BEGIN")
        require(db.execute("PRAGMA integrity_check(1)").fetchone()==("ok",),
                "Outbox integrity failure")
        require(db.execute("SELECT count(*) FROM sarif_outbox").fetchone()==(6,),
                "Expected exactly six outbox reservations")
        for index,step in enumerate(doc["steps"]):
            tool=TOOLS[index%len(TOOLS)]
            operation="import" if index<len(TOOLS) else "reimport"
            plan=initial[index] if operation=="import" else build_plan(
                job,tool,*scope,"reimport",tests[tool])[0]
            p=plan["payload"]
            key=key_for(base,p)
            require(key not in keys and step["tool"]==tool and step["operation"]==operation
                    and step["plan_sha256"]==plan["sha256"]
                    and step["outbox_status"]==ACK and step["replayed"] is False
                    and step["replay_zero_writes"] is True,"Lifecycle plan or replay differs")
            keys.add(key)
            row=prior(db,key,plan)
            require(row is not None and row["status"]==ACK and row["replayed"] is True,
                    "Missing acknowledged outbox reservation")
            ack=row["response"]
            tid,iid=ack["test_id"],ack["test_import_id"]
            require(positive(tid) and positive(iid) and iid not in imports
                    and ack=={"test_id":tid,"engagement_id":scope[2],
                             "test_import_id":iid,"background_import":False},
                    "Outbox acknowledgement differs")
            imports.add(iid)
            h=step["history"]
            require(h["job"]==key and h["outbox_status"]==ACK
                    and h["status"]=="bound_history_observed" and h["test_id"]==tid
                    and h["test_import_id"]==iid and h["remote_writes"]==0
                    and h["retry_authorized"] is False and h["review_required"] is True
                    and h["remote_metadata_not_artifact_attestation"] is True,
                    "Stored reconciliation differs")
            expected={k:0 for k in ACTIONS}
            action="created" if operation=="import" else "untouched"
            expected[action]=p["observations"]
            ids=h["action_identity_sha256"]
            require(h["action_counts"]==expected and set(ids)==set(ACTIONS)
                    and all(isinstance(v,str) and HASH.fullmatch(v) for v in ids.values())
                    and all(ids[k]==EMPTY for k in ACTIONS if k!=action)
                    and ids[action]!=EMPTY,"Unexpected finding actions")
            if operation=="import":
                require(tid not in tests.values(),"Duplicate initial test ID")
                tests[tool]=tid
                first_digests[tool]=ids[action]
            else:
                require(tid==tests[tool] and ids[action]==first_digests[tool]
                        and step["finding_identity_preserved"] is True,
                        "Reimport finding identity differs")
            output.append({"tool":tool,"operation":operation,"test_id":tid,
                           "test_import_id":iid,"observations":p["observations"],
                           "finding_identity_sha256":ids[action],
                           "plan_sha256":plan["sha256"]})
    quiet(outbox)
    require(file_identity(outbox)==identity,"Outbox changed during audit")
    return {"status":"verified_historical_lifecycle","tests":len(tests),"history_records":len(imports),
            "outbox_reservations":len(keys),"steps":output,
            "finding_sets_preserved":len(tests),"replay_zero_writes":True,
            "outbox_unchanged":True,"outbox_sha256":identity["sha256"]}


def authenticated_history(job,base,saved,outbox,token):
    """Read exact previously acknowledged records, never send/replay a POST."""
    checked=lifecycle(job,base,saved,outbox)
    outbox=private_file(outbox,16*1024*1024)
    before=file_identity(outbox)
    product,engagement=(saved["scope"][k] for k in ("products","engagements"))
    scope=(product["id"],product["name"],engagement["id"],engagement["name"])
    reads=0
    for step,historical in zip(checked["steps"],saved["lifecycle"]["steps"]):
        plan,_=build_plan(job,step["tool"],*scope,step["operation"],
                          None if step["operation"]=="import" else step["test_id"])
        current=reconcile(outbox,base,token,job,plan)
        require(current==historical["history"],"Current authenticated import history differs")
        reads+=current["remote_reads"]
    quiet(outbox)
    require(file_identity(outbox)==before,"Outbox changed during authenticated read")
    return {"status":"verified_exact_live_import_history","records":6,"remote_reads":reads,
            "new_imports":0,"outbox_unchanged":True,"finding_sets_preserved":3,
            "current_finding_lifecycle_claim":False}


def audit(directory,project,job,*,runtime=False,authorize_token=False,rc_worker=False,
          bind=bound_plan,instance=live_instance,request=api,history_check=authenticated_history):
    directory,plan,checksum,source,effective,shape=bind(directory,project)
    require(plan["metadata_transport"]=="distribution","Expected accepted registry transport")
    install,install_digest=read_json(directory/"installation/receipt.json",MAX_PLAN)
    require(install["schema"]=="appsec.dojo-install.v1"
            and install["status"]=="local_pilot_running" and install["phase"]=="completed"
            and install["project"]==project and install["release_plan_sha256"]==checksum
            and install["production_approved"] is False and len(install["runtime_binding"])==7,
            "Installation receipt differs")
    require(type(rc_worker) is bool and all(load_fixture(job,t)[0]["receipt"]==(RC_ACCEPTED_RECEIPT if rc_worker else ACCEPTED_RECEIPT) for t in TOOLS), "Lifecycle profile differs from artifact receipt")
    folder=private_dir(lifecycle_folder(directory,rc_worker))
    saved,saved_digest=read_json(folder/"receipt.json",MAX_PLAN)
    require(saved["schema"]=="appsec.dojo-live-acceptance.v1"
            and saved["status"]=="synthetic_lifecycle_verified" and saved["phase"]=="completed"
            and saved["project"]==project and saved["release_plan_sha256"]==checksum
            and saved["production_approved"] is False and saved["private_repository_exports"]==0
            and saved["scope_writes_attempted"]==saved["scope_reads_attempted"]==3
            and saved["automatic_retry_authorized"] is False,"Lifecycle receipt differs")
    if rc_worker:
        require(saved["profile"]=="rc_worker" and saved["original_lifecycle_sha256"]==original_lifecycle_digest(directory,project,checksum),"Original lifecycle binding differs")
    expected_names=dict(zip(("product_types","products","engagements"),names(project,rc_worker)))
    require(set(saved["scope"])==set(expected_names)
            and all(saved["scope"][k]["name"]==v and positive(saved["scope"][k]["id"])
                    for k,v in expected_names.items()),"Dedicated scope differs")
    base=local_endpoint(install["runtime"]["http_url"])
    ports={p["target"]:p["published"] for p in shape["loopback_ports"]}
    require(base==f"http://127.0.0.1:{ports[8080]}","Loopback endpoint differs")
    checked=lifecycle(job,base,saved,folder/"outbox.sqlite")
    result={"schema":"appsec.dojo-receipt-audit.v1","status":"verified",
            "project":project,"historical":checked,"release_plan_sha256":checksum,
            "installation_receipt_sha256":install_digest,"lifecycle_receipt_sha256":saved_digest,
            "runtime_rechecked":False,"authenticated_live_history_rechecked":False,
            "new_imports":0,"new_scope_writes":0,"token_issuance_attempted":False,
            "private_repository_exports":0,"production_approved":False,
            "limitations":["local_receipt_not_attestation","historical_authenticated_history",
                           "not_current_finding_state","no_automatic_retry"]}
    require(not authorize_token or runtime,"Token authorization requires exact runtime recheck")
    if runtime:
        same,endpoint,digest_value,password=instance(directory,project)
        require(same==directory and endpoint==base and digest_value==checksum,
                "Running instance differs")
        result["runtime_rechecked"]=True
        if authorize_token:
            result["token_issuance_attempted"]=True
            # Token endpoint may create a token. Distinguish authentication
            # from the subsequent GET-only history inspection.
            try:
                token=request(base,"api-token-auth/",body={"username":"admin","password":password})["token"]
                require(isinstance(token,str) and 20<=len(token)<=256 and all(33<=ord(c)<=126 for c in token),
                        "Invalid local token")
                result["authenticated_history"]=history_check(job,base,saved,folder/"outbox.sqlite",token)
                again,endpoint,ident,_=instance(directory,project)
                require(again==directory and endpoint==base and ident==checksum,"Runtime changed during history reads")
                result["authenticated_live_history_rechecked"]=True
                result["limitations"]=["local_receipt_not_attestation","exact_import_history_only",
                                       "not_current_finding_state","no_automatic_retry"]
            except Exception as exc:
                result.update(status="incomplete",phase="authenticated_history",reason=type(exc).__name__)
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--directory",type=Path,required=True)
    p.add_argument("--project",required=True)
    p.add_argument("--job",type=Path,required=True)
    p.add_argument("--rc-worker-lifecycle",action="store_true")
    p.add_argument("--check-local-runtime",action="store_true")
    p.add_argument("--authorize-local-admin-token",action="store_true")
    a=p.parse_args()
    try:
        result=audit(a.directory,a.project,a.job,runtime=a.check_local_runtime,
                     authorize_token=a.authorize_local_admin_token,rc_worker=a.rc_worker_lifecycle)
    except Exception as exc:
        result={"status":"incomplete","reason":type(exc).__name__,"production_approved":False}
    print(json.dumps(result,indent=2))
    return 0 if result["status"]=="verified" else 2


if __name__=="__main__":
    raise SystemExit(main())
