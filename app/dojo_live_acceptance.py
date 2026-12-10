"""Run an explicitly authorized synthetic lifecycle on our dedicated local pilot.

Recheck installation, container IDs, image IDs and loopback port binding before
any credentials or writes. Only exact accepted synthetic SARIF artifacts.
Create one new disposable product type/product/engagement, then import/reimport.
No private data export, deletion, remote server fallback, or automatic retry.
"""
import argparse
from datetime import datetime,timedelta,timezone
import getpass
import json
import os
from pathlib import Path
import re
import sys
import urllib.request

from .dojo_install import (bound_plan,read_json,local_prefix,pinned_images,runtime_binding,
                           inventory,http_check,MAX_PLAN,NoRedirect,require)
from .dojo_pilot import pilot,local_endpoint
from .product_dojo import TOOLS,load_fixture,positive,ACCEPTED_RECEIPT,RC_ACCEPTED_RECEIPT
from .workspace_recovery import private_dir

MAX_RESPONSE=1024*1024
SCOPES=("product_types","products","engagements")


def live_instance(directory,project):
    directory,plan,digest,source,effective,shape=bound_plan(directory,project)
    receipt,_=read_json(directory/"installation/receipt.json",MAX_PLAN)
    require(receipt["schema"]=="appsec.dojo-install.v1" and receipt["status"]=="local_pilot_running"
            and receipt["phase"]=="completed" and receipt["project"]==project
            and receipt["release_plan_sha256"]==digest and receipt["production_approved"] is False,
            "Verified dedicated installation required")
    prefix=local_prefix()
    ids=pinned_images(prefix,source)
    require(ids==receipt["pinned_image_ids"],"Local image identity changed")
    binding=runtime_binding(prefix,directory,project,source,ids)
    require(binding==receipt["runtime_binding"],"Dedicated containers changed; no credential use")
    states,ready=inventory(prefix,directory,project,source)
    require(ready,"Dedicated instance is not running")
    ports={p["target"]:p["published"] for p in shape["loopback_ports"]}
    require(http_check(ports[8080]) in (401,403),"Expected authenticated loopback API boundary")
    base=local_endpoint(f"http://127.0.0.1:{ports[8080]}")
    require(base==receipt["runtime"]["http_url"],"Local API identity differs")
    return directory,base,digest,source["services"]["initializer"]["environment"]["DD_ADMIN_PASSWORD"]


def api(base,path,*,token=None,body=None):
    base=local_endpoint(base)
    require(base.startswith("http://127.0.0.1:"),"Only bound IPv4 pilot endpoint permitted")
    if token is None:
        require(path=="api-token-auth/" and isinstance(body,dict)
                and set(body)=={"username","password"} and body["username"]=="admin",
                "Only explicit local admin token issuance")
    else:
        require(isinstance(token,str) and 20<=len(token)<=256 and all(33<=ord(c)<=126 for c in token),
                "Invalid local API token")
        if body is None:
            require(re.fullmatch(r"(?:product_types|products|engagements)/[1-9][0-9]{0,18}/",path),
                    "Unexpected scope read")
        else:
            require(path in tuple(x+"/" for x in SCOPES),"Unexpected scope write")
    headers={"Accept":"application/json"}
    if token is not None:
        headers["Authorization"]="Token "+token
    data=None
    if body is not None:
        data=json.dumps(body,separators=(",",":")).encode()
        require(len(data)<=8192,"Request exceeds budget")
        headers["Content-Type"]="application/json"
    request=urllib.request.Request(base+"/api/v2/"+path,data=data,headers=headers,
                                    method="POST" if data is not None else "GET")
    with urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect()).open(request,timeout=30) as response:
        require(response.status==(201 if token is not None and data is not None else 200),
                "Unexpected API response status")
        raw=response.read(MAX_RESPONSE+1)
    require(0<len(raw)<=MAX_RESPONSE,"API response exceeds budget")
    doc=json.loads(raw)
    require(isinstance(doc,dict),"Expected JSON object")
    return doc


def lifecycle_folder(directory, rc_worker=False):
    return directory/("synthetic-lifecycle-rc-worker" if rc_worker else "synthetic-lifecycle")


def original_lifecycle_digest(directory, project, plan_digest):
    original=private_dir(lifecycle_folder(directory))
    saved,checksum=read_json(original/"receipt.json",MAX_PLAN)
    require(saved["schema"]=="appsec.dojo-live-acceptance.v1"
            and saved["status"]=="synthetic_lifecycle_verified" and saved["phase"]=="completed"
            and saved["project"]==project and saved["release_plan_sha256"]==plan_digest
            and saved["production_approved"] is False and saved["private_repository_exports"]==0,
            "Completed original synthetic lifecycle required")
    return checksum


def names(project, rc_worker=False):
    suffix=project.removeprefix("penguin-dojo-pilot-")+("-rc-worker" if rc_worker else "")
    return ("Penguin synthetic type "+suffix,"Penguin synthetic product "+suffix,
            "Penguin synthetic engagement "+suffix)


def execute(directory,project,job,*,consent=False,issue_admin_token=False,token=None,
            rc_worker=False,instance=live_instance,request=api,run_pilot=pilot):
    require(consent is True,"Explicit disposable scope creation and synthetic export consent required")
    require(type(issue_admin_token) is bool and (issue_admin_token != (token is not None)),
            "Choose exactly one local token mode")
    # Fail on any changed or non-accepted report before making network requests.
    fixtures=[load_fixture(job,tool)[0] for tool in TOOLS]
    require(type(rc_worker) is bool and all(f["receipt"]==(RC_ACCEPTED_RECEIPT if rc_worker else ACCEPTED_RECEIPT)
                                           for f in fixtures), "Lifecycle profile does not match accepted artifact receipt")
    directory,base,plan_digest,password=instance(directory,project)
    folder=lifecycle_folder(directory,rc_worker)
    require(not folder.exists() and not folder.is_symlink(),
            "A lifecycle attempt already exists; inspect its receipt, do not retry")
    result={"schema":"appsec.dojo-live-acceptance.v1","status":"incomplete",
            "phase":"local_authentication","project":project,"release_plan_sha256":plan_digest,
            "accepted_artifacts":[{k:f[k] for k in ("tool","artifact_sha256","observations")} for f in fixtures],
            "token_issuance_attempted":False,"scope_writes_attempted":0,"scope_reads_attempted":0,
            "production_approved":False,"private_repository_exports":0,
            "automatic_retry_authorized":False}
    if rc_worker:
        result["profile"]="rc_worker"
        result["original_lifecycle_sha256"]=original_lifecycle_digest(directory,project,plan_digest)
    # Token errors precede any scope writes. No credential or raw response is logged.
    try:
        if issue_admin_token:
            result["token_issuance_attempted"]=True
            token=request(base,"api-token-auth/",body={"username":"admin","password":password})["token"]
        require(isinstance(token,str) and 20<=len(token)<=256 and all(33<=ord(c)<=126 for c in token),
                "Valid local API token required")
    except Exception as exc:
        return dict(result,reason=type(exc).__name__,scope_created=False)
    del password
    folder.mkdir(mode=0o700)
    def save():
        temporary=folder/"receipt.tmp"
        temporary.write_text(json.dumps(result,indent=2)+"\n")
        temporary.chmod(0o600)
        temporary.replace(folder/"receipt.json")
    def create(kind,payload,relations):
        result["phase"]="create_"+kind
        result["scope_writes_attempted"]+=1
        save()
        doc=request(base,kind+"/",token=token,body=payload)
        ident=doc["id"]
        require(positive(ident) and doc["name"]==payload["name"]
                and all(type(doc.get(k)) is int and doc[k]==v for k,v in relations.items()),
                "Scope creation acknowledgement differs")
        result.setdefault("scope",{})[kind]={"id":ident,"name":payload["name"]}
        save()
        result["phase"]="verify_"+kind
        result["scope_reads_attempted"]+=1
        saved=request(base,f"{kind}/{ident}/",token=token)
        require(type(saved["id"]) is int and saved["id"]==ident and saved["name"]==payload["name"]
                and all(type(saved.get(k)) is int and saved[k]==v for k,v in relations.items()),
                "Created scope readback differs")
        save()
        return ident
    try:
        # Never select a pre-existing scope by name, never auto-create in import.
        type_name,product_name,engagement_name=names(project,rc_worker)
        description="Disposable Penguin accepted synthetic SARIF lifecycle; no private repository data."
        tid=create("product_types",{"name":type_name,"description":description,
                                    "critical_product":False,"key_product":False},{})
        pid=create("products",{"name":product_name,"description":description,"prod_type":tid,
                               "external_audience":False,"internet_accessible":False},{"prod_type":tid})
        today=datetime.now(timezone.utc).date()
        eid=create("engagements",{"name":engagement_name,"description":description,"product":pid,
                                  "target_start":today.isoformat(),"target_end":(today+timedelta(days=30)).isoformat(),
                                  "engagement_type":"CI/CD","deduplication_on_engagement":True},{"product":pid})
        # Re-bind before sending artifacts. No writes to an unexpected endpoint.
        _,again,checksum,_=instance(directory,project)
        require(again==base and checksum==plan_digest,"Dedicated runtime identity changed")
        if rc_worker:
            require(original_lifecycle_digest(directory,project,plan_digest)==result["original_lifecycle_sha256"],
                    "Original lifecycle receipt changed")
        result["phase"]="synthetic_import_reimport"
        save()
        checked=run_pilot(job,pid,product_name,eid,engagement_name,mode="execute",base=base,token=token,
                          outbox=folder/"outbox.sqlite",consent=True,reimport=True)
        result["lifecycle"]=checked
        require(checked["status"]=="synthetic_lifecycle_verified" and checked["remote_writes_attempted"]==6
                and len(checked["steps"])==6 and all(s["replay_zero_writes"] is True for s in checked["steps"]),
                "Synthetic lifecycle incomplete")
        if rc_worker:
            require(original_lifecycle_digest(directory,project,plan_digest)==result["original_lifecycle_sha256"],
                    "Original lifecycle receipt changed")
        result["phase"]="completed"
        result["status"]="synthetic_lifecycle_verified"
        result["limitations"]=["accepted_synthetic_only","local_disposable_instance_only",
                               "remote_metadata_not_artifact_attestation","no_automatic_closure",
                               "no_private_repository_export","no_production_approval"]
    except Exception as exc:
        result["reason"]=type(exc).__name__
        result["manual_inspection_required"]=True
    finally:
        save()
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--directory",type=Path,required=True)
    p.add_argument("--project",required=True)
    p.add_argument("--job",type=Path,required=True)
    p.add_argument("--authorize-synthetic-lifecycle",action="store_true",required=True)
    p.add_argument("--rc-worker-lifecycle",action="store_true",help="One separate scope for the exact accepted RC worker receipt")
    modes=p.add_mutually_exclusive_group(required=True)
    modes.add_argument("--authorize-local-admin-token",action="store_true")
    modes.add_argument("--prompt-token",action="store_true")
    a=p.parse_args()
    os.umask(0o077)
    try:
        token=None
        if a.prompt_token:
            require(sys.stdin.isatty(),"Interactive terminal required")
            token=getpass.getpass("Disposable DefectDojo API token: ")
        r=execute(a.directory,a.project,a.job,consent=a.authorize_synthetic_lifecycle,
                  issue_admin_token=a.authorize_local_admin_token,token=token,rc_worker=a.rc_worker_lifecycle)
    except KeyboardInterrupt:
        r={"status":"cancelled","production_approved":False}
    except Exception as exc:
        r={"status":"incomplete","reason":type(exc).__name__,"production_approved":False}
    print(json.dumps(r,indent=2))
    return 0 if r["status"]=="synthetic_lifecycle_verified" else 2


if __name__=="__main__":
    raise SystemExit(main())
