"""Actual loopback Docker HTTP and restart test, with authored admitted input.

This verifies server packaging, named accounts, host worker and durable
job/readback behavior. It does not claim a new scanner execution.
"""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time

import httpx

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"deploy"),str(ROOT/"app")]
import store
from accounts import provision
from deploy.audit_worker import drain
from app.dojo_release_prepare import local_prefix
from app.operational_scan import environment

def require(ok,message):
    if not ok:
        raise ValueError(message)

def run(root,revision):
    require(os.geteuid()==0,"Root needed for isolated state UID assignment")
    require(re.fullmatch(r"[a-f0-9]{40}",revision) is not None,"Pinned release revision required")
    root.mkdir(mode=0o700)
    dbdir=root/"database";dbdir.mkdir(mode=0o700)
    os.chown(dbdir,65534,65534)
    store.DB=dbdir/"audit.db"
    os.environ["APPSEC_HOSTED_OPT_IN"]="no"
    os.environ["PENGUIN_AUTH"]="accounts"
    repo="synthetic/rc-deployment"
    run_id=store.publish({"repo":repo,"commit":revision,"title":"Authored deployment input, not a new scan",
        "tools":{"bandit":"incomplete"},"findings":[{"file":"example.py","line":1,"tool":"bandit",
        "rule":"B101","severity":"warning","message":"Authored candidate","state":"New"}]})
    password=secrets.token_urlsafe(32)
    for user,role,scope in (("reviewer","reviewer",repo),("viewer","viewer",repo),
                            ("other","reviewer","different/project")):
        provision(user,role,password,[scope])
    os.chown(store.DB,65534,65534)
    prefix=local_prefix()
    def docker(*args,timeout=60):
        return subprocess.run([*prefix,*args],env=environment(),capture_output=True,check=True,
                              timeout=timeout).stdout.decode().strip()
    tag="appsec-rc-smoke:"+revision[:12]+"-"+secrets.token_hex(4)
    image=docker("build","-q","-f",str(ROOT/"deploy/Dockerfile"),"-t",tag,str(ROOT),timeout=420)
    require(re.fullmatch(r"sha256:[a-f0-9]{64}",image) is not None,"Missing immutable image ID")
    names=[]
    def start():
        name="appsec-rc-http-"+secrets.token_hex(8)
        names.append(name)
        docker("run","-d","--name",name,"--pull=never","--read-only","--cap-drop=ALL",
               "--security-opt=no-new-privileges","--memory=512m","--cpus=1","--pids-limit=128",
               "--tmpfs","/tmp:rw,noexec,nosuid,size=16m","-e","PENGUIN_AUTH=accounts",
               "-p","127.0.0.1::8080","-v",str(dbdir)+":/state",image)
        port=int(docker("port",name,"8080/tcp").rsplit(":",1)[1])
        client=httpx.Client(base_url="http://127.0.0.1:"+str(port),trust_env=False,
                            auth=("reviewer",password),timeout=10)
        for _ in range(60):
            try:
                if client.get("/api/runs").status_code==200:
                    return name,client
            except httpx.TransportError:
                pass
            time.sleep(.5)
        client.close()
        raise ValueError("Loopback server failed to become ready")
    try:
        name,client=start()
        with closing(client):
            endpoint="/api/workspace/"+run_id+"/audit-jobs"
            body={"profile":"admitted_evidence","inference":"offline"}
            require(client.post(endpoint,json=body,auth=("viewer",password)).status_code==403,"Viewer admission")
            require(client.post(endpoint,json=body,auth=("other",password)).status_code==404,"Cross repository admission")
            job=client.post(endpoint,json=body).raise_for_status().json()
            require(client.post(endpoint,json=body).raise_for_status().json()["id"]==job["id"],"Duplicate admission")
            url=endpoint+"/"+job["id"]
            require(drain(root/"worker")==1,"Host worker did not claim job")
            state=client.get(url).raise_for_status().json()
            require(state["status"]=="review_ready" and state["cursor"]==4,"Job incomplete")
            trace=client.get(url+"/trace").raise_for_status().json()
            status=client.get(url+"/integrations").raise_for_status().json()
            require(status["scanners"]==[{"tool":"bandit","status":"incomplete","kind":"scanner","observations":1}],
                    "Unexpected integration status")
            require(client.get(url+"/integrations",auth=("other",password)).status_code==404,"Cross repository status")
            report=client.get("/api/report",params={"run":state["report_id"]}).raise_for_status().json()
            decision_url="/api/runs/"+state["report_id"]+"/findings/"+report["reviews"][0]["id"]+"/decision"
            decision={"expected_version":0,"status":"deferred","priority":"warning","reason":"Authored deployment review."}
            client.post(decision_url,json=decision).raise_for_status()
            require(client.post(decision_url,json=decision).status_code==409,"Stale review accepted")
        docker("rm","-f",name)
        _,client=start()
        with closing(client):
            require(client.get(url).raise_for_status().json()==state,"Job state changed after replacement")
            require(client.get(url+"/trace").raise_for_status().json()==trace,"Trace changed after replacement")
            result=client.get("/api/report",params={"run":state["report_id"]}).raise_for_status().json()
            require(result["reviews"][0]["decision"]["reason"]==decision["reason"],"Human review lost")
            require(drain(root/"worker")==0,"Completed job repeated")
        result={"schema":"appsec.rc-loopback-deployment.v1","status":"verified_container_restart",
                "release_revision":revision,"image_id":image,"job":job["id"],
                "http_mode":"real_loopback_container","container_replaced":True,
                "state_persisted":True,"repository_isolation":True,"human_review_persisted":True,
                "idempotence":True,"new_scans":0,"model_requests":0,"automatic_decisions":0,
                "production_approved":False,"limitations":["authored_admitted_input_not_live_scan","ci_host_not_team_vps"]}
        (root/"receipt.json").write_text(json.dumps(result,indent=2))
        return result
    finally:
        for name in names:
            subprocess.run([*prefix,"rm","-f",name],env=environment(),stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL,timeout=30)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--revision",required=True)
    a=p.parse_args()
    os.umask(0o077)
    print(json.dumps(run(a.output.absolute(),a.revision),indent=2))
if __name__=="__main__":
    main()
