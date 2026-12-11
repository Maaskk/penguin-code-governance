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
import shutil
import subprocess
import sys
import time

import httpx

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"deploy"),str(ROOT/"app")]
import store
from accounts import provision
from app.dojo_release_prepare import local_prefix
from app.dojo_preflight import local_socket
from app.workspace_recovery import backup, file_identity, restore, verify
from benchmark.release_rehearsal import copy_sources
from app.operational_scan import environment

def require(ok,message):
    if not ok:
        raise ValueError(message)

def readiness_summary(state, http_status, transport, logs, inside):
    """Classify bounded synthetic startup diagnostics without emitting log text."""
    text=logs.lower()
    flags=[name for name,needle in (
        ("sqlite_open_failure","unable to open database file"),
        ("sqlite_readonly","readonly database"),
        ("permission_denied","permission denied"),
        ("missing_module","modulenotfounderror"),
        ("import_error","importerror"),
        ("startup_exception","traceback (most recent call last)"),
        ("address_in_use","address already in use"),
        ("application_started","application startup complete")) if needle in text]
    if state.get("OOMKilled") is True:
        cause="container_oom"
    elif state.get("Running") is False:
        cause="container_exited"
    elif http_status in (401,403):
        cause="authenticated_request_rejected"
    elif http_status==500:
        cause="application_http_500"
    elif inside.get("http_status")==401 and http_status is None:
        cause="host_loopback_unreachable"
    elif inside.get("db_writable") is False or inside.get("directory_writable") is False:
        cause="state_permissions"
    else:
        cause="readiness_unresolved"
    return {"schema":"appsec.rc-startup-diagnostics.v1","cause":cause,
            "running":state.get("Running"),"exit_code":state.get("ExitCode"),
            "oom_killed":state.get("OOMKilled"),"last_host_http_status":http_status,
            "last_transport_error":transport,"log_categories":flags,
            "inside":inside,"production_approved":False}


# No passwords, source paths or request bodies are passed to this guest probe.
INSIDE_PROBE = r"""import json, os, urllib.request, urllib.error
result={"uid":os.geteuid(),"directory_writable":os.access("/state",os.W_OK),
        "db_writable":os.access("/state/audit.db",os.W_OK),"http_status":None}
try:
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open("http://127.0.0.1:8080/api/runs",timeout=3) as response:
        result["http_status"]=response.status
except urllib.error.HTTPError as exc:
    result["http_status"]=exc.code
except (OSError,urllib.error.URLError):
    pass
print(json.dumps(result))"""


def run(root,revision,docker_endpoint=None):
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
    prefix=local_prefix() if docker_endpoint is None else ["docker","--host",local_socket(docker_endpoint)]
    def docker(*args,timeout=60):
        return subprocess.run([*prefix,*args],env=environment(),capture_output=True,check=True,
                              timeout=timeout).stdout.decode().strip()
    tag="appsec-rc-smoke:"+revision[:12]+"-"+secrets.token_hex(4)
    context=root/"build"
    context.mkdir(mode=0o700)
    dockerfile=ROOT/"deploy/Dockerfile"
    recipe=dockerfile.read_text(encoding="utf-8")
    for entry in copy_sources(recipe):
        source=ROOT/entry
        require(source.is_file() and not source.is_symlink(),"Unsafe build input")
        dest=context/entry
        dest.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(source,dest)
    shutil.copyfile(dockerfile,context/"Dockerfile")
    iid=root/"image.id"
    active=set()

    def worker(database):
        env=environment()
        env.update(AUDIT_DB=str(database),PENGUIN_AUTH="accounts",APPSEC_HOSTED_OPT_IN="no",
                   PYTHONPATH=os.pathsep.join((str(ROOT/"deploy"),str(ROOT/"app"))))
        subprocess.run([sys.executable,"-B","-m","deploy.audit_worker","--state",str(root/"worker")],
                       env=env,cwd=ROOT,check=True,capture_output=True,timeout=90)

    def remove(name):
        docker("rm","-f",name)
        active.remove(name)

    def start(state):

        name="appsec-rc-http-"+secrets.token_hex(8)
        docker("run","-d","--name",name,"--pull=never","--read-only","--cap-drop=ALL",
               "--security-opt=no-new-privileges","--memory=512m","--cpus=1","--pids-limit=128",
               "--tmpfs","/tmp:rw,noexec,nosuid,size=16m","-e","PENGUIN_AUTH=accounts",
               "-e","PENGUIN_OFFLINE=yes","-p","127.0.0.1::8080",
               "--mount","type=bind,source="+str(state)+",target=/state",image)
        active.add(name)
        port=int(docker("port",name,"8080/tcp").rsplit(":",1)[1])
        client=httpx.Client(base_url="http://127.0.0.1:"+str(port),trust_env=False,
                            auth=("reviewer",password),timeout=10)
        http_status=None
        transport=None
        state={}
        deadline=time.monotonic()+60
        while time.monotonic()<deadline:
            try:
                http_status=client.get("/api/runs",timeout=2).status_code
                transport=None
                if http_status==200:
                    return name,client
            except httpx.TransportError as exc:
                http_status=None
                transport=type(exc).__name__
            try:
                state=json.loads(docker("inspect","--format","{{json .State}}",name,timeout=5))
            except (subprocess.SubprocessError,ValueError):
                state={}
            if state.get("Running") is False:
                break
            time.sleep(.5)
        client.close()
        # Preserve bounded diagnostics before the finally block removes the container.
        try:
            p=subprocess.run([*prefix,"logs","--tail","40",name],env=environment(),
                             stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=10)
            raw=p.stdout[-16384:]
        except (OSError,subprocess.SubprocessError):
            raw=b""
        (root/("startup-"+name+".log")).write_bytes(raw)
        inside={}
        if state.get("Running") is True:
            try:
                probe=json.loads(docker("exec",name,"python","-I","-c",INSIDE_PROBE,timeout=8))
                inside={k:probe[k] for k in ("uid","directory_writable","db_writable","http_status")}
            except (OSError,subprocess.SubprocessError,ValueError,KeyError):
                inside={}
        diagnosis=readiness_summary(state,http_status,transport,raw.decode("utf8","replace"),inside)
        (root/("startup-"+name+".json")).write_text(json.dumps(diagnosis,indent=2))
        print(json.dumps(diagnosis),flush=True)
        raise ValueError("Loopback server failed to become ready: "+diagnosis["cause"])

    try:
        docker("build","--iidfile",str(iid),"--label","org.opencontainers.image.revision="+revision,
               "-t",tag,str(context),timeout=420)
        image=iid.read_text(encoding="ascii").strip()
        require(re.fullmatch(r"sha256:[a-f0-9]{64}",image) is not None,"Missing immutable image ID")
        require(docker("image","inspect",image,"--format",
                       '{{index .Config.Labels "org.opencontainers.image.revision"}}')==revision,
                "Built image revision differs")
        name,client=start(dbdir)
        with closing(client):
            endpoint="/api/workspace/"+run_id+"/audit-jobs"
            body={"profile":"admitted_evidence","inference":"offline"}
            require(client.post(endpoint,json=body,auth=("viewer",password)).status_code==403,"Viewer admission")
            require(client.post(endpoint,json=body,auth=("other",password)).status_code==404,"Cross repository admission")
            job=client.post(endpoint,json=body).raise_for_status().json()
            require(client.post(endpoint,json=body).raise_for_status().json()["id"]==job["id"],"Duplicate admission")
            url=endpoint+"/"+job["id"]
            worker(store.DB)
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
            history_url="/api/runs/"+state["report_id"]+"/history"
            history=client.get(history_url).raise_for_status().json()
            offline_url=decision_url.removesuffix("/decision")+"/assist"
            require(client.post(offline_url).status_code==403,"Model assistance was not blocked")
        remove(name)
        name,client=start(dbdir)
        with closing(client):
            require(client.get(url).raise_for_status().json()==state,"Job state changed after replacement")
            require(client.get(history_url).raise_for_status().json()==history,"History changed after replacement")
            require(client.get(url+"/trace").raise_for_status().json()==trace,"Trace changed after replacement")
        remove(name)

        # Snapshot only the disposable database after the candidate-era human event.
        original=file_identity(store.DB)
        checkpoint=root/"post-review-backup"
        manifest=backup(store.DB,checkpoint)
        restored=root/"restored"
        restored.mkdir(mode=0o700)
        restored_db=restored/"audit.db"
        restore(checkpoint,restored_db)
        require(verify(checkpoint)==manifest and file_identity(store.DB)==original,
                "Backup or restore changed original state")
        os.chown(restored,65534,65534)
        os.chown(restored_db,65534,65534)
        worker(restored_db)
        _,client=start(restored)
        with closing(client):
            require(client.get(url).raise_for_status().json()==state,"Restored job changed after worker restart")
            require(client.get(url+"/trace").raise_for_status().json()==trace,"Restored trace differs")
            require(client.get(history_url).raise_for_status().json()==history,"Restored human history differs")
            result=client.get("/api/report",params={"run":state["report_id"]}).raise_for_status().json()
            require(result["reviews"][0]["decision"]["reason"]==decision["reason"],"Human review lost")
            require(client.get(url,auth=("other",password)).status_code==404,"Restored scope was bypassed")
            require(client.post(endpoint,json=body).raise_for_status().json()["id"]==job["id"],"Job duplicated after restore")
        result={"schema":"appsec.rc-loopback-deployment.v2","status":"verified_container_restart",
                "release_revision":revision,"image_id":image,"job":job["id"],
                "http_mode":"real_loopback_container","container_replaced":True,
                "state_persisted":True,"repository_isolation":True,"human_review_persisted":True,
                "idempotence":True,"backup_restore":True,"worker_process_restarted":True,
                "backup_database_sha256":manifest["database"]["sha256"],
                "new_scans":0,"model_requests":0,"automatic_decisions":0,
                "production_approved":False,
                "limitations":["authored_admitted_input","same_image_restore","not_cross_version_rollback"]}
    finally:
        for name in sorted(active):
            docker("rm","-f",name)
        if iid.exists():
            docker("image","rm",tag)
    (root/"receipt.json").write_text(json.dumps(result,indent=2))
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--revision",required=True)
    p.add_argument("--docker-endpoint",help="Require this local Unix Docker endpoint")
    a=p.parse_args()
    os.umask(0o077)
    print(json.dumps(run(a.output.absolute(),a.revision,a.docker_endpoint),indent=2))
if __name__=="__main__":
    main()
