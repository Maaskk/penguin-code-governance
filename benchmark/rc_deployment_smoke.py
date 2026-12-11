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
sys.path[:0]=[str(engine/"deploy"),str(engine/"app")]
import store
from accounts import provision
from app.dojo_release_prepare import local_prefix
from app.dojo_preflight import local_socket
from app.workspace_recovery import backup, connect_read, file_identity, restore, verify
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


IMAGE_ID=re.compile(r"sha256:[a-f0-9]{64}")
REVISION=re.compile(r"[a-f0-9]{40}")
RUNTIME_PROBE = """import json, os, stat
from pathlib import Path
def mode(path):
    return stat.S_IMODE(path.stat().st_mode)
root=Path('/app')
db=Path('/state/audit.db')
print(json.dumps({
    'uid':os.geteuid(),
    'readonly_root':bool(os.statvfs('/').f_flag & os.ST_RDONLY),
    'code_readable':all(mode(p)==0o644 and os.access(p,os.R_OK) and not os.access(p,os.W_OK)
                        for p in root.iterdir() if p.suffix in ('.py','.html')) and (root/'server.py').is_file(),
    'private_state':mode(db.parent)==0o700 and mode(db)==0o600 and os.access(db,os.W_OK),
}))
"""


def stage_build_context(engine,context):
    context.mkdir(mode=0o700)
    dockerfile=engine/"deploy/Dockerfile"
    recipe=dockerfile.read_text(encoding="utf-8")
    for entry in copy_sources(recipe):
        source=engine/entry
        require(source.is_file() and not source.is_symlink(),"Unsafe build input")
        dest=context/entry
        dest.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(source,dest)
    shutil.copyfile(dockerfile,context/"Dockerfile")


def schema_state(path):
    with closing(connect_read(path)) as db:
        versions=tuple(db.execute("PRAGMA user_version").fetchone())
        objects=tuple(db.execute("SELECT type,name,sql FROM sqlite_schema ORDER BY type,name"))
    return versions,objects


def run(root,revision,docker_endpoint=None,*,candidate_image=None,
        previous_image=None,previous_revision=None,previous_engine=None):
    require(os.geteuid()==0,"Root needed for isolated state UID assignment")
    require(REVISION.fullmatch(revision),"Pinned release revision required")
    rollback=previous_image is not None
    require(rollback==(previous_revision is not None)==(previous_engine is not None),
            "Previous image, revision and trusted engine checkout must be supplied together")
    require(candidate_image is None or IMAGE_ID.fullmatch(candidate_image),"Exact candidate image ID required")
    if rollback:
        require(IMAGE_ID.fullmatch(previous_image) and REVISION.fullmatch(previous_revision)
                and previous_revision!=revision and previous_image!=candidate_image,
                "Distinct exact previous image and revision required")
        previous_engine=Path(previous_engine).resolve(strict=True)
        def previous_git(*args):
            return subprocess.check_output(["git","--no-replace-objects","-C",str(previous_engine),*args],
                                           env=environment(),timeout=15).decode().strip()
        require(previous_git("rev-parse","HEAD")==previous_revision and
                not previous_git("status","--porcelain","--untracked-files=no"),
                "Clean exact previous engine checkout required")
    root.mkdir(mode=0o700)
    dbdir=root/"database";dbdir.mkdir(mode=0o700)
    os.chown(dbdir,65534,65534)
    store.DB=dbdir/"audit.db"
    os.environ["APPSEC_HOSTED_OPT_IN"]="no"
    os.environ["PENGUIN_AUTH"]="accounts"
    repo="synthetic/rc-deployment"
    report={"repo":repo,"commit":revision,"title":"Authored deployment input",
            "tools":{"bandit":"incomplete"},"findings":[{"file":"example.py","line":1,"tool":"bandit",
            "rule":"B101","severity":"warning","message":"Authored candidate","state":"New"}]}
    run_id=store.publish(report)
    second_run=store.publish(dict(report,title="Authored rollback worker input")) if rollback else None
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
    if candidate_image is None:
        context=root/"build"
        stage_build_context(ROOT,context)
    iid=root/"image.id"
    active=set()

    def worker(database,engine=ROOT):
        env=environment()
        env.update(AUDIT_DB=str(database),PENGUIN_AUTH="accounts",APPSEC_HOSTED_OPT_IN="no",
                   PYTHONPATH=os.pathsep.join((str(engine/"deploy"),str(engine/"app"))))
        subprocess.run([sys.executable,"-B","-m","deploy.audit_worker","--state",str(root/"worker")],
                       env=env,cwd=engine,check=True,capture_output=True,timeout=90)

    def remove(name):
        docker("rm","-f",name)
        active.remove(name)

    def start(state,selected_image):
        name="appsec-rc-http-"+secrets.token_hex(8)
        docker("run","-d","--name",name,"--pull=never","--read-only","--cap-drop=ALL",
               "--security-opt=no-new-privileges","--memory=512m","--cpus=1","--pids-limit=128",
               "--tmpfs","/tmp:rw,noexec,nosuid,size=16m","-e","PENGUIN_AUTH=accounts",
               "-e","PENGUIN_OFFLINE=yes","-p","127.0.0.1::8080",
               "--mount","type=bind,source="+str(state)+",target=/state",selected_image)
        active.add(name)
        address=docker("port",name,"8080/tcp")
        require(re.fullmatch(r"127\.0\.0\.1:[0-9]{1,5}",address),"Expected an IPv4 loopback publication")
        port=int(address.rsplit(":",1)[1])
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
                    try:
                        modes=json.loads(docker("exec",name,"python","-I","-c",RUNTIME_PROBE,timeout=8))
                        require(modes=={"uid":65534,"readonly_root":True,"code_readable":True,"private_state":True},
                                "Unexpected runtime UID, filesystem or state modes")
                    except Exception:
                        client.close()
                        raise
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

    def validate_image(image_id, expected):
        require(IMAGE_ID.fullmatch(image_id),"Missing immutable image ID")
        value=json.loads(docker("image","inspect",image_id,"--format","{{json .}}"))
        config=value["Config"]
        require(value["Id"]==image_id and config["User"]=="65534"
                and (config.get("Labels") or {}).get("org.opencontainers.image.revision")==expected,
                "Image ID, runtime user or release revision differs")

    def restore_copy(checkpoint,name):
        directory=root/name
        directory.mkdir(mode=0o700)
        path=directory/"audit.db"
        restore(checkpoint,path)
        os.chown(directory,65534,65534)
        os.chown(path,65534,65534)
        return directory,path

    try:
        if previous_image:
            validate_image(previous_image,previous_revision)
        image=candidate_image
        if image is None:
            docker("build","--iidfile",str(iid),"--label","org.opencontainers.image.revision="+revision,
                   "-t",tag,str(context),timeout=420)
            image=iid.read_text(encoding="ascii").strip()
        validate_image(image,revision)
        require(previous_image!=image,"Two distinct images required")
        name,client=start(dbdir,image)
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
        name,client=start(dbdir,image)
        with closing(client):
            require(client.get(url).raise_for_status().json()==state,"Job state changed after replacement")
            require(client.get(history_url).raise_for_status().json()==history,"History changed after replacement")
            require(client.get(url+"/trace").raise_for_status().json()==trace,"Trace changed after replacement")
        remove(name)

        # Snapshot only the disposable database after the candidate-era human event.
        original=file_identity(store.DB)
        checkpoint=root/"post-review-backup"
        manifest=backup(store.DB,checkpoint)
        restored,restored_db=restore_copy(checkpoint,"restored")
        require(verify(checkpoint)==manifest and file_identity(store.DB)==original,
                "Backup or restore changed original state")
        original_schema=schema_state(restored_db)
        worker(restored_db,previous_engine if rollback else ROOT)
        name,client=start(restored,previous_image if rollback else image)
        with closing(client):
            require(client.get(url).raise_for_status().json()==state,"Restored job changed after worker restart")
            require(client.get(url+"/trace").raise_for_status().json()==trace,"Restored trace differs")
            require(client.get(history_url).raise_for_status().json()==history,"Restored human history differs")
            result=client.get("/api/report",params={"run":state["report_id"]}).raise_for_status().json()
            require(result["reviews"][0]["decision"]["reason"]==decision["reason"],"Human review lost")
            require(client.get(url,auth=("other",password)).status_code==404,"Restored scope was bypassed")
            require(client.post(endpoint,json=body).raise_for_status().json()["id"]==job["id"],"Job duplicated after restore")
            if rollback:
                continued=dict(decision,expected_version=1,reason="Authored review during rollback.")
                client.post(decision_url,json=continued).raise_for_status()
                later_history=client.get(history_url).raise_for_status().json()
                require(later_history[:-1]==history and len(later_history)==len(history)+1,
                        "Rollback must append exactly one review event")
                extra_endpoint="/api/workspace/"+second_run+"/audit-jobs"
                extra=client.post(extra_endpoint,json=body).raise_for_status().json()
                extra_url=extra_endpoint+"/"+extra["id"]
                worker(restored_db,previous_engine)
                extra_state=client.get(extra_url).raise_for_status().json()
                require(extra_state["status"]=="review_ready" and extra_state["cursor"]==4,
                        "Previous worker could not complete the rollback-era job")
        if rollback:
            remove(name)
            require(schema_state(restored_db)==original_schema,"Previous runtime changed workspace schema")
            rollback_backup=root/"rollback-backup"
            backup(restored_db,rollback_backup)
            forward,forward_db=restore_copy(rollback_backup,"forward")
            worker(forward_db)
            _,client=start(forward,image)
            with closing(client):
                require(client.get(history_url).raise_for_status().json()==later_history
                        and client.get(url).raise_for_status().json()==state
                        and client.get(extra_url).raise_for_status().json()==extra_state,
                        "Candidate could not read rollback-era events or jobs")
                require(client.post(extra_endpoint,json=body).raise_for_status().json()["id"]==extra["id"],
                        "Rollback-era job duplicated")
                require(client.get(extra_url,auth=("other",password)).status_code==404,
                        "Roll-forward scope was bypassed")
            require(schema_state(forward_db)==original_schema and file_identity(store.DB)==original,
                    "Candidate changed schema or original disposable state")
        result={"schema":"appsec.rc-loopback-deployment.v2","status":"verified_container_restart",
                "release_revision":revision,"image_id":image,"job":job["id"],
                "http_mode":"real_loopback_container","container_replaced":True,
                "state_persisted":True,"repository_isolation":True,"human_review_persisted":True,
                "idempotence":True,"backup_restore":True,"worker_process_restarted":True,
                "backup_database_sha256":manifest["database"]["sha256"],
                "new_scans":0,"model_requests":0,"automatic_decisions":0,
                "production_approved":False,
                "nonroot_runtime_modes_verified":True,
                "limitations":["authored_admitted_input","two_image_disposable_only"] if rollback else
                              ["authored_admitted_input","same_image_restore","not_cross_version_rollback"]}
        if rollback:
            result.update(two_image_rollback=True,previous_image_id=previous_image,
                          previous_release_revision=previous_revision,later_human_events_preserved=True,
                          previous_worker_completed_job=True,forward_job_idempotent=True,
                          compatible_schema=True)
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
    p.add_argument("--candidate-image",help="Reuse an approved exact image ID already present locally")
    p.add_argument("--previous-image",help="Approved exact previous image ID already present locally")
    p.add_argument("--previous-revision")
    p.add_argument("--previous-engine",type=Path)
    a=p.parse_args()
    os.umask(0o077)
    print(json.dumps(run(a.output.absolute(),a.revision,a.docker_endpoint,
                         candidate_image=a.candidate_image,previous_image=a.previous_image,
                         previous_revision=a.previous_revision,previous_engine=a.previous_engine),indent=2))
if __name__=="__main__":
    main()
