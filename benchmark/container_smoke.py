"""Opt-in actual container/runtime acceptance for the exact engine payload.

Only an existing, explicitly selected local image ID; never build or pull.
No mounts, host ports, external network, production state or real credentials.
The source database must be the accepted synthetic collaboration checkpoint.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import uuid

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from benchmark.release_rehearsal import blob,copy_sources,git
from app.dojo_preflight import local_socket,run_command
from app.workspace_recovery import private_file,inspect,file_identity

IMAGE=re.compile(r"sha256:[0-9a-f]{64}")
MAX_DB=16*1024*1024
MAX_R3_FIXTURE=2*1024*1024
REPO="synthetic/operational-fixture"


def require(ok,message):
    if not ok:
        raise ValueError(message)


def expected_payload(commit,root=ROOT):
    require(re.fullmatch(r"[0-9a-f]{40}",commit),"Exact engine revision required")
    return {Path(p).name:hashlib.sha256(blob(root,commit,p)).hexdigest()
            for p in copy_sources(blob(root,commit,"deploy/Dockerfile").decode("utf-8"))}


def synthetic_database(path):
    import sqlite3
    from contextlib import closing
    p=private_file(path,MAX_DB)
    details=inspect(p)
    counts=details["table_counts"]
    require(counts.get("reports")==2 and counts.get("pr_reviews")==1 and
            counts.get("product_reviews")==2 and counts.get("events")==8 and
            counts.get("users")==3 and counts.get("scopes")==3,
            "Expected synthetic eight-event workspace required")
    require(not any(Path(str(p)+s).exists() for s in ("-wal","-shm","-journal")),
            "Standalone checkpoint required")
    with closing(sqlite3.connect(p.as_uri()+"?mode=ro",uri=True,timeout=5)) as db:
        require(db.execute("SELECT DISTINCT json_extract(body,'$.repo') FROM reports").fetchall()==[(REPO,)],
                "Only accepted synthetic repository permitted")
        require({r[0] for r in db.execute("SELECT name FROM users")}==
                {"reader","other","recovery-reviewer"},"Unexpected synthetic account inventory")
    identity=file_identity(p)
    data=p.read_bytes()
    require(len(data)==identity["bytes"] and hashlib.sha256(data).hexdigest()==identity["sha256"],
            "Checkpoint changed while reading")
    return data


# The actual built image supplies Python, uvicorn and the packaged /app files.
# Use a real loopback HTTP server within network=none, not FastAPI TestClient.
PROBE=r"""
import base64,hashlib,json,os,sys,time,threading,urllib.request,urllib.error
from pathlib import Path
def mark(stage):
    print("PENGUIN_SMOKE_STAGE:"+stage,flush=True)
mark("import_runtime")
import uvicorn
mark("payload")
assert os.getuid()==65534
expected=json.loads(sys.argv[1])
root=Path("/app")
for name,digest in expected.items():
    p=root/name
    assert p.is_file() and not p.is_symlink()
    assert hashlib.sha256(p.read_bytes()).hexdigest()==digest
actual={p.name for p in root.iterdir() if p.is_file() and p.suffix in (".py",".html")}
assert actual==set(expected)
mark("database")
r3=None
if len(sys.argv)==3 and sys.argv[2]=="r3-stdin":
    size=int.from_bytes(sys.stdin.buffer.read(8),"big")
    assert 0<size<=2*1024*1024
    raw=sys.stdin.buffer.read(size)
    assert len(raw)==size
    r3=json.loads(raw)
data=sys.stdin.buffer.read(16*1024*1024+1)
assert 0<len(data)<=16*1024*1024
db=Path("/tmp/synthetic.sqlite")
db.write_bytes(data)
db.chmod(0o600)
os.environ.update(AUDIT_DB=str(db),PENGUIN_AUTH="accounts")
sys.path.insert(0,"/app")
mark("import_application")
import server
mark("server_start")
config=uvicorn.Config(server.app,host="127.0.0.1",port=18791,log_level="critical",access_log=False)
worker=uvicorn.Server(config)
thread=threading.Thread(target=worker.run,daemon=True)
thread.start()
try:
    deadline=time.monotonic()+20
    while not worker.started and thread.is_alive() and time.monotonic()<deadline:
        time.sleep(.05)
    assert worker.started
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    def call(path,user=None,body=None):
        headers={}
        if user:
            headers["Authorization"]="Basic "+base64.b64encode(
                (user+":disposable-pr-acceptance-password").encode()).decode()
        if body is not None:
            headers["Content-Type"]="application/json"
        request=urllib.request.Request("http://127.0.0.1:18791"+path,
            headers=headers,data=None if body is None else json.dumps(body).encode())
        try:
            with opener.open(request,timeout=10) as response:
                raw=response.read(8*1024*1024+1)
                assert len(raw)<=8*1024*1024
                return response.status,json.loads(raw)
        except urllib.error.HTTPError as e:
            return e.code,None
    mark("authentication")
    endpoint="/api/workspace/pr-reviews/"
    assert call(endpoint+"list")[0]==401
    status,rows=call(endpoint+"list","reader")
    assert status==200 and rows["total"]==1
    item=rows["items"][0]
    assert call(endpoint+item["id"],"other")[0]==404
    assert call(endpoint+"list","other")[1]["total"]==0
    mark("receipt_views")
    for label,key in item["run_ids"].items():
        status,receipt=call("/api/workspace/"+key+"/product-reviews","reader")
        assert status==200 and receipt["total"]==1
        assert len(receipt["items"][0]["cases"])==item["reports"][label]["cases"]
    mark("collaboration_history")
    key=item["run_ids"]["ordinary"]
    status,inbox=call("/api/workspace/"+key,"reader")
    assert status==200
    case=next(c for c in inbox["investigations"] if c["origin"]=="manual")
    assert case["version"]==8 and case["decision"]["status"]=="deferred"
    path="/api/workspace/"+key+"/"+case["id"]+"/notes"
    body={"expected_version":7,"kind":"comment","text":"Synthetic runtime smoke"}
    mark("write_permissions")
    assert call(path,"recovery-reviewer",body)[0]==409
    body["expected_version"]=8
    assert call(path,"reader",body)[0]==403
    assert call(path,"other",body)[0]==404
    mark("append_event")
    status,event=call(path,"recovery-reviewer",body)
    assert status==200 and event["version"]==9
    status,history=call("/api/runs/"+key+"/history","reader")
    assert status==200 and len(history)==9
    result={"status":"verified","files_verified":len(expected),
        "events_before":8,"events_after":9,"cross_scope_denied":True,
        "viewer_write_denied":True,"stale_edit_rejected":True,"actual_http":True}
    if r3 is not None:
        mark("r3_receipts")
        from store import publish,database
        from product_receipt import validate
        report=r3["report"]
        envelopes=r3["envelopes"]
        assert report["repo"]=="synthetic/operational-fixture" and len(envelopes)==3
        for envelope in envelopes:
            validate(envelope,report)
        new_key=publish(report)
        assert new_key not in item["run_ids"].values()
        path="/api/workspace/"+new_key+"/product-reviews"
        os.environ["REVIEW_ENGINE_PUBLISHERS"]="recovery-reviewer,reader,other"
        assert call(path,"reader",envelopes[-1])[0]==403
        assert call(path,"other",envelopes[-1])[0]==404
        os.environ["REVIEW_ENGINE_PUBLISHERS"]="recovery-reviewer"
        with database() as conn:
            before=conn.execute("SELECT count(*) FROM events").fetchone()[0]
        for envelope in envelopes:
            status,accepted=call(path,"recovery-reviewer",envelope)
            assert status==200 and accepted["digest"]==envelope["sha256"]
            assert call(path,"recovery-reviewer",envelope)==(200,accepted)
        status,view=call(path,"reader")
        assert status==200 and view["total"]==3
        assert [row["receipt_sha256"] for row in view["items"]]==[e["sha256"] for e in reversed(envelopes)]
        assert not any("dependency_intelligence" in c for c in view["items"][-1]["cases"])
        for item_view,envelope in zip(view["items"][:2],reversed(envelopes[1:])):
            actual={c["id"]:c["dependency_intelligence"] for c in item_view["cases"] if "dependency_intelligence" in c}
            wanted={c["id"]:c["dependency_intelligence"] for c in envelope["receipt"]["cases"] if "dependency_intelligence" in c}
            assert actual==wanted and len(actual)==10
        evidence=[c["dependency_intelligence"] for c in view["items"][0]["cases"] if "dependency_intelligence" in c]
        assert all(c["aggregate"]=="affected_range_match" and c["review_required"] and c["applicability"]=="not_assessed" for c in evidence)
        assert sum(c["selection"]["withdrawal_recovery"]["verified_absent"] for c in evidence)==20
        assert sum(c["selection"]["source_status_counts"]["unknown"] for c in evidence)==22
        assert call(path,"other")[0]==404
        assert call(path+"?limit=1&offset=1","reader")[1]["items"][0]["receipt_sha256"]==envelopes[1]["sha256"]
        with database() as conn:
            assert conn.execute("SELECT count(*) FROM events").fetchone()[0]==before
        result.update(r3_receipt_http=True,r3_cases=len(evidence),r3_receipts=3,
                      r3_receipt_idempotent=True,r3_cross_scope_denied=True,r3_viewer_write_denied=True,
                      r3_historical_receipts_readable=True,r3_no_review_events=True,
                      r3_latest_sha256=envelopes[-1]["sha256"])
    elif len(sys.argv)==3:
        mark("semantic_receipts")
        fixture=json.loads(sys.argv[2])
        report,envelope=fixture["report"],fixture["envelope"]
        assert report["repo"]=="synthetic/operational-fixture"
        assert len(report["findings"])==4 and report["title"]=="Synthetic semantic receipt"
        from store import publish
        from product_receipt import validate
        validate(envelope,report)
        new_key=publish(report)
        assert new_key not in item["run_ids"].values()
        path="/api/workspace/"+new_key+"/product-reviews"
        os.environ["REVIEW_ENGINE_PUBLISHERS"]="recovery-reviewer"
        assert call(path,"reader",envelope)[0]==403
        assert call(path,"other",envelope)[0]==403
        os.environ["REVIEW_ENGINE_PUBLISHERS"]="recovery-reviewer,reader,other"
        assert call(path,"reader",envelope)[0]==403
        assert call(path,"other",envelope)[0]==404
        os.environ["REVIEW_ENGINE_PUBLISHERS"]="recovery-reviewer"
        status,accepted=call(path,"recovery-reviewer",envelope)
        assert status==200 and accepted["digest"]==envelope["sha256"]
        assert call(path,"recovery-reviewer",envelope)==(200,accepted)
        status,view=call(path,"reader")
        assert status==200 and view["total"]==1
        cases=view["items"][0]["cases"]
        observed={v for c in cases for v in c["observations"]}
        assert observed=={"urlopen_named_call","password_like_literal","docker_stage_user_missing",
                          "docker_stage_healthcheck_missing"}
        assert len(cases)==4 and all(c["applicability"]=="not_assessed" and c["review_required"] for c in cases)
        assert "SYNTHETIC_ONLY_VALUE" not in json.dumps(view)
        assert call(path,"other")[0]==404
        for old_key in item["run_ids"].values():
            status,old=call("/api/workspace/"+old_key+"/product-reviews","reader")
            assert status==200 and old["total"]==1
        result.update(semantic_receipt_http=True,semantic_cases=4,semantic_receipt_idempotent=True,
                      historical_receipts_readable=True,semantic_publisher_denied=True,
                      semantic_cross_scope_denied=True,synthetic_receipt_sha256=envelope["sha256"])
    mark("completed")
    print(json.dumps(result))
finally:
    worker.should_exit=True
    thread.join(timeout=10)
"""


def command(prefix,image,name,payload,*,fixture=None,r3=False):
    require(not (fixture is not None and r3),"Choose one fixture mode")
    require(IMAGE.fullmatch(image),"Full existing image ID required")
    args=prefix+["run","--name",name,"--rm","-i","--pull=never","--network","none",
                   "--read-only","--tmpfs","/tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777",
                   "--user","65534:65534","--cap-drop","ALL","--security-opt","no-new-privileges",
                   "--pids-limit","128","--cpus","2","--memory","512m",
                   "--env","PYTHONDONTWRITEBYTECODE=1","--entrypoint","python",image,
                   "-I","-B","-c",PROBE,json.dumps(payload,sort_keys=True)]
    if r3:
        args.append("r3-stdin")
    if fixture is not None:
        raw=json.dumps(fixture,sort_keys=True)
        require(len(raw)<=64*1024,"Synthetic fixture exceeds argument budget")
        args.append(raw)
    return args


STEPS=("import_runtime","payload","database","import_application","server_start",
       "authentication","receipt_views","collaboration_history","write_permissions",
       "append_event","completed")


def probe_result(stdout,stderr,code,*,semantic=False,r3=False):
    require(not (semantic and r3),"Choose one probe mode")
    """Only fixed stage names and recognized error classes leave the probe."""
    require(len(stdout)<=16384 and len(stderr)<=65536,"Probe output exceeds budget")
    lines=stdout.decode("utf-8",errors="replace").splitlines()
    stages=[line.removeprefix("PENGUIN_SMOKE_STAGE:") for line in lines
            if line.startswith("PENGUIN_SMOKE_STAGE:")]
    steps=STEPS[:-1]+("r3_receipts","completed") if r3 else (STEPS[:-1]+("semantic_receipts","completed") if semantic else STEPS)
    require(stages==list(steps[:len(stages)]),"Unexpected runtime stage sequence")
    if code:
        # Do not expose arbitrary Docker output, traceback, source or paths.
        known=("AssertionError","ModuleNotFoundError","ImportError","PermissionError",
               "OperationalError","MemoryError","TimeoutError","URLError",
               "Address already in use","invalid mount config","invalid argument",
               "failed to create","no such image","exec format error")
        err=stderr.decode("utf-8",errors="replace")
        return {"status":"incomplete","probe_stage":stages[-1] if stages else "docker_launch",
                "exit_code":code,"diagnostic":next((x for x in known if x in err),"unclassified")}
    require(stages==list(steps),"Probe stages incomplete")
    records=[line for line in lines if not line.startswith("PENGUIN_SMOKE_STAGE:")]
    require(len(records)==1,"Unexpected probe records")
    return json.loads(records[0])


def r3_input(fixture,data):
    from app.product_receipt import validate,SCHEMA,R3_SCHEMA
    require(isinstance(fixture,dict) and set(fixture)=={"report","envelopes"}
            and fixture["report"]["repo"]==REPO,"Only accepted synthetic operational report required")
    report=fixture["report"]
    envelopes=fixture["envelopes"]
    require(isinstance(envelopes,list) and len(envelopes)==3,"Three receipt generations required")
    for value,schema in zip(envelopes,(SCHEMA,R3_SCHEMA,R3_SCHEMA)):
        body,_=validate(value,report)
        require(body["schema"]==schema,"Receipt generation differs")
    raw=json.dumps(fixture,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
    require(0<len(raw)<=MAX_R3_FIXTURE,"R3 fixture budget")
    return len(raw).to_bytes(8,"big")+raw+data


def smoke(image,source,commit,*,consent=False,endpoint=None,fixture=None,r3_fixture=None):
    require(not (fixture is not None and r3_fixture is not None),"Choose one fixture mode")
    require(consent is True and isinstance(image,str) and IMAGE.fullmatch(image),
            "Explicit disposable container consent and full image ID required")
    data=synthetic_database(source)
    original=hashlib.sha256(data).hexdigest()
    payload=expected_payload(commit)
    if fixture is not None:
        from app.product_receipt import validate
        require(set(fixture)=={"report","envelope"} and fixture["report"]["repo"]==REPO
                and fixture["report"]["title"]=="Synthetic semantic receipt"
                and len(fixture["report"]["findings"])==4,"Expected authored synthetic receipt fixture")
        validate(fixture["envelope"],fixture["report"])
    if r3_fixture is not None:
        data=r3_input(r3_fixture,data)
    if endpoint is None:
        context=run_command(["docker","context","show"])
        require(re.fullmatch(r"[A-Za-z0-9_.-]{1,100}",context),"Invalid local Docker context")
        endpoint=run_command(["docker","context","inspect",context,"--format","{{.Endpoints.docker.Host}}"])
    prefix=["docker","--host",local_socket(endpoint)]
    require(run_command(prefix+["image","inspect","--format","{{.Id}}",image])==image,
            "Exact local image unavailable")
    config=json.loads(run_command(prefix+["image","inspect","--format","{{json .Config}}",image]))
    require(config.get("User")=="65534" and config.get("WorkingDir")=="/app"
            and not config.get("Volumes") and not config.get("Entrypoint")
            and config.get("Cmd")==["uvicorn","server:app","--host","0.0.0.0","--port","8080"],
            "Image runtime configuration differs")
    name="penguin-runtime-smoke-"+uuid.uuid4().hex
    env={k:v for k,v in os.environ.items() if k in ("PATH","HOME","TMPDIR","LANG","LC_ALL")}
    try:
        r=subprocess.run(command(prefix,image,name,payload,fixture=fixture,r3=r3_fixture is not None),input=data,stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE,env=env,timeout=120,check=False)
        result=probe_result(r.stdout,r.stderr,r.returncode,semantic=fixture is not None,r3=r3_fixture is not None)
        if result["status"]=="incomplete":
            return dict(result,schema="appsec.container-smoke.v1",image_id=image,
                        engine_commit=commit,production_approved=False)
        require(result["status"]=="verified" and result["files_verified"]==len(payload)
                and result["events_after"]==9 and result["events_before"]==8
                and all(result[k] is True for k in ("actual_http","cross_scope_denied",
                    "viewer_write_denied","stale_edit_rejected")),"Runtime smoke incomplete")
        if fixture is not None:
            require(result.get("semantic_receipt_http") is True and result.get("semantic_cases")==4
                    and result.get("semantic_receipt_idempotent") is True
                    and result.get("historical_receipts_readable") is True
                    and result.get("semantic_publisher_denied") is True
                    and result.get("semantic_cross_scope_denied") is True
                    and result.get("synthetic_receipt_sha256")==fixture["envelope"]["sha256"],
                    "New receipt HTTP acceptance incomplete")
        if r3_fixture is not None:
            require(result.get("r3_cases")==10 and result.get("r3_receipts")==3
                    and result.get("r3_latest_sha256")==r3_fixture["envelopes"][-1]["sha256"]
                    and all(result.get(k) is True for k in ("r3_receipt_http","r3_receipt_idempotent",
                        "r3_cross_scope_denied","r3_viewer_write_denied","r3_historical_receipts_readable","r3_no_review_events")),
                    "R3 HTTP acceptance incomplete")
        require(file_identity(source)["sha256"]==original,"Source checkpoint changed")
        return dict(result,schema="appsec.container-smoke.v1",image_id=image,engine_commit=commit,
                    source_unchanged=True,downloads=0,external_writes=0,production_approved=False)
    finally:
        # Only our unique disposable container; never prune other resources.
        subprocess.run(prefix+["rm","-f",name],env=env,stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL,timeout=15,check=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--image-id",required=True)
    p.add_argument("--source",type=Path,required=True)
    p.add_argument("--commit",required=True)
    p.add_argument("--authorize-disposable-container",action="store_true",required=True)
    a=p.parse_args()
    try:
        r=smoke(a.image_id,a.source,a.commit,consent=a.authorize_disposable_container)
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as exc:
        r={"status":"incomplete","reason":type(exc).__name__,"production_approved":False}
    print(json.dumps(r,indent=2))
    return 0 if r["status"]=="verified" else 2


if __name__=="__main__":
    raise SystemExit(main())
