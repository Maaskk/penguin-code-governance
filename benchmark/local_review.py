"""Operator-owned localhost human review session, never the source workspace.

No scanners, hosted inference, upload, or production deployment. Existing
workspace UI only. Human writes are restricted to the explicit private copy.
"""
import argparse
import getpass
import json
import os
from pathlib import Path
import re
import sys
from contextlib import closing

from app.workspace_recovery import backup,restore,verify,file_identity,private_dir,private_file,connect_read
from app.product_pr import load_completed,STAGES,SCHEMA
from app.durable_workflow import digest,encode
from app.source_evidence import GitEvidence
from app.trusted_pr import worker_environment
from benchmark.verify_private_pr import verify_admission
from benchmark.release_rehearsal import ROOT

USERNAME=re.compile(r"[A-Za-z0-9_.-]{1,80}")
WRITE=re.compile(r"/api/(?:workspace/[0-9a-f]{24}/(?:reports|[^/]+/(?:notes|assignment|status|evidence-response))|runs/[0-9a-f]{24}/findings/[^/]+/decision)")


def require(ok,message):
    if not ok:
        raise ValueError(message)


class OperatorInputError(ValueError):
    """Safe, fixed local input diagnostics; never includes credentials."""


def input_check(ok,message):
    if not ok:
        raise OperatorInputError(message)


def check_session(job,source,session,repo,number,head,review_id):
    source=Path(source).absolute()
    session=private_dir(session)
    target=session/"workspace.sqlite"
    require(target.resolve()!=source.resolve() and not target.samefile(source),"Workspace aliases original")
    original=verify_admission(job,source,repo,number,head,review_id)
    initial=verify(session/"initial-backup")
    checkpoint=verify_admission(job,session/"initial-backup/workspace.sqlite",repo,number,head,review_id)
    current=verify_admission(job,target,repo,number,head,review_id)
    require(checkpoint["reports"]==current["reports"]==original["reports"]
            and checkpoint["human_events"]==0 and checkpoint["workspace_table_counts"]["users"]==0
            and initial["table_counts"]["events"]==0,"Session checkpoint differs")
    with closing(connect_read(target)) as db:
        rows=db.execute("SELECT u.role,s.repos FROM users u LEFT JOIN scopes s ON u.name=s.name").fetchall()
        require(len(rows)==1 and rows[0][0]=="reviewer" and json.loads(rows[0][1])==[repo],
                "Expected one scoped reviewer")
        decision_counts=dict(db.execute("SELECT json_extract(body,'$.status'),count(*) FROM events "
                                        "WHERE kind='decision' GROUP BY 1").fetchall())
    require(set(decision_counts)<={"confirmed","dismissed","deferred"},"Unexpected decision status")
    return {"schema":"appsec.local-review-session-check.v1","status":"verified",
            "original_human_events":original["human_events"],"session_human_events":current["human_events"],
            "decision_events":decision_counts,"ordinary_scanner_cases":current["reports"]["ordinary"]["cases"],
            "initial_checkpoint_verified":True,"sealed_evidence_verified":True,
            "scoped_reviewer_verified":True,"production_approved":False,
            "limitations":["counts_are_events_not_final_case_verdicts","no_browser_login_test",
                           "not_production_approval"]}


SOURCE_ROUTE=re.compile(r"/api/workspace/([0-9a-f]{24})/[^/]+/source/[0-9]+")


def source_binding(job,source,checkout,repo,number,head,review_id):
    """Local-only lookup, restricted to the ordinary report's sealed revision."""
    accepted=verify_admission(job,source,repo,number,head,review_id)
    job=private_dir(job)
    dbpath=private_file(job/"pr.sqlite")
    require(dbpath.stat().st_nlink==1,"Independent sealed job required")
    identity=file_identity(dbpath)
    with worker_environment():
        dossier,reports=load_completed(job,repo,number,head)
        with closing(connect_read(dbpath)) as db:
            raw=db.execute("SELECT contract FROM job WHERE id=1").fetchone()[0]
        require(isinstance(raw,bytes) and 0<len(raw)<=1024*1024,"Invalid source scope contract")
        wrapped=json.loads(raw)
        contract=wrapped["execution_contract"]
        require(wrapped["stage_order"]==list(STAGES) and contract["schema"]==SCHEMA
                and digest(encode(contract))==dossier["contract_sha256"]
                and digest(encode(dossier))==review_id,
                "Source scope contract differs")
        checkout=Path(checkout).resolve(strict=True)
        require(checkout.is_dir() and str(checkout)==contract["checkout"],
                "Original sealed checkout required")
        evidence=GitEvidence(checkout,head)
        top=Path(evidence._git("rev-parse","--show-toplevel").decode().strip()).resolve()
        require(top==checkout,"Checkout root differs")
        GitEvidence(checkout,dossier["pr"]["merge_base"])
        restricted=set(contract["secret_paths"])
        require(not any(r["file"] in restricted or r["tool"]=="gitleaks"
                        for r in reports["ordinary"][0]["findings"]),
                "Restricted observation in ordinary report")
    require(file_identity(dbpath)==identity,"Sealed job changed")
    return {repo:str(checkout)},accepted["reports"]["ordinary"]["run_id"]


def permitted(method,path,source_run=None):
    if "/source/" in path and path.startswith("/api/workspace/"):
        route=SOURCE_ROUTE.fullmatch(path)
        return (method in ("GET","HEAD") and source_run is not None
                and route is not None and route.group(1)==source_run)
    return method in ("GET","HEAD") or (method=="POST" and WRITE.fullmatch(path) is not None)


def guarded(app,source_run=None):
    from starlette.responses import PlainTextResponse
    async def application(scope,receive,send):
        if scope["type"]=="http" and not permitted(scope["method"],scope["path"],source_run):
            await PlainTextResponse("Only local human-review operations are enabled",status_code=403)(scope,receive,send)
            return
        await app(scope,receive,send)
    return application


def prepare(job,source,session,repo,number,head,review_id,username,password,*,resume=False):
    require(isinstance(username,str) and USERNAME.fullmatch(username),"Invalid reviewer username")
    require(isinstance(password,str) and 14<=len(password)<=256,"Password length must be 14 to 256")
    source=Path(source).absolute()
    original=verify_admission(job,source,repo,number,head,review_id)
    identity=file_identity(source)
    session=Path(session).absolute()
    session=private_dir(session.parent)/session.name
    require(session!=source and not session.is_symlink() and session not in source.parents,
            "Independent review session directory required")
    checkpoint=session/"initial-backup"
    target=session/"workspace.sqlite"
    if resume:
        private_dir(session)
        verify(checkpoint)
        audit=verify_admission(job,target,repo,number,head,review_id)
        require(audit["reports"]==original["reports"],"Review session evidence differs")
        with closing(connect_read(target)) as db:
            rows=db.execute("SELECT u.name,u.role,s.repos FROM users u LEFT JOIN scopes s ON u.name=s.name").fetchall()
        require(len(rows)==1 and rows[0][:2]==(username,"reviewer")
                and json.loads(rows[0][2])==[repo],"Session reviewer or scope differs")
    else:
        require(original["workspace_table_counts"]["users"]==0 and original["human_events"]==0,
                "Expected original unreviewed workspace")
        session.mkdir(mode=0o700)
        manifest=backup(source,checkpoint)
        require(verify(checkpoint)==manifest,"Initial review checkpoint differs")
        restore(checkpoint,target)
    require(target.resolve()!=source.resolve() and not target.samefile(source),"Workspace aliases original")
    sys.path[:0]=[str(ROOT/"app"),str(ROOT/"deploy")]
    os.environ.update(AUDIT_DB=str(target),PENGUIN_AUTH="accounts",
                      REVIEW_SOURCE_CHECKOUTS="{}",REVIEW_ENGINE_PUBLISHERS="",
                      PENGUIN_CATALOG_DB=str(session/"unavailable-catalog.sqlite"))
    import store
    from accounts import provision
    store.DB=target
    provision(username,"reviewer",password,[repo])
    require(file_identity(source)==identity,"Source changed during session preparation")
    return target,identity


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--job",type=Path,required=True)
    p.add_argument("--database",type=Path,required=True)
    p.add_argument("--session",type=Path,required=True)
    p.add_argument("--repo",required=True)
    p.add_argument("--number",type=int,required=True)
    p.add_argument("--head",required=True)
    p.add_argument("--review-id",required=True)
    p.add_argument("--reviewer",default="reviewer")
    p.add_argument("--checkout",type=Path)
    p.add_argument("--authorize-local-source",action="store_true")
    p.add_argument("--port",type=int,default=18794)
    mode=p.add_mutually_exclusive_group()
    mode.add_argument("--resume",action="store_true")
    mode.add_argument("--check-session",action="store_true")
    p.add_argument("--authorize-local-human-review",action="store_true",required=True)
    a=p.parse_args()
    os.umask(0o077)
    phase="input"
    try:
        input_check((a.checkout is not None)==a.authorize_local_source,
                    "Pair --checkout with explicit --authorize-local-source consent")
        if a.check_session:
            input_check(not a.authorize_local_source,"Session audit does not enable source lookup")
            phase="session_audit"
            result=check_session(a.job,a.database,a.session,a.repo,a.number,a.head,a.review_id)
            print(json.dumps(result,indent=2))
            return 0
        input_check(1024<=a.port<=65535,"Invalid localhost port")
        input_check(USERNAME.fullmatch(a.reviewer),"Invalid reviewer username")
        input_check(sys.stdin.isatty(),"Interactive terminal required")
        if a.resume:
            input_check(a.session.is_dir() and not a.session.is_symlink(),"Session not found; remove --resume for a new session")
        else:
            input_check(not a.session.exists() and not a.session.is_symlink(),
                        "Session already exists; use --resume without deleting it")
        password=getpass.getpass("New local reviewer password (14+ characters): ")
        input_check(14<=len(password)<=256,"Password must contain 14 to 256 characters")
        input_check(password==getpass.getpass("Confirm password: "),"Password confirmation differs")
        # This is a dedicated single-process CLI. Do not inherit provider keys.
        safe={k:v for k,v in os.environ.items() if k in ("PATH","HOME","TMPDIR","LANG","LC_ALL")}
        os.environ.clear()
        os.environ.update(safe)
        source_map,source_run={},None
        if a.authorize_local_source:
            phase="source_scope"
            source_map,source_run=source_binding(a.job,a.database,a.checkout,a.repo,a.number,a.head,a.review_id)
        phase="session_preparation"
        target,identity=prepare(a.job,a.database,a.session,a.repo,a.number,a.head,a.review_id,
                                a.reviewer,password,resume=a.resume)
        del password
        if source_run is not None:
            os.environ.update(REVIEW_SOURCE_CHECKOUTS=json.dumps(source_map),GIT_NO_LAZY_FETCH="1",
                              GIT_TERMINAL_PROMPT="0",GIT_CONFIG_NOSYSTEM="1",
                              GIT_CONFIG_GLOBAL=os.devnull,APPSEC_HOSTED_OPT_IN="no")
        from server import app
        import uvicorn
        print(json.dumps({"status":"local_review_prepared","url":f"http://127.0.0.1:{a.port}/workspace",
                          "reviewer":a.reviewer,"database":str(target),"production_approved":False,
                          "model_assistance_enabled":False,"source_lookup_enabled":source_run is not None},indent=2),flush=True)
        phase="local_server"
        uvicorn.run(guarded(app,source_run),host="127.0.0.1",port=a.port,access_log=False,
                    proxy_headers=False,log_level="warning")
        require(file_identity(a.database.absolute())==identity,"Original workspace changed")
    except KeyboardInterrupt:
        print(json.dumps({"status":"cancelled","phase":phase,"production_approved":False}))
        return 130
    except OperatorInputError as exc:
        print(json.dumps({"status":"incomplete","phase":phase,"reason":"invalid_operator_input",
                          "detail":str(exc),"production_approved":False}))
        return 2
    except Exception as exc:
        print(json.dumps({"status":"incomplete","phase":phase,"reason":type(exc).__name__,
                          "production_approved":False}))
        return 2
    return 0


if __name__=="__main__":
    raise SystemExit(main())
