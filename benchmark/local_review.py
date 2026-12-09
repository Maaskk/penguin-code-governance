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

from app.workspace_recovery import backup,restore,verify,file_identity,private_dir,connect_read
from benchmark.verify_private_pr import verify_admission
from benchmark.release_rehearsal import ROOT

USERNAME=re.compile(r"[A-Za-z0-9_.-]{1,80}")
WRITE=re.compile(r"/api/(?:workspace/[0-9a-f]{24}/(?:reports|[^/]+/(?:notes|assignment|status|evidence-response))|runs/[0-9a-f]{24}/findings/[^/]+/decision)")


def require(ok,message):
    if not ok:
        raise ValueError(message)


def permitted(method,path):
    return method in ("GET","HEAD") or (method=="POST" and WRITE.fullmatch(path) is not None)


def guarded(app):
    from starlette.responses import PlainTextResponse
    async def application(scope,receive,send):
        if scope["type"]=="http" and not permitted(scope["method"],scope["path"]):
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
    p.add_argument("--port",type=int,default=18794)
    p.add_argument("--resume",action="store_true")
    p.add_argument("--authorize-local-human-review",action="store_true",required=True)
    a=p.parse_args()
    os.umask(0o077)
    try:
        require(1024<=a.port<=65535,"Invalid localhost port")
        require(sys.stdin.isatty(),"Interactive terminal required")
        password=getpass.getpass("New local reviewer password (14+ characters): ")
        require(password==getpass.getpass("Confirm password: "),"Password confirmation differs")
        # This is a dedicated single-process CLI. Do not inherit provider keys.
        safe={k:v for k,v in os.environ.items() if k in ("PATH","HOME","TMPDIR","LANG","LC_ALL")}
        os.environ.clear()
        os.environ.update(safe)
        target,identity=prepare(a.job,a.database,a.session,a.repo,a.number,a.head,a.review_id,
                                a.reviewer,password,resume=a.resume)
        del password
        from server import app
        import uvicorn
        print(json.dumps({"status":"local_review_prepared","url":f"http://127.0.0.1:{a.port}/workspace",
                          "reviewer":a.reviewer,"database":str(target),"production_approved":False,
                          "model_assistance_enabled":False,"source_lookup_enabled":False},indent=2),flush=True)
        uvicorn.run(guarded(app),host="127.0.0.1",port=a.port,access_log=False,
                    proxy_headers=False,log_level="warning")
        require(file_identity(a.database.absolute())==identity,"Original workspace changed")
    except Exception as exc:
        print(json.dumps({"status":"incomplete","reason":type(exc).__name__,"production_approved":False}))
        return 2
    return 0


if __name__=="__main__":
    raise SystemExit(main())
