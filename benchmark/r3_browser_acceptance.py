"""Browser-level acceptance using the accepted R3 synthetic reports.

No new scanner, model, Docker build, production database, external requests or
private PR data. Serves the exact already accepted deployment payload on loopback.
Uses the existing Node/Playwright browser workflow, without installing anything.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

from app.release_evidence import verify
from app.trusted_pr import worker_environment
from app.workspace_recovery import private_dir,private_file,file_identity
from benchmark.r3_runtime_acceptance import accepted_fixtures
from benchmark.container_smoke import expected_payload,IMAGE
from benchmark.product_cycle import read_doc,persist,revision
from benchmark.product_pr import SUITES
from benchmark.release_rehearsal import ROOT,git
from benchmark.next_acceptance import failure

ACCEPTED="5a8b8e42c9d73a146ac1aa7f843f63b7c65ee2c3"
IMAGE_ID="sha256:8631bce185dc87bd0a08769947da9bbd0250b9c63cd401568a4dc06f00b7536d"
ALLOWED={"benchmark/r3_browser_acceptance.py","tests/browser_r3.cjs",
         "docs/architecture/r3-browser-acceptance.md"}


def require(ok,message):
    if not ok:
        raise ValueError(message)


def historical_runtime(folder,fixtures):
    folder=private_dir(folder)
    doc=read_doc(folder/"receipt.json")
    require(doc["engine_commit"]==ACCEPTED and doc["status"]=="verified_r3_actual_http"
            and doc["cases_verified"]==20 and doc["historical_evidence_unchanged"] is True
            and doc["production_approved"] is False and doc["image_id"]==IMAGE_ID
            and doc["service_cutover_performed"] is False,"Expected accepted runtime receipt")
    require(doc["gate"]==read_doc(folder/"gate.json")
            and doc["runtime"]==read_doc(folder/"runtime.json")
            and doc["runtime"]==read_doc(folder/"runtime/receipt.json"),"Runtime checkpoint differs")
    manifest=verify(folder/"gate",ACCEPTED,SUITES)
    require(manifest["tests_passed"]==329 and manifest["suites_passed"]==50,
            "Historical gate differs")
    for role,fixture in fixtures.items():
        row=doc["r3_"+role]
        require(row==read_doc(folder/("r3_"+role+".json")) and row["status"]=="verified"
                and row["image_id"]==IMAGE_ID and row["engine_commit"]==ACCEPTED
                and row["r3_latest_sha256"]==fixture["envelopes"][-1]["sha256"]
                and row["r3_cases"]==10 and row["actual_http"] is True
                and row["r3_no_review_events"] is True,"Historical R3 HTTP receipt differs")
    return {"platform_tests":329,"intelligence_tests":152,"actual_http_cases":20,
            "image_id":IMAGE_ID,"status":"verified"}


BROWSER_STAGES={"module_load","browser_launch","cross_scope","final_browser_checks"} | {
    role+"_"+stage for role in ("introduced","corrected") for stage in
    ("page_load","lazy_receipts","current_evidence","historical_evidence","linked_investigations","mobile_layout")
}


def browser_diagnostic(raw,exit_code):
    # Emit fixed categories only; raw local paths/credentials remain private.
    text=raw[:65536].decode("utf-8",errors="replace")
    stages=[line.split(":",1)[1] for line in text.splitlines()
            if line.startswith("R3_BROWSER_STAGE:") and line.split(":",1)[1] in BROWSER_STAGES]
    categories=(
        ("module_missing",("MODULE_NOT_FOUND","Cannot find module")),
        ("browser_binary_missing",("Executable doesn't exist","executable doesn't exist","Failed to launch chromium because executable doesn't exist")),
        ("browser_launch_failed",("browserType.launch","Browser closed","Target page, context or browser has been closed")),
        ("browser_timeout",("TimeoutError","Timeout 15000ms exceeded","Timeout 30000ms exceeded")),
        ("assertion_failed",("AssertionError","ERR_ASSERTION")),
        ("unsupported_javascript",("SyntaxError","Unexpected token")),
    )
    return {"status":"incomplete","exit_code":exit_code,"last_stage":stages[-1] if stages else "unknown",
            "category":next((name for name,markers in categories if any(m in text for m in markers)),"unclassified")}


def run_browser(folder,fixtures,*,node,playwright,chrome):
    import uvicorn
    import httpx
    from starlette.responses import PlainTextResponse
    sys.path[:0]=[str(ROOT/"app"),str(ROOT/"deploy")]
    from accounts import provision
    import store
    from server import app

    # Browser exercise has no need to invoke inference or mutate decisions.
    @app.middleware("http")
    async def read_only_browser(request,call_next):
        if request.url.path.endswith("/assist"):
            return PlainTextResponse("Inference disabled in browser acceptance",status_code=403)
        if request.method!="GET" and not (
                request.method=="POST" and request.url.path.endswith("/product-reviews")):
            return PlainTextResponse("Read-only browser acceptance",status_code=403)
        return await call_next(request)

    store.DB=folder/"browser.sqlite"
    os.environ.update(PENGUIN_AUTH="accounts",REVIEW_ENGINE_PUBLISHERS="fixture-reviewer",
                      REVIEW_SOURCE_CHECKOUTS="{}")
    repo=fixtures["introduced"]["report"]["repo"]
    require(repo=="synthetic/operational-fixture","Synthetic report required")
    password=os.urandom(24).hex()
    provision("fixture-reviewer","reviewer",password,[repo])
    provision("fixture-viewer","viewer",password,[repo])
    provision("fixture-other","viewer",password,["unrelated/repo"])
    keys={role:store.publish(fixture["report"]) for role,fixture in fixtures.items()}
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0));sock.listen()
        base="http://127.0.0.1:"+str(sock.getsockname()[1])
        server=uvicorn.Server(uvicorn.Config(app,log_level="critical",access_log=False))
        thread=threading.Thread(target=server.run,kwargs={"sockets":[sock]},daemon=True)
        thread.start()
        try:
            deadline=time.monotonic()+15
            while not server.started:
                require(thread.is_alive() and time.monotonic()<deadline,"Local browser service unavailable")
                time.sleep(.05)
            index={}
            with httpx.Client(auth=("fixture-reviewer",password),trust_env=False,timeout=10) as client:
                for role,fixture in fixtures.items():
                    path=base+"/api/workspace/"+keys[role]+"/product-reviews"
                    for envelope in fixture["envelopes"]:
                        response=client.post(path,json=envelope)
                        require(response.status_code==200 and response.json()["digest"]==envelope["sha256"],
                                "Synthetic publication failed")
                    index[role]={"key":keys[role],"exact":fixture["envelopes"][1]["sha256"],
                                 "latest":fixture["envelopes"][2]["sha256"]}
            persist(folder,"browser-fixture",index)
            env={k:v for k,v in os.environ.items() if k in ("PATH","HOME","TMPDIR","LANG","LC_ALL")}
            env.update(R3_BROWSER_URL=base,FIXTURE_PASSWORD=password,
                       R3_BROWSER_FIXTURE=str(folder/"browser-fixture.json"),
                       R3_BROWSER_SCREENSHOT=str(folder/"mobile.png"),PLAYWRIGHT_MODULE=playwright)
            if chrome:
                env["CHROME_BIN"]=str(chrome)
            with (folder/"browser.log").open("xb") as log:
                proc=subprocess.run([node,str(ROOT/"tests/browser_r3.cjs")],cwd=ROOT,
                    env=env,stdout=log,stderr=subprocess.STDOUT,timeout=180,check=False)
            raw=(folder/"browser.log").read_bytes()
            if len(raw)>65536 or proc.returncode!=0:
                persist(folder,"browser-diagnostic",browser_diagnostic(raw,proc.returncode))
                raise ValueError("Browser journey failed; inspect private browser.log")
            result=json.loads(raw.decode().splitlines()[-1])
            require(result["status"]=="verified_r3_browser" and result["page_errors"]==0
                    and result["cross_scope_denied"] is True and set(result["roles"])==set(fixtures)
                    and all(x["cases"]==10 and x["unknown_sources"]==22 and x["mobile_width"]
                            for x in result["roles"].values()),"Browser receipt differs")
            with store.database() as db:
                require(db.execute("SELECT count(*) FROM events").fetchone()==(0,)
                        and db.execute("SELECT count(*) FROM product_reviews").fetchone()==(6,),
                        "Browser modified review state")
            result["screenshot_sha256"]=file_identity(private_file(folder/"mobile.png",8*1024*1024))["sha256"]
            return result
        finally:
            server.should_exit=True
            thread.join(10)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("operational","exact-baseline","recovered","runtime"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--node",default="node")
    p.add_argument("--playwright-module",default=os.getenv("PLAYWRIGHT_MODULE","playwright"))
    p.add_argument("--chrome",type=Path,default=os.getenv("CHROME_BIN"))
    p.add_argument("--authorize-local-browser",action="store_true",required=True)
    a=p.parse_args()
    os.umask(0o077)
    folder=Path(tempfile.mkdtemp(prefix="r3-browser-acceptance-",
                                 dir=private_dir(Path.home()/".penguin-experiments")))
    print("Evidence: "+str(folder),file=sys.stderr,flush=True)
    result={"schema":"appsec.r3-browser-acceptance.v1","status":"incomplete",
            "production_approved":False,"output":str(folder),"new_scans":0,"model_requests":0,
            "external_writes":0,"docker_builds":0}
    try:
        with worker_environment():
            candidate=revision()
            result["engine_commit"]=candidate
            changed=set(git(ROOT,"diff","--name-only",ACCEPTED,candidate).decode().splitlines())
            require(changed<=ALLOWED and expected_payload(candidate)==expected_payload(ACCEPTED),
                    "Deployment or worker changed since accepted runtime")
            result["phase"]="historical_evidence"
            print("CHECK accepted worker and runtime",file=sys.stderr,flush=True)
            fixtures,files,history=accepted_fixtures(a.operational,a.exact_baseline,a.recovered)
            result["runtime"]=historical_runtime(a.runtime,fixtures)
            node=shutil.which(a.node)
            require(node is not None,"Node is required")
            chrome=a.chrome
            if chrome is None:
                path=Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
                if path.is_file():
                    chrome=path
            if chrome is not None:
                require(Path(chrome).is_file(),"Chrome executable unavailable")
            result["phase"]="browser"
            print("CHECK actual browser journey",file=sys.stderr,flush=True)
            result["browser"]=run_browser(folder,fixtures,node=node,playwright=a.playwright_module,chrome=chrome)
            from benchmark.intelligence_bundle_matrix import accepted_reports
            require(all(file_identity(path)==value for path,value in files.items())
                    and accepted_reports(a.operational)==history and revision()==candidate,
                    "Historical evidence changed")
            result.update(status="verified_r3_browser",phase="completed",historical_evidence_unchanged=True)
    except Exception as exc:
        result["failure"]=failure(exc)
        if result.get("phase")=="browser":
            result["private_log"]=str(folder/"browser.log")
            diagnostic=folder/"browser-diagnostic.json"
            if diagnostic.is_file():
                result["browser_diagnostic"]=read_doc(diagnostic)
    result["limitations"]=["host_loopback_exact_accepted_payload_not_browser_inside_docker",
                           "synthetic_reports_only","no_production_cutover","no_exploitability_verdict"]
    persist(folder,"receipt",result)
    print(json.dumps(result,indent=2))
    return 0 if result["status"]=="verified_r3_browser" else 2


if __name__=="__main__":
    raise SystemExit(main())
