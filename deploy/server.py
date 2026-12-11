"""Single-team report service, accessible only inside the authenticated SSH tunnel."""
import json
import os
import urllib.request
from pathlib import Path
from typing import Literal
from fastapi import FastAPI, HTTPException, Query, Request
from starlette.middleware.trustedhost import TrustedHostMiddleware
from urllib.parse import urlsplit
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field
from agents import markdown, sarif
from accounts import authenticate
from starlette.concurrency import run_in_threadpool
from store import database, read, repo_scope, scope_clause, secret_paths
from workspace import router, Decision, save_event
from integration import router as integration_router
from catalog_api import router as catalog_router
from product_review_api import router as product_review_router
from pr_api import router as pr_review_router

from audit_jobs import router as audit_router
from frontend_bundle import PREFIX as REACT_PREFIX, router as frontend_router

app=FastAPI(title="Security review workspace")
app.include_router(router)
app.include_router(audit_router)
app.include_router(integration_router)
app.include_router(catalog_router)
app.include_router(product_review_router)
app.include_router(pr_review_router)
app.include_router(frontend_router)


app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "[::1]"])


def allowed_write_origin(origins, host):
    if not origins:
        return True  # Authenticated non-browser client.
    if len(origins) != 1 or not host:
        return False
    origin=origins[0]
    try:
        parsed=urlsplit(origin)
    except ValueError:
        return False
    return (parsed.scheme in ("http","https") and parsed.netloc==host
            and origin==f"{parsed.scheme}://{parsed.netloc}")


@app.middleware("http")
async def protect_review_writes(request: Request, call_next):
    if request.method == "POST":
        origins = request.headers.getlist("origin")
        if request.headers.get("sec-fetch-site") == "cross-site" or not allowed_write_origin(
                origins, request.headers.get("host")):
            return PlainTextResponse("Cross-origin review requests are disabled", status_code=403)
    status, username, role, repos = await run_in_threadpool(authenticate, request.headers.get("authorization", ""), request.method)
    if status != 200:
        headers = {"Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff"}
        if status == 401:
            headers["WWW-Authenticate"] = 'Basic realm="Penguin Review"'
        return PlainTextResponse("Access denied", status_code=status, headers=headers)
    request.state.username = username
    named = role in ("viewer","reviewer")
    request.state.named = named
    is_react = request.url.path == REACT_PREFIX or request.url.path.startswith(REACT_PREFIX + "/")
    if (request.url.path.startswith("/api/workspace/") or is_react) and not named:
        return PlainTextResponse("Named accounts are required for the investigation workspace", status_code=403)
    request.state.can_review = named and role == "reviewer"
    token = repo_scope.set(repos if named else None)
    try:
        response = await call_next(request)
    finally:
        repo_scope.reset(token)
    response.headers["Cache-Control"] = "private, no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


def report_for(key=None):
    try:
        return read(key)
    except KeyError:
        raise HTTPException(404,"Unknown scan")


def finding_for(key, fid):
    for r in report_for(key)["reviews"]:
        if r["id"]==fid:
            return r
    raise HTTPException(404,"Unknown finding")


def record(key,fid,kind,value):
    with database() as db:
        db.execute("INSERT INTO events(run,finding,kind,body) VALUES(?,?,?,?)",(key,fid,kind,json.dumps(value)))
    return value


@app.get("/api/runs")
def runs(limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0)):
    with database() as db:
        clause, params = scope_clause()
        rows = db.execute(f"""
            SELECT id, json_extract(body,'$.title'), json_extract(body,'$.repo'),
                   json_extract(body,'$.commit'), json_array_length(body,'$.reviews')
            FROM reports WHERE {clause} ORDER BY published DESC,rowid DESC LIMIT ? OFFSET ?
        """, (*params, limit, offset))
        return [dict(id=k,title=t,repo=r,commit=c,findings=n) for k,t,r,c,n in rows]


@app.get("/api/report")
def report(run: str|None=None):
    return report_for(run)


@app.get("/report.md",response_class=PlainTextResponse)
def export(run: str|None=None):
    return markdown(report_for(run))


@app.get("/",response_class=HTMLResponse)
def dashboard(run: str|None=None):
    try:
        report = report_for(run)
    except HTTPException as error:
        if run is None and error.status_code == 404:
            return Path(__file__).with_name("workspace.html").read_text(encoding="utf-8")
        raise
    template = Path(__file__).with_name("review.html")
    if not template.exists():
        template = Path(__file__).resolve().parents[1] / "app" / "review.html"
    return template.read_text(encoding="utf-8").replace("REPORT_PAYLOAD",json.dumps(report).replace("<",r"\u003c"))


@app.post("/api/runs/{key}/findings/{fid}/decision")
def decide(key:str,fid:str,decision:Decision,request:Request):
    return save_event(key, fid, "decision", decision, request)


@app.get("/api/runs/{key}/history")
def history(key:str):
    report_for(key)
    with database() as db:
        return [dict(seq=s,finding=f,kind=k,value=json.loads(v)) for s,f,k,v in
                db.execute("SELECT seq,finding,kind,body FROM events WHERE run=? ORDER BY seq",(key,))]


@app.post("/api/runs/{key}/findings/{fid}/assist")
def assist(key:str,fid:str):
    finding=finding_for(key,fid)
    if os.getenv("PENGUIN_OFFLINE") == "yes":
        raise HTTPException(403,"Model assistance is disabled in this workspace")
    report = report_for(key)
    paths=secret_paths(report)
    if any(row['tool']=='gitleaks' or row['file'] in paths for row in finding['evidence']):
        raise HTTPException(403,"Model assistance restricted for secret candidate files")
    if finding.get("advice") and finding["advice"].get("policy")==2 and finding["advice"].get("model")==os.getenv("PENGUIN_MODEL","qwen2.5:0.5b") and finding["advice"].get("decision_seen")==finding.get("decision"):
        return finding["advice"]
    # The model may request only these local read tools. A reviewer owns the verdict.
    tools = {
        "check_scanners": report["tools"],
        "read_rules": [(r["tool"], r["rule"]) for r in finding["evidence"]],
        "compare_locations": [(r["file"], r["line"]) for r in finding["evidence"]],
        "compare_levels": [r["severity"] for r in finding["evidence"]],
        "lookup_asvs": finding["asvs_topic"],
        "recall_review": finding.get("decision"),
    }
    roles = [
        ("Lanceur-Analyseurs", ["check_scanners", "read_rules"]),
        ("Déduplicateur", ["compare_locations", "read_rules"]),
        ("Évaluateur-Sévérité", ["compare_levels", "recall_review"]),
        ("Rédacteur-ASVS", ["lookup_asvs", "recall_review"]),
    ]
    trace = []
    context = {"family": finding["family"], "priority": finding["priority"]}
    url=os.getenv("MODEL_ENDPOINT","http://penguin-model:11434/api/generate")
    def ask(prompt,schema):
        body=dict(model=os.getenv("PENGUIN_MODEL","qwen2.5:0.5b"),prompt=prompt,format=schema,stream=False,
                  options=dict(temperature=0,num_predict=100,num_ctx=1024))
        req=urllib.request.Request(url,data=json.dumps(body).encode(),headers={"Content-Type":"application/json"})
        with urllib.request.urlopen(req,timeout=90) as reply:
            return json.loads(json.load(reply)["response"])
    try:
        for role, allowed in roles:
            prompt = f"You are the {role} audit agent. Select a tool for your stage. Prior observations: {json.dumps(context)}"
            choice = ask(prompt, {"type":"object","properties":{"tool":{"type":"string","enum":allowed}},
                                  "required":["tool"]})["tool"]
            if choice not in allowed:
                raise ValueError("Unexpected tool choice")
            context[choice] = tools[choice]
            trace.append({"agent":role,"tool":choice,"result":tools[choice]})
        context.update(asvs=finding["asvs_topic"], reviewer_decision=finding.get("decision"))
        questions = ["Do the reported rules refer to the same operation on this line?",
                     "What evidence supports the severity assigned to this finding?"]
        if finding["asvs_topic"]:
            questions.insert(0, "Is the digest at this location used for security or only as a non-security checksum?")
        if finding.get("decision"):
            questions.append("Does the recorded decision account for each scanner's evidence?")
        result = ask("Select the most relevant verification question for the reviewer. " + json.dumps(context),
                     {"type":"object","properties":{"question":{"type":"string","enum":questions}},"required":["question"]})
        if result.get("question") not in questions:
            raise ValueError("Unexpected review question")
    except (OSError,KeyError,ValueError) as error:
        raise HTTPException(503,"Local review model unavailable. Manual review remains available.") from error
    return record(key,fid,"advice",dict(policy=2,question=result["question"][:600],trace=trace,model=os.getenv("PENGUIN_MODEL","qwen2.5:0.5b"),decision_seen=finding.get("decision")))

@app.get("/report.sarif")
def export_sarif(run: str|None=None):
    return sarif(report_for(run))
