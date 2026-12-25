"""GitHub App user authorization and read-only CI evidence for personal workspaces."""
import base64
import hashlib
import http.client
import json
import logging
import os
from pathlib import Path
import re
import secrets
import threading
import time
from typing import Literal
from urllib.parse import urlencode

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

import session_api as sessions
from store import database

log = logging.getLogger("uvicorn.error")
router = APIRouter(prefix="/api/operations")
CONFIG = Path("/model-config/github-app.json")
FLOW = "__Host-penguin_github"
WORKSPACE = "/workspace/app/repositories"
LOCK = threading.Lock()
TOKENS = {}
PUBLIC = {"github.status", "github.start", "github.callback"}


def config(request):
    host = os.getenv("APPSEC_PUBLIC_HOST")
    if not sessions.signup_enabled() or not host or request.headers.get("host") != host:
        return None
    try:
        values = json.loads(CONFIG.read_text())
        if all(re.fullmatch(r"[A-Za-z0-9_.-]{3,160}", values[k]) for k in ("client_id", "client_secret", "slug")):
            return values
    except (OSError, ValueError, TypeError, KeyError):
        pass
    return None


def fetch(path, token=None, form=None):
    conn = http.client.HTTPSConnection("github.com" if form else "api.github.com", timeout=7)
    headers = {"User-Agent": "Penguin-review", "Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    if form:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    try:
        conn.request("POST" if form else "GET", path, urlencode(form) if form else None, headers)
        response = conn.getresponse()
        if response.status != 200:
            log.warning("Penguin GitHub %s HTTP %d", "authorization" if form else "read", response.status)
        if response.status in (401, 403, 404):
            raise HTTPException(403, "Check your GitHub installation and permissions, then sign in again.")
        if response.status == 200:
            data = response.read(4_000_001)
            if len(data) <= 4_000_000:
                return json.loads(data)
    except (OSError, http.client.HTTPException, ValueError):
        pass
    finally:
        conn.close()
    raise HTTPException(502, "GitHub could not return this request. Try again.")


def callback():
    return "https://" + os.environ["APPSEC_PUBLIC_HOST"] + "/api/operations/github.callback"


@router.get("/github.status")
def status(request: Request):
    return {"enabled": bool(config(request))}


@router.get("/github.start")
def start(request: Request):
    cfg = config(request)
    if not cfg:
        raise HTTPException(503, "GitHub sign-in is not configured")
    sessions.rate_limit(request, "github.start")
    state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    response = RedirectResponse("https://github.com/login/oauth/authorize?" + urlencode({
        "client_id": cfg["client_id"], "redirect_uri": callback(), "state": state,
        "code_challenge": challenge, "code_challenge_method": "S256"}), 303)
    response.set_cookie(FLOW, state + "." + verifier, secure=True, httponly=True, samesite="lax", max_age=600)
    return response


def remember(session_id, token=None):
    now = time.monotonic()
    with LOCK:
        for key in list(TOKENS):
            if TOKENS[key][0] <= now:
                del TOKENS[key]
        if token:
            if len(TOKENS) >= 256:
                del TOKENS[next(iter(TOKENS))]
            TOKENS[session_id] = (now + sessions.IDLE, token)
        return TOKENS.get(session_id, (0, None))[1]


@router.get("/github.callback")
def finish(request: Request, state: str = "", code: str = ""):
    cfg = config(request)
    expected, _, verifier = request.cookies.get(FLOW, "").partition(".")
    if (not cfg or not sessions.TOKEN.fullmatch(state) or not sessions.TOKEN.fullmatch(expected)
            or not secrets.compare_digest(expected, state) or not re.fullmatch(r"[\w-]{64}", verifier)
            or not re.fullmatch(r"[a-zA-Z0-9_-]{1,256}", code)):
        return RedirectResponse("/workspace/app/login?github=cancelled", 303)
    sessions.rate_limit(request, "github.callback")
    grant = fetch("/login/oauth/access_token", form={"client_id": cfg["client_id"],
                  "client_secret": cfg["client_secret"], "code": code,
                  "redirect_uri": callback(), "code_verifier": verifier})
    token = grant.get("access_token")
    if not token:
        return RedirectResponse("/workspace/app/login?github=cancelled", 303)
    uid = fetch("/user", token).get("id")
    if type(uid) is not int or uid <= 0:
        raise HTTPException(403, "GitHub account unavailable")
    with database() as db:
        sessions.schema(db)
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS github_users (uid INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL)")
        row = db.execute("SELECT name FROM github_users WHERE uid=?", (uid,)).fetchone()
        if row:
            user = row[0]
            if not db.execute("""SELECT 1 FROM personal_accounts p JOIN users u ON u.name=p.user
                              WHERE p.user=? AND u.role='viewer'""", (user,)).fetchone():
                raise HTTPException(403, "Personal account unavailable")
        else:
            user = "gh-" + secrets.token_hex(14)
            salt = secrets.token_bytes(16)
            db.execute("INSERT INTO users VALUES(?,?,?,?)",
                       (user, "viewer", salt, sessions.derive(secrets.token_urlsafe(48), salt)))
            db.execute("INSERT INTO scopes VALUES(?,?)", (user, "[]"))
            db.execute("INSERT INTO personal_accounts VALUES(?,?)", (user, "personal-" + secrets.token_hex(12)))
            db.execute("INSERT INTO github_users VALUES(?,?)", (uid, user))
        response = sessions.create_session(db, user, request, personal=True)
        sid = db.execute("SELECT id FROM web_sessions WHERE rowid=last_insert_rowid()").fetchone()[0]
    remember(sid, token)
    log.info("Penguin GitHub sign-in complete")
    # End the cross-site redirect chain before using the Strict session cookie.
    page = HTMLResponse(f'<meta http-equiv="refresh" content="0;url={WORKSPACE}">'
                        f'<a href="{WORKSPACE}">Continue to Penguin</a>')
    page.headers.append("set-cookie", response.headers["set-cookie"])
    response = page
    response.headers["referrer-policy"] = "no-referrer"
    response.delete_cookie(FLOW, secure=True, httponly=True, samesite="lax")
    return response


def context(request):
    cfg = config(request)
    token = remember(request.state.session) if cfg and request.state.session else None
    if not token:
        raise HTTPException(403, "Sign in again with GitHub to load repositories.")
    return cfg, token


@router.get("/github.installations")
def installations(request: Request, page: int = 1):
    if not config(request) or not request.state.session or not remember(request.state.session):
        return {"connected": False}
    cfg, token = context(request)
    data = fetch(f"/user/installations?per_page=100&page={max(page,1)}", token)
    log.info("Penguin GitHub installations %s", "visible" if data["installations"] else "empty")
    return {"connected": True, "install": f"https://github.com/apps/{cfg['slug']}/installations/new",
            "more": page * 100 < data["total_count"],
            "accounts": [{"id": a["id"], "login": a["account"]["login"]} for a in data["installations"]]}


def repositories_for(token, installation, page):
    if installation <= 0 or page <= 0:
        raise HTTPException(422, "Choose an installation and page")
    return fetch(f"/user/installations/{installation}/repositories?per_page=100&page={page}", token)


@router.get("/github.repositories")
def repositories(request: Request, installation: int, page: int = 1):
    _, token = context(request)
    data = repositories_for(token, installation, page)
    log.info("Penguin GitHub repositories %s", "visible" if data["repositories"] else "empty")
    return {"more": page * 100 < data["total_count"], "repos": [
        {"id": r["id"], "name": r["full_name"], "branch": r["default_branch"]} for r in data["repositories"]]}


@router.get("/github.evidence")
def evidence(request: Request, installation: int, repo: int, page: int = 1):
    _, token = context(request)
    data = repositories_for(token, installation, page)
    selected = next((r for r in data["repositories"] if r["id"] == repo), None)
    if not selected or not re.fullmatch(r"[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+", selected["full_name"]):
        raise HTTPException(403, "Repository is no longer available on this page. Refresh the list.")
    name, branch = selected["full_name"], selected["default_branch"]
    query = urlencode({"branch": branch, "per_page": 30})
    runs = fetch(f"/repos/{name}/actions/runs?{query}", token)["workflow_runs"]
    log.info("Penguin GitHub workflow response %s", "received" if runs else "empty")
    return {"name": name, "branch": branch, "runs": [
        {k: row[k] for k in ("id", "name", "workflow_id", "head_sha", "created_at", "status", "conclusion")}
        for row in runs if row["head_branch"] == branch and row["head_repository"]
        and row["head_repository"]["id"] == repo]}




class Summary(sessions.Input):
    concern: Literal["failed", "incomplete", "passed", "empty"]
    decision: Literal["open", "accepted", "deferred", "follow-up"]


INFERENCE = threading.BoundedSemaphore(1)


@router.post("/github.advice")
def advice(body: Summary, request: Request):
    if not request.state.session or os.getenv("PENGUIN_REVIEW_MODEL") != "1":
        raise HTTPException(503, "Model unavailable")
    sessions.rate_limit(request, "review.advice", request.state.session)
    if not INFERENCE.acquire(blocking=False):
        raise HTTPException(429, "Model busy")
    connection = http.client.HTTPConnection("penguin-classroom-model", 11434, timeout=15)
    try:
        prompt = (f"Software quality review. Evidence status: {body.concern}. Reviewer: {body.decision}. "
                  "Choose a follow-up focus: scope for evidence gaps, owner for unresolved work, "
                  "revision for verification. Return JSON with key focus.")
        payload = {"model": "qwen2.5:0.5b", "stream": False, "prompt": prompt,
                   "options": {"num_ctx": 1024, "num_predict": 32, "temperature": 0},
                   "format": {"type": "object", "required": ["focus"], "properties": {
                       "focus": {"type": "string", "enum": ["scope", "owner", "revision"]}}}}
        connection.request("POST", "/api/generate", json.dumps(payload), {"Content-Type": "application/json"})
        response = connection.getresponse()
        if response.status == 200:
            result = json.loads(response.read(16384))
            focus = json.loads(result["response"])["focus"]
            if result["done"] is True and focus in ("scope", "owner", "revision"):
                return {"model": payload["model"], "focus": focus}
    except (ValueError, KeyError, TypeError, OSError, http.client.HTTPException):
        pass
    finally:
        connection.close()
        INFERENCE.release()
    raise HTTPException(503, "Model unavailable")
