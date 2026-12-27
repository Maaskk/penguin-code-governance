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
        if not token and not form:
            if response.status == 409:
                raise HTTPException(409, "The repository is empty. Choose one with a commit.")
            if response.status in (429, 403):
                raise HTTPException(429, "Public GitHub access is limited. Try later or choose Local project folder.")
            if response.status in (404, 301, 302, 307, 308):
                raise HTTPException(404, "Check the repository name and make sure it is public on GitHub.")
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


# Public, read-only project inventory. Keep the user's installation token out of
# this path and pin the listing to the exact commit returned by GitHub.
PROJECT_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9-]{0,38}/[a-zA-Z0-9._-]{1,100}")


def public_slug(value):
    name = re.sub(r"^https://github\.com/", "", value.strip(), flags=re.I)
    name = name.removesuffix("/").removesuffix(".git")
    if not PROJECT_NAME.fullmatch(name) or name.split("/")[1] in (".", ".."):
        raise HTTPException(422, "Enter a GitHub repository as owner/project or https://github.com/owner/project.")
    return name


def public_inventory(value):
    name = public_slug(value)
    try:
        head = fetch(f"/repos/{name}/commits?per_page=1")
        if head == []:
            raise HTTPException(409, "This repository has no commits yet. Choose a project with files.")
        sha = head[0]["sha"]
        tree = head[0]["commit"]["tree"]["sha"]
        if not all(isinstance(v, str) and re.fullmatch(r"[a-f0-9]{40}", v) for v in (sha, tree)):
            raise ValueError
        listing = fetch(f"/repos/{name}/git/trees/{tree}?recursive=1")
        if listing["truncated"]:
            raise HTTPException(422, "GitHub returned only part of the file list. Use Local project folder instead.")
        if listing["sha"] != tree or not isinstance(listing["tree"], list):
            raise ValueError
        paths = [row["path"] for row in listing["tree"] if row["type"] == "blob"
                 and row["mode"] in ("100644", "100755")]
        if not paths:
            raise HTTPException(422, "No regular files found. Choose a repository with project files.")
        if not all(isinstance(p, str) and p for p in paths):
            raise ValueError
    except (KeyError, IndexError, TypeError, ValueError):
        raise HTTPException(502, "GitHub returned incomplete project data. Try again.") from None
    return {"name": name, "commit": sha, "paths": paths}


def content_checks(snapshot):
    """Inspect bounded public metadata at the same commit as the tree. Never run scripts."""
    paths = set(snapshot["paths"])
    checks = []

    def record(name, status, detail):
        checks.append(dict(name=name, status=status, detail=detail))

    def read(path):
        try:
            blob = fetch(f"/repos/{snapshot['name']}/contents/{path}?ref={snapshot['commit']}")
            if blob["encoding"] != "base64" or blob["size"] > 1_000_000:
                raise ValueError
            raw = base64.b64decode("".join(blob["content"].split()), validate=True)
            if len(raw) != blob["size"]:
                raise ValueError
            return raw.decode("utf-8-sig")
        except (HTTPException, AttributeError, TypeError, KeyError, ValueError):
            record(path, "incomplete", "Could not read this file. Check GitHub limits, UTF-8 and the 1 MB size limit.")
            return None

    if "README.md" in paths:
        text = read("README.md")
        if text is not None:
            words = len(text.split())
            record("README content", "passed" if words else "failed", f"{words} words in README.md.")

    def document(filename):
        raw = read(filename)
        if raw is not None:
            try:
                obj = json.loads(raw)
                if isinstance(obj, dict):
                    return obj
            except (ValueError, RecursionError):
                pass
            record(filename, "failed", "Expected a JSON object.")
        return None

    if "package.json" in paths:
        pkg = document("package.json")
        if pkg is not None:
            scripts = pkg.get("scripts", {})
            if isinstance(scripts, dict) and all(isinstance(v, str) for v in scripts.values()):
                commands = [k for k in ("build", "test", "lint") if scripts.get(k, "").strip()]
                record("npm scripts", "passed" if commands else "incomplete",
                       f"{len(scripts)} scripts. Build, test or lint entries found: " + (", ".join(commands) or "none"))
            else:
                record("npm scripts", "failed", "Expected a mapping of script names to commands.")
            if "package-lock.json" in paths:
                lock = document("package-lock.json")
                if lock is not None:
                    packages = lock.get("packages")
                    root = packages.get("") if isinstance(packages, dict) else None
                    keys = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
                    if not isinstance(root, dict):
                        record("npm lockfile", "incomplete", "No root package entry to compare.")
                    elif any(not isinstance(obj.get(k, {}), dict) for obj in (root, pkg) for k in keys):
                        record("npm lockfile", "failed", "Invalid dependency declaration format.")
                    else:
                        diff = [k for k in keys if pkg.get(k, {}) != root.get(k, {})]
                        record("npm lockfile", "failed" if diff else "passed",
                               "Root declarations differ in " + ", ".join(diff) if diff else
                               "Root dependency declarations match package.json.")
    return checks


@router.get("/github.project")
def project(request: Request, repository: str, inspect_files: bool = False):
    sessions.rate_limit(request, "github.project")
    snapshot = public_inventory(repository)
    if inspect_files:
        snapshot["checks"] = content_checks(snapshot)
    return snapshot


@router.get("/github.history")
def action_history(request: Request, repository: str):
    """Check run history independently of whether any workflows are still configured."""
    sessions.rate_limit(request, "github.history")
    name = public_slug(repository)
    try:
        history = fetch(f"/repos/{name}/actions/runs?per_page=1")
        workflows = fetch(f"/repos/{name}/actions/workflows?per_page=30")
        count = history["total_count"]
        total = workflows["total_count"]
        if any(type(v) is not int or v < 0 for v in (count, total)):
            raise ValueError
        last = None
        if count:
            row = history["workflow_runs"][0]
            last = {k: row[k] for k in ("id", "name", "head_branch", "head_sha", "status", "conclusion")}
            if type(last["id"]) is not int or not re.fullmatch(r"[a-f0-9]{40}", last["head_sha"]):
                raise ValueError
        listed = workflows["workflows"]
        if not isinstance(listed, list) or (total > 0 and not listed):
            raise ValueError
        choices = []
        for item in listed:
            path = item["path"]
            if (item["state"] == "active" and isinstance(item["name"], str)
                    and re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", path, re.I)):
                choices.append({"name": item["name"], "file": path.split("/")[-1]})
        return {"name": name, "runs": count, "latest": last, "workflowCount": total,
                "workflows": choices, "more": total > len(listed)}
    except (KeyError, IndexError, ValueError, TypeError):
        raise HTTPException(502, "GitHub returned incomplete workflow data. Try again.") from None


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




# Only two immutable classroom inputs are available. No URLs, rules or code are accepted.
LESSON_LOCK = threading.Lock()
LESSON_RUNS = {}
LESSON_HASH = {
    "print": "fe582854f550b2274dbf8d51b2858ffc354dc79a491434df153f8875a790c705",
    "control": "d9fe47b194511a919aa72b14d388dfd3e5d682242f6ec6ad7145c40212109508",
}


def read_lesson(tool, case):
    if tool not in ("semgrep", "codeql") or case not in LESSON_HASH:
        raise ValueError
    conn = http.client.HTTPConnection("penguin-lesson-" + tool, 8019, timeout=255)
    try:
        conn.request("POST", "/" + case, b"")
        reply = conn.getresponse()
        if reply.status != 200:
            raise ValueError
        data = json.loads(reply.read(32768))
        if data["tool"] != tool or data["revision"] != LESSON_HASH[case]:
            raise ValueError
        if not re.fullmatch("[0-9a-f]{64}", data["sha256"]) or not isinstance(data["items"], list):
            raise ValueError
        if len(data["items"]) != (1 if case == "print" else 0):
            raise ValueError
        for row in data["items"]:
            if (row["tool"] != tool or row["reportSha256"] != data["sha256"]
                    or row["path"] != "Example.java" or row["line"] != 1):
                raise ValueError
        return data
    finally:
        conn.close()


def execute_lesson(run_id, case, order):
    start = time.monotonic()
    report = dict(runId=run_id, revision=LESSON_HASH[case], items=[], hashes={}, timings={})
    for tool in order:
        with LESSON_LOCK:
            run = LESSON_RUNS[run_id]
            run["state"] = tool
        try:
            result = read_lesson(tool, case)
            report["items"].extend(result["items"])
            report["hashes"][tool] = result["sha256"]
            report["timings"][tool] = result["seconds"]
        except Exception:
            log.exception("Classroom check failed: %s", tool)
            with LESSON_LOCK:
                run.update(state="failed", tool=tool)
            return
    report["elapsed"] = round(time.monotonic() - start, 2)
    with LESSON_LOCK:
        run.update(state="complete", evidence=report)


def schedule_lesson(session, control, first):
    order = ("semgrep", "codeql") if first == "semgrep_first" else ("codeql", "semgrep")
    now = time.monotonic()
    with LESSON_LOCK:
        for key in list(LESSON_RUNS):
            entry = LESSON_RUNS[key]
            if entry["state"] not in ("complete", "failed"):
                raise HTTPException(429, "A classroom run is in progress.")
            if now - entry["time"] > 900:
                del LESSON_RUNS[key]
        key = secrets.token_hex(16)
        LESSON_RUNS[key] = dict(owner=hashlib.sha256(session.encode()).digest(), state="queued", time=now)
        threading.Thread(target=execute_lesson, args=(key, "control" if control else "print", order),
                         daemon=True).start()
    return key


@router.get("/github.classroom")
def lesson_progress(request: Request, run: str):
    session = request.state.session
    with LESSON_LOCK:
        entry = LESSON_RUNS.get(run)
        if not session or not entry or entry["owner"] != hashlib.sha256(session.encode()).digest():
            raise HTTPException(404, "Run unavailable.")
        return {k: v for k, v in entry.items() if k not in ("owner", "time")}


class Arbitration(sessions.Input):
    control: bool = False
    role: Literal["launch", "deduplicate", "severity", "asvs"]
    mode: Literal["live", "archive", "import"]
    family: Literal["console", "course", "unknown", "none"] = "none"
    levels: list[Literal["note", "warning", "error", "none", "unspecified"]] = []
    relationship: Literal["pair", "separate", "hold", "empty"] = "empty"
    priority: Literal["error", "warning", "note", "defer", "empty"] = "empty"
    same_site: bool = False
    partial: bool = False


def role_options(case):
    if len(case.levels) > 16:
        raise HTTPException(422, "Select a smaller case")
    if case.role == "launch":
        if case.mode == "live":
            return ("Choose which classroom Java style analyzer to run first. Both must run. "
                    "Semgrep is a fast pattern check. CodeQL takes longer to build a database.",
                    ["semgrep_first", "codeql_first"])
        return ("Choose how to index the two existing reports. Prioritize disagreements or source order.",
                ["conflicts_first", "source_order"])
    context = f"Rule family {case.family}. Same location across tools {case.same_site}. Levels {case.levels}. Partial {case.partial}. "
    if case.role == "deduplicate":
        match = case.family in ("console", "course") and case.same_site and not case.partial
        return (context + "Pair equivalent rules at the same line. Hold ambiguous identity for review. Keep unrelated observations separate.",
                ["pair", "hold"] if match else ["separate", "hold"])
    context += f"Correlation decision {case.relationship}. "
    if case.role == "severity":
        ranks = [v for v in ("error", "warning", "note") if v in case.levels]
        return (context + "Select a proposed triage level for this location. Prefer the highest reported level unless evidence is ambiguous. Defer if needed.",
                ranks + ["defer"] if not case.partial and ranks else ["defer", "hold"])
    context += f"Priority decision {case.priority}. "
    if case.family == "course":
        return (context + "ASVS 5.0.0 11.4.1 is a candidate only. Choose whether to ask for applicability evidence or request independent review.",
                ["request_evidence", "manual_review"])
    return (context + "A console style check has no ASVS requirement. For unknown rules request manual mapping. Never certify compliance.",
            ["no_mapping", "manual_review"])


class ProjectReview(sessions.Input):
    # Only bounded check categories and outcomes reach the model.
    role: Literal["focus", "coverage", "action", "decision"]
    checks: dict[Literal["readme", "tests", "ci", "metadata", "documentation", "scripts", "lockfile"],
                 Literal["passed", "failed", "incomplete"]]
    selected: Literal["readme", "tests", "ci", "metadata", "documentation", "scripts", "lockfile"] | None = None
    coverage: Literal["verify", "missing", "broken", "limited"] | None = None
    action: Literal["verify_revision", "request_proof", "correct", "confirm_scope"] | None = None


def project_options(case):
    if not case.checks:
        raise HTTPException(422, "No checks to review")
    context = ("Review a project snapshot. Tests and CI refer to file presence only. "
               f"No project code was executed. Checks: {case.checks}. ")
    priorities = next([key for key, value in case.checks.items() if value == status]
                      for status in ("failed", "incomplete", "passed") if status in case.checks.values())
    if case.role == "focus":
        return context + "Choose which check needs human attention first.", priorities
    if case.selected not in priorities:
        raise HTTPException(422, "Choose a check from the highest priority group")
    status = case.checks[case.selected]
    context += f"Review focus: {case.selected}. "
    options = {"failed": ["broken", "limited"], "incomplete": ["missing", "limited"],
               "passed": ["verify", "limited"]}[status]
    if case.role == "coverage":
        return context + "Is coverage limited or should the reviewer focus on the observed status?", options
    if case.coverage not in options:
        raise HTTPException(422, "Invalid coverage choice")
    context += f"Evidence assessment: {case.coverage}. "
    actions = {"failed": ["correct", "request_proof"], "incomplete": ["request_proof", "confirm_scope"],
               "passed": ["verify_revision", "request_proof"]}[status]
    if case.role == "action":
        return context + "Choose a useful next step for the reviewer.", actions
    if case.action not in actions:
        raise HTTPException(422, "Invalid next step")
    return (context + f"Next step: {case.action}. Recommend whether to follow up or leave open for a human.",
            ["follow-up", "open"])


class Summary(sessions.Input):
    concern: Literal["failed", "incomplete", "passed", "empty"]
    decision: Literal["open", "accepted", "deferred", "follow-up"]


INFERENCE = threading.BoundedSemaphore(1)


@router.post("/github.advice")
def advice(body: Summary | Arbitration | ProjectReview, request: Request):
    if not request.state.session or os.getenv("PENGUIN_REVIEW_MODEL") != "1":
        raise HTTPException(503, "Model unavailable")
    if isinstance(body, ProjectReview):
        prompt, choices = project_options(body)
        prompt += " Return JSON with key focus."
        sessions.rate_limit(request, "project." + body.role, request.state.session)
    elif isinstance(body, Arbitration):
        prompt, choices = role_options(body)
        prompt += " Return JSON with key focus."
        sessions.rate_limit(request, "review." + body.role, request.state.session)
    else:
        choices = ["scope", "owner", "revision"]
        sessions.rate_limit(request, "review.advice", request.state.session)
        prompt = (f"Software quality review. Evidence status: {body.concern}. Reviewer: {body.decision}. "
                  "Choose a follow-up focus: scope for evidence gaps, owner for unresolved work, "
                  "revision for verification. Return JSON with key focus.")
    if not INFERENCE.acquire(timeout=12):
        raise HTTPException(429, "Model busy")
    connection = http.client.HTTPConnection("penguin-classroom-model", 11434, timeout=53)
    try:
        payload = {"model": "qwen2.5:0.5b", "stream": False, "keep_alive": "30m", "prompt": prompt,
                   "options": {"num_ctx": 1024, "num_thread": 1, "num_predict": 32, "temperature": 0},
                   "format": {"type": "object", "required": ["focus"], "properties": {
                       "focus": {"type": "string", "enum": choices}}}}
        connection.request("POST", "/api/generate", json.dumps(payload), {"Content-Type": "application/json"})
        response = connection.getresponse()
        if response.status == 200:
            result = json.loads(response.read(16384))
            focus = json.loads(result["response"])["focus"]
            if result["done"] is True and focus in choices:
                extra = {}
                if isinstance(body, Arbitration) and body.role == "launch" and body.mode == "live":
                    extra["job"] = schedule_lesson(request.state.session, body.control, focus)
                return {**extra, "model": payload["model"], "focus": focus, "allowed": choices,
                        "inferenceId": secrets.token_hex(8),
                        "durationMs": round(result.get("total_duration", 0) / 1_000_000)}
    except TimeoutError:
        raise HTTPException(504, "Qwen timed out. Please retry.") from None
    except (ValueError, KeyError, TypeError, OSError, http.client.HTTPException):
        log.warning("Qwen did not return a usable response")
    finally:
        connection.close()
        INFERENCE.release()
    raise HTTPException(503, "Model unavailable")
