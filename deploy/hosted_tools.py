"""Operator-only dispatch and verification of the pinned public tool workflow."""

from datetime import datetime, timezone
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import time
from urllib.parse import urlencode, urlsplit
from zipfile import BadZipFile, ZipFile

from fastapi import APIRouter, Header, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, StrictBool

from hosted_tool_contract import REF, REPOSITORY, TOOLS, WORKFLOW, WORKFLOW_ID, valid_receipt
from session_api import require_operator
from store import database

router = APIRouter(prefix="/api/operations")
TOKEN_FILE = Path("/model-config/actions-token")
API = "/repos/" + REPOSITORY
MAX_ARCHIVE = 64 * 1024
SHA = re.compile(r"[a-f0-9]{40}")
IDENTIFIER = re.compile(r"[a-f0-9]{32}")
ACTIVE = ("submitting", "dispatch_uncertain", "queued", "in_progress")
REFRESH_SECONDS = 12
DEADLINE = 60 * 60
DAILY_LIMIT = 12
ALL_COST = 6


class GitHubError(Exception):
    def __init__(self, status=None):
        self.status = status


class Start(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    tool: str = Field(min_length=1, max_length=16)
    consent: StrictBool


def credential():
    try:
        with TOKEN_FILE.open("rb") as stream:
            value = stream.read(513).strip().decode("ascii")
    except (OSError, UnicodeError):
        return None
    if re.fullmatch(r"(?:github_pat_|ghs_)[A-Za-z0-9_]{25,450}", value):
        return value
    return None


def revision():
    value = os.getenv("APPSEC_HOSTED_TOOL_REVISION", "")
    return value if SHA.fullmatch(value) else None


def limited(response, limit):
    body = response.read(limit + 1)
    if len(body) > limit:
        raise GitHubError()
    return body


def request_http(host, method, path, *, headers, body=None, limit=512 * 1024):
    conn = http.client.HTTPSConnection(host, timeout=8)
    try:
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        if response.status == 302:
            return 302, response.getheader("Location", ""), b""
        return response.status, "", limited(response, limit)
    except (OSError, http.client.HTTPException, ValueError):
        raise GitHubError() from None
    finally:
        conn.close()


class GitHub:
    def __init__(self, token):
        self.headers = {"Accept": "application/vnd.github+json",
                        "X-GitHub-Api-Version": "2026-03-10", "Authorization": "Bearer " + token,
                        "User-Agent": "Penguin AppSec hosted tools"}

    def json(self, path, *, body=None, authenticated=True):
        headers = dict(self.headers)
        if body is not None:
            headers["Content-Type"] = "application/json"
        if not authenticated:
            del headers["Authorization"]
        status, _, raw = request_http("api.github.com", "GET" if body is None else "POST", API + path,
                                      headers=headers, body=json.dumps(body).encode() if body is not None else None)
        if status != 200:
            raise GitHubError(status)
        try:
            value = json.loads(raw)
            if not isinstance(value, dict):
                raise ValueError()
            return value
        except (ValueError, RecursionError):
            raise GitHubError() from None

    def start(self, tool, identifier, expected):
        tag = self.json("/git/ref/tags/" + REF, authenticated=False).get("object")
        if not isinstance(tag, dict) or tag.get("type") != "commit" or tag.get("sha") != expected:
            raise HTTPException(503, "The GitHub workflow tag differs from the approved revision")
        answer = self.json(f"/actions/workflows/{WORKFLOW_ID}/dispatches",
                           body={"ref": REF, "inputs": {"tool": tool, "request": identifier}})
        run = answer.get("workflow_run_id")
        if type(run) is not int or not 0 < run < 10**18:
            raise GitHubError()
        return run

    def artifact(self, identifier):
        if type(identifier) is not int or not 0 < identifier < 10**18:
            raise GitHubError()
        status, location, _ = request_http("api.github.com", "GET", API + f"/actions/artifacts/{identifier}/zip",
                                           headers=self.headers, limit=MAX_ARCHIVE)
        if status != 302:
            raise GitHubError(status)
        try:
            uri = urlsplit(location)
            host = uri.hostname or ""
            allowed = re.fullmatch(r"(?:[a-z0-9-]+\.)*actions\.githubusercontent\.com|"
                                   r"[a-z0-9]{3,24}\.blob\.core\.windows\.net", host)
            if not allowed or uri.scheme != "https" or uri.netloc != host or uri.fragment or not uri.path.startswith("/"):
                raise ValueError()
        except ValueError:
            raise GitHubError() from None
        path = uri.path + ("?" + uri.query if uri.query else "")
        # GitHub's bearer credential never leaves api.github.com.
        status, _, raw = request_http(host, "GET", path, headers={"User-Agent": "Penguin AppSec hosted tools"},
                                      limit=MAX_ARCHIVE)
        if status != 200:
            raise GitHubError(status)
        return raw


def schema(db):
    db.execute("""CREATE TABLE IF NOT EXISTS hosted_tool_runs (
        id TEXT PRIMARY KEY, actor TEXT NOT NULL, tool TEXT NOT NULL, revision TEXT NOT NULL,
        created INTEGER NOT NULL, checked INTEGER, status TEXT NOT NULL, github_run INTEGER,
        results TEXT NOT NULL DEFAULT '[]', reason TEXT)""")


def now_stamp(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat()


def render(row):
    identifier, actor, tool, pin, created, checked, status, run, results, reason = row
    return {"id": identifier, "actor": actor, "tool": tool, "revision": pin,
            "queued_at": now_stamp(created), "checked_at": now_stamp(checked) if checked else None,
            "status": status, "github_run": run, "results": json.loads(results), "reason": reason}


def expected_tools(tool):
    return list(TOOLS) if tool == "all" else [tool]


def git_error(exc):
    if exc.status in (401, 403):
        return "GitHub rejected the repository credential or its Actions permission"
    if exc.status == 429:
        return "GitHub rate-limited this request"
    return "GitHub did not confirm the operation"


@router.get("/hosted.runs")
def list_runs(request: Request):
    require_operator(request)
    with database() as db:
        schema(db)
        rows = db.execute("SELECT * FROM hosted_tool_runs ORDER BY created DESC,rowid DESC LIMIT 15").fetchall()
    return {"configured": bool(credential() and revision()), "tools": TOOLS,
            "runs": [render(row) for row in rows]}


@router.post("/hosted.start", status_code=202)
def start(body: Start, request: Request, key: str | None = Header(None, alias="Idempotency-Key")):
    require_operator(request)
    if not body.consent or body.tool not in {*TOOLS, "all"} or not key or not IDENTIFIER.fullmatch(key):
        raise HTTPException(422, "Select an approved public tool and confirm the execution")
    token = credential()
    pin = revision()
    now = int(time.time())
    with database() as db:
        schema(db)
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT * FROM hosted_tool_runs WHERE id=?", (key,)).fetchone()
        if prior:
            if prior[1:3] != (request.state.username, body.tool):
                raise HTTPException(409, "This execution key is already in use")
            return render(prior)
        if not token or not pin:
            raise HTTPException(503, "Configure the repository Actions credential before launching tools")
        db.execute("""UPDATE hosted_tool_runs SET status='expired', reason='Execution deadline passed'
            WHERE status IN ('submitting','dispatch_uncertain','queued','in_progress') AND created<=?""",
            (now - DEADLINE,))
        if db.execute("""SELECT 1 FROM hosted_tool_runs WHERE status IN
            ('submitting','dispatch_uncertain','queued','in_progress') LIMIT 1""").fetchone():
            raise HTTPException(409, "An approved public workflow is already active")
        used = db.execute("""SELECT coalesce(sum(CASE WHEN tool='all' THEN ? ELSE 1 END),0)
            FROM hosted_tool_runs WHERE created>=?""", (ALL_COST, now - now % 86400)).fetchone()[0]
        if used + (ALL_COST if body.tool == "all" else 1) > DAILY_LIMIT:
            raise HTTPException(429, "The workspace reached its daily public workflow budget")
        db.execute("""INSERT INTO hosted_tool_runs(id,actor,tool,revision,created,status)
            VALUES(?,?,?,?,?,'submitting')""", (key, request.state.username, body.tool, pin, now))
    status, run, reason = "queued", None, None
    try:
        run = GitHub(token).start(body.tool, key, pin)
    except HTTPException as exc:
        status, reason = "failed", exc.detail
    except GitHubError as exc:
        status = "failed" if exc.status in (401, 403, 404, 422, 429) else "dispatch_uncertain"
        reason = git_error(exc)
    with database() as db:
        db.execute("UPDATE hosted_tool_runs SET status=?,github_run=?,reason=? WHERE id=? AND status='submitting'",
                   (status, run, reason, key))
        return render(db.execute("SELECT * FROM hosted_tool_runs WHERE id=?", (key,)).fetchone())


def matches(run, identifier, pin, expected_run=None):
    return (
        isinstance(run, dict) and type(run.get("id")) is int
        and 0 < run["id"] < 10**18 and (expected_run is None or run["id"] == expected_run)
        and run.get("head_sha") == pin and run.get("event") == "workflow_dispatch"
        and run.get("workflow_id") == WORKFLOW_ID and type(run.get("run_attempt")) is int and run["run_attempt"] == 1
        and str(run.get("path", "")).split("@", 1)[0] == WORKFLOW
        and run.get("display_title") == "Penguin public tools " + identifier
        and isinstance(run.get("repository"), dict)
        and run["repository"].get("full_name") == REPOSITORY
    )


def read_artifact(raw, item, *, tool, identifier, pin, run):
    digest = hashlib.sha256(raw).hexdigest()
    if item.get("digest") != "sha256:" + digest:
        raise GitHubError()
    try:
        with ZipFile(io.BytesIO(raw)) as zipped:
            entries = zipped.infolist()
            if len(entries) != 1 or entries[0].filename != "receipt.json" or not 0 < entries[0].file_size <= 4096:
                raise GitHubError()
            doc = json.loads(zipped.read(entries[0]))
    except (OSError, BadZipFile, ValueError, RuntimeError, RecursionError):
        raise GitHubError() from None
    if not valid_receipt(doc, tool=tool, request=identifier, revision=pin, run=run):
        raise GitHubError()
    return dict(doc, archive_sha256=digest)


def collect(client, row, identifier, expected):
    _, _, tool, pin, _, _, _, run, _, _ = row
    if run is None:
        query = urlencode({"event": "workflow_dispatch", "head_sha": pin, "per_page": 25})
        remote_runs = client.json(f"/actions/workflows/{WORKFLOW_ID}/runs?{query}").get("workflow_runs")
        if not isinstance(remote_runs, list):
            raise GitHubError()
        found = [item for item in remote_runs if matches(item, identifier, pin)]
        if len(found) > 1:
            return "failed", None, [], "Multiple GitHub runs matched the same request"
        if not found:
            return "dispatch_uncertain", None, [], "Waiting for GitHub to identify the execution"
        details = found[0]
        run = details["id"]
    else:
        details = client.json(f"/actions/runs/{run}")
    if not matches(details, identifier, pin, run):
        return "failed", run, [], "GitHub execution did not match the approved request"
    remote_status = details.get("status")
    if remote_status in {"queued", "waiting", "pending", "requested", "in_progress"}:
        return ("in_progress" if remote_status == "in_progress" else "queued"), run, [], None
    if remote_status != "completed":
        raise GitHubError()

    artifacts = client.json(f"/actions/runs/{run}/artifacts?per_page=30").get("artifacts")
    if not isinstance(artifacts, list) or len(artifacts) > 30:
        raise GitHubError()
    results = list(expected)
    verified = {item["tool"] for item in results}
    tools = [name for name in expected_tools(tool) if name not in verified]
    # Limit a refresh to two bounded downloads. A subsequent refresh resumes
    # from saved receipts, including after a process restart.
    to_fetch = []
    for selected in tools:
        name = f"penguin-{identifier}-{selected}"
        candidates = [i for i in artifacts if isinstance(i, dict) and i.get("name") == name
                      and i.get("expired") is False and type(i.get("size_in_bytes")) is int
                      and 0 < i["size_in_bytes"] <= MAX_ARCHIVE]
        if len(candidates) == 1:
            to_fetch.append((selected, candidates[0]))
    for selected, artifact in to_fetch[:2]:
        receipt = read_artifact(client.artifact(artifact.get("id")), artifact,
                                tool=selected, identifier=identifier, pin=pin, run=run)
        results.append(receipt)
    if len(to_fetch) > 2:
        return "in_progress", run, results, "Reading verified tool receipts"
    success = details.get("conclusion") == "success"
    if len(results) != len(expected_tools(tool)):
        return ("partial" if results else "failed"), run, results, "GitHub did not produce every requested tool receipt"
    if not success or any(item["status"] == "incomplete" for item in results):
        return "partial", run, results, "One or more tools reported incomplete coverage"
    return "complete", run, results, None


@router.post("/hosted.runs/{identifier}/refresh")
def refresh(identifier: str, request: Request):
    require_operator(request)
    if not IDENTIFIER.fullmatch(identifier):
        raise HTTPException(404, "Unknown public tool execution")
    now = int(time.time())
    token = credential()
    with database() as db:
        schema(db)
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT * FROM hosted_tool_runs WHERE id=?", (identifier,)).fetchone()
        if not row:
            raise HTTPException(404, "Unknown public tool execution")
        status = row[6]
        if status not in ACTIVE or (status == "submitting" and now - row[4] < 30):
            return render(row)
        if row[4] <= now - DEADLINE:
            db.execute("UPDATE hosted_tool_runs SET status='expired',reason=? WHERE id=?",
                       ("Execution deadline passed", identifier))
            return render(db.execute("SELECT * FROM hosted_tool_runs WHERE id=?", (identifier,)).fetchone())
        if row[5] and now - row[5] < REFRESH_SECONDS:
            return render(row)
        if not token:
            raise HTTPException(503, "The GitHub Actions credential is unavailable")
        db.execute("UPDATE hosted_tool_runs SET checked=? WHERE id=?", (now, identifier))
    prior = json.loads(row[8])
    try:
        status, run, results, reason = collect(GitHub(token), row, identifier, prior)
    except GitHubError as exc:
        status, run, results, reason = row[6], row[7], prior, git_error(exc)
    with database() as db:
        db.execute("""UPDATE hosted_tool_runs SET status=?,github_run=?,results=?,reason=?
                      WHERE id=? AND status IN ('submitting','dispatch_uncertain','queued','in_progress')
                      AND checked=?""", (status, run, json.dumps(results), reason, identifier, now))
        return render(db.execute("SELECT * FROM hosted_tool_runs WHERE id=?", (identifier,)).fetchone())
