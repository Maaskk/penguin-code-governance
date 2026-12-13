"""Scope-bound controls for new worker runs and integration status."""
from datetime import datetime, timezone
from functools import lru_cache
import json
import os
from pathlib import Path
import re
import time
from typing import Literal
from uuid import uuid4

from fastapi import APIRouter, Header, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field

import audit_jobs as queue
from store import database, scope_clause, secret_paths
from workspace import authorized_report, require_reviewer

router = APIRouter(prefix="/api/operations")
FRESH_PROFILE = "fresh_pmd"
SCANNER_PROFILES = {
    "pmd": FRESH_PROFILE,
    "semgrep": "fresh_semgrep",
    "java_pair": "fresh_java_pair",
    "bandit": "fresh_bandit",
}
JAVA_PAIR_TOOLS = ("pmd", "semgrep")
TOOLS = {
    "semgrep": "No native Semgrep runtime is enrolled in this worker.",
    "pmd": "Waiting for the local PMD worker and an approved Java revision pair.",
    "bandit": "No approved Python revision pair and Bandit runtime are enrolled.",
    "codeql": "Requires an approved database, licensed runtime and explicit enrollment.",
    "gitleaks": "Requires a separately authorized secret-only workflow.",
    "spotbugs": "Requires an approved precompiled artifact and pinned runtime.",
    "trivy": "Requires an approved artifact, scan mode and versioned database.",
    "syft": "Requires an approved SBOM source and worker runtime.",
    "osv": "Requires an approved lockfile and offline advisory database.",
    "dependency-track": "No workspace connection and project mapping are registered.",
    "checkov": "Requires an approved IaC scope and worker runtime.",
    "zizmor": "Requires an approved workflow scope and worker runtime.",
    "github-ci": "Use the existing PR workspace for authorized pipeline evidence.",
    "defectdojo": "No workspace connection and test mapping are registered.",
    "opa": "Requires a sealed input, pinned policy and worker runtime.",
    "cosign": "Requires an approved digest and verification policy.",
    "scorecard": "The isolated Scorecard workflow has no registered workspace runner.",
    "zap": "No passive, explicitly approved disposable target is enrolled.",
    "otel": "The stage trace is available on each job. No telemetry exporter is exposed here.",
    "mcp": "Open the eligible public course snapshot and select Public course MCP.",
    "code-action": "No isolated analytics guest is installed on this server.",
    "hosted-models": "Workspace dispatch requires an approved provider connection, consent and budget. It is currently disabled.",
    "optional-models": "Workspace dispatch is disabled for these providers.",
    "scopeforge": "No tool interface or license has been supplied."
}


def stamp(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat()


def schema(db):
    queue.schema(db)
    db.execute("""CREATE TABLE IF NOT EXISTS fresh_worker (
        id INTEGER PRIMARY KEY CHECK(id=1), seen INTEGER NOT NULL, catalog TEXT NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS fresh_preflights (
        id TEXT PRIMARY KEY, actor TEXT NOT NULL, pair TEXT NOT NULL, binding TEXT NOT NULL,
        expires INTEGER NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS fresh_runs (
        id TEXT PRIMARY KEY, actor TEXT NOT NULL, pair TEXT NOT NULL, binding TEXT NOT NULL,
        idem TEXT NOT NULL, created INTEGER NOT NULL, UNIQUE(actor,idem))""")
    db.execute("""CREATE TABLE IF NOT EXISTS enrollment_requests (
        id TEXT PRIMARY KEY, actor TEXT NOT NULL, repository_id INTEGER NOT NULL,
        note TEXT NOT NULL, created INTEGER NOT NULL, UNIQUE(actor,repository_id))""")


def visible_catalog(db):
    row = db.execute("SELECT seen,catalog FROM fresh_worker WHERE id=1").fetchone()
    if not row:
        return 0, []
    result = []
    for entry in json.loads(row[1]):
        try:
            report = authorized_report(db, entry["run"])
        except HTTPException as exc:
            if exc.status_code != 404:
                raise
            continue
        if (report["repo"], report["commit"]) == (entry["repo"], entry["head"]):
            result.append(entry)
    return row[0], result


def eligible_entry(db, pair):
    seen, catalog = visible_catalog(db)
    entry = next((item for item in catalog if item["id"] == pair), None)
    if not entry:
        raise HTTPException(404, "Approved revision pair not found in your scope")
    if int(time.time()) - seen > 30:
        raise HTTPException(503, "The scanner worker has not checked in")
    return entry


def scanner_binding(entry, tool):
    if tool == "pmd":
        return entry["binding"]
    if tool == "java_pair":
        semgrep = scanner_binding(entry, "semgrep")
        if semgrep and entry["binding"]:
            return "java_pair:" + queue.digest([entry["binding"], semgrep])
        return None
    return entry.get(tool, {}).get("binding")


def scanner_version(entry, tool):
    return entry["version"] if tool == "pmd" else entry[tool]["version"]


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class EnrollmentRequest(Input):
    repository_id: int = Field(gt=0, le=9_007_199_254_740_991)
    note: str = Field(default="", max_length=500)


class Preflight(Input):
    pair: str = Field(pattern=r"^[a-f0-9]{32}$")
    tool: Literal["pmd", "semgrep", "java_pair", "bandit"] = "pmd"


class Start(Input):
    preflight: str = Field(pattern=r"^[a-f0-9]{32}$")
    consent: bool


@router.get("/enrollments.list")
def enrollments(q: str = Query("", max_length=100), offset: int = Query(0, ge=0, le=1000)):
    with database() as db:
        schema(db)
        seen, rows = visible_catalog(db)
        ready = int(time.time()) - seen <= 30
        visible = [dict(id=e["id"], repo_id=e["repo_id"], repo=e["repo"], run=e["run"],
                        base=e["base"], head=e["head"], version=e["version"], ready=ready,
                        tools=[tool for tool in SCANNER_PROFILES if scanner_binding(e, tool)])
                   for e in rows if q.casefold() in e["repo"].casefold()]
    return visible[offset:offset + 30]


@router.post("/enrollments.request")
def request_enrollment(body: EnrollmentRequest, request: Request):
    require_reviewer(request)
    actor = request.state.username
    with database() as db:
        schema(db)
        db.execute("BEGIN IMMEDIATE")
        existing = db.execute("SELECT id FROM enrollment_requests WHERE actor=? AND repository_id=?",
                              (actor, body.repository_id)).fetchone()
        if existing:
            return {"id": existing[0], "state": "pending_approval"}
        if db.execute("SELECT count(*) FROM enrollment_requests WHERE actor=?", (actor,)).fetchone()[0] >= 30:
            raise HTTPException(429, "Enrollment request limit reached")
        identifier = uuid4().hex
        db.execute("INSERT INTO enrollment_requests VALUES(?,?,?,?,?)",
                   (identifier, actor, body.repository_id, body.note.strip(), int(time.time())))
        return {"id": identifier, "state": "pending_approval"}


@router.post("/audit.preflight")
def preflight(body: Preflight, request: Request):
    require_reviewer(request)
    actor = request.state.username
    now = int(time.time())
    identifier = uuid4().hex
    with database() as db:
        schema(db)
        db.execute("BEGIN IMMEDIATE")
        entry = eligible_entry(db, body.pair)
        binding = scanner_binding(entry, body.tool)
        if binding is None:
            raise HTTPException(503, "The selected scanner is not enabled for this revision pair")
        db.execute("DELETE FROM fresh_preflights WHERE expires<=?", (now - 86400,))
        if db.execute("SELECT count(*) FROM fresh_preflights WHERE actor=? AND expires>?",
                      (actor, now)).fetchone()[0] >= 30:
            raise HTTPException(429, "Too many active preflights")
        db.execute("INSERT INTO fresh_preflights VALUES(?,?,?,?,?)",
                   (identifier, actor, body.pair, binding, now + 600))
    tools = JAVA_PAIR_TOOLS if body.tool == "java_pair" else (body.tool,)
    return dict(id=identifier, version=1, repo=entry["repo"], base=entry["base"], head=entry["head"],
                profile=SCANNER_PROFILES[body.tool], worker="ready", expires_at=stamp(now + 600),
                inference="offline", external_cost=0, time_budget_seconds=600,
                tools=[dict(tool=tool, version=scanner_version(entry, tool), eligible=True, reason=None)
                       for tool in tools])


def start_fresh(body, request, key, requested_tool=None):
    require_reviewer(request)
    if not body.consent:
        raise HTTPException(422, "Confirm the selected scope before starting")
    if not key or not re.fullmatch(r"[a-f0-9-]{32,36}", key):
        raise HTTPException(422, "A valid Idempotency-Key is required")
    actor = request.state.username
    now = int(time.time())
    with database() as db:
        schema(db)
        db.execute("BEGIN IMMEDIATE")
        pf = db.execute("SELECT pair,binding,expires FROM fresh_preflights WHERE id=? AND actor=?",
                        (body.preflight, actor)).fetchone()
        if not pf:
            raise HTTPException(404, "Preflight not found")
        prefix, separator, _ = pf[1].partition(":")
        tool = prefix if separator else "pmd"
        if tool not in SCANNER_PROFILES:
            raise HTTPException(409, "Invalid scanner preflight")
        if requested_tool is not None and requested_tool != tool:
            raise HTTPException(409, "Preflight belongs to a different scanner")
        match = db.execute("""SELECT f.pair,f.binding,j.id,j.run FROM fresh_runs f
            JOIN audit_jobs j ON j.id=f.id WHERE f.actor=? AND f.idem=?""", (actor, key)).fetchone()
        if match:
            if tuple(match[:2]) != tuple(pf[:2]):
                raise HTTPException(409, "Idempotency key belongs to a different scope")
            authorized_report(db, match[3])
            return dict(queue.select_job(db, match[3], match[2]), duplicate=True)
        if pf[2] <= now:
            raise HTTPException(409, "Preflight expired. Check the scope again.")
        entry = eligible_entry(db, pf[0])
        if scanner_binding(entry, tool) != pf[1]:
            raise HTTPException(409, "Enrollment changed. Check the scope again.")
        if db.execute("SELECT count(*) FROM audit_jobs WHERE status IN ('queued','running')").fetchone()[0] >= 32:
            raise HTTPException(429, "Audit queue is full")
        if db.execute("SELECT count(*) FROM fresh_runs WHERE actor=? AND created>?",
                      (actor, now - 3600)).fetchone()[0] >= 12:
            raise HTTPException(429, "Fresh audit limit reached. Try again later.")
        job = uuid4().hex
        source = queue.digest(authorized_report(db, entry["run"]))
        db.execute("INSERT INTO audit_jobs VALUES(?,?,?,'offline','queued',0,?,NULL,NULL,0,?)",
                   (job, entry["run"], SCANNER_PROFILES[tool] + ":" + job, now + 600, source))
        db.execute("INSERT INTO fresh_runs VALUES(?,?,?,?,?,?)", (job, actor, pf[0], pf[1], key, now))
        return dict(queue.select_job(db, entry["run"], job), duplicate=False)


@router.post("/audit.startFresh", status_code=202)
def start(body: Start, request: Request, key: str | None = Header(None, alias="Idempotency-Key")):
    return start_fresh(body, request, key)


@lru_cache(maxsize=1)
def hosted_receipts():
    try:
        return json.loads(Path(__file__).with_name("public-tool-receipts.json").read_text())
    except FileNotFoundError:
        return {}


def get_tool(tool, db):
    if tool not in TOOLS:
        raise HTTPException(404, "Unknown tool")
    if tool in {"defectdojo", "dependency-track"}:
        # The shared worker imports this module without using any vendor transport.
        from service_connections import vendor_status
        try:
            return vendor_status(tool)
        except HTTPException as exc:
            return dict(availability="not_configured", version=None, configured=False,
                        eligible=False, last_check=None, reason=exc.detail, allowed_actions=[])
    hosted = hosted_receipts().get(tool)
    if hosted and tool != "codeql":
        return dict(availability="available", version=None, configured=True,
                    eligible=False, last_check=hosted["completed_at"], reason="Verified public GitHub Actions result.",
                    allowed_actions=["open_execution"], hosted=hosted)
    if tool == "codeql":
        scope, arguments = scope_clause()
        record = db.execute(f"""SELECT id,body FROM reports WHERE {scope}
            AND json_extract(body,'$.repo')=? AND json_extract(body,'$.commit')=?
            AND json_type(body,'$.codeql_execution')='object' ORDER BY rowid DESC LIMIT 1""",
                            (*arguments, *queue.PUBLIC)).fetchone()
        if record:
            report = json.loads(record[1])
            execution = report["codeql_execution"]
            return dict(availability="available", version=execution["version"], configured=True,
                        eligible=True, last_check=hosted["completed_at"] if hosted else None,
                        reason=f"Public OWASP GitHub Actions result. Coverage: {report['tools']['codeql']}.",
                        allowed_actions=["open_report"], run=record[0], execution=execution["run"], hosted=hosted)
    seen, rows = visible_catalog(db)
    if tool == "otel" and time.time() - seen <= 30 and any(row.get("telemetry") is True for row in rows):
        return dict(availability="available", configured=True, eligible=True, version=None,
                    last_check=stamp(seen), reason=None, allowed_actions=["read_trace"])
    if (tool == "mcp" and time.time() - seen <= 30
            and "public_course_mcp" in os.getenv("APPSEC_COURSE_PROFILES", "").split(",")):
        scope, arguments = scope_clause()
        records = db.execute(f"""SELECT id,body FROM reports WHERE {scope} AND
            json_extract(body,'$.repo')=? AND json_extract(body,'$.commit')=? ORDER BY rowid DESC""",
                             (*arguments, *queue.PUBLIC))
        for run, raw in records:
            report = json.loads(raw)
            try:
                queue.validate_course_report(report, secret_paths(report, db))
            except (OSError, ValueError):
                continue
            return dict(availability="available", configured=True, eligible=True, version=None,
                        last_check=stamp(seen), reason=None, allowed_actions=["open_course"], run=run)
    enrolled = next((entry for entry in rows if scanner_binding(entry, tool)), None) if tool in SCANNER_PROFILES else None
    ready = bool(enrolled) and time.time() - seen <= 30
    version = scanner_version(enrolled, tool) if ready else None
    return dict(availability="available" if ready else "not_configured",
                version=version, configured=ready, eligible=ready,
                last_check=stamp(seen) if tool in SCANNER_PROFILES and seen else None,
                reason=None if ready else TOOLS[tool], allowed_actions=["scan"] if ready else [])


@router.get("/tools.status")
def status(tool: str | None = Query(None, max_length=40)):
    with database() as db:
        schema(db)
        return get_tool(tool, db) if tool else {key: get_tool(key, db) for key in TOOLS}


class ToolStart(Start):
    tool: str = Field(max_length=40)
    op: str = Field(max_length=40)


@router.post("/tools.operation", status_code=202)
def operate(body: ToolStart, request: Request, key: str | None = Header(None, alias="Idempotency-Key")):
    require_reviewer(request)
    if body.tool not in SCANNER_PROFILES or body.tool not in TOOLS or body.op != "scan":
        raise HTTPException(503, "The selected tool operation is unavailable")
    return start_fresh(body, request, key, requested_tool=body.tool)


@router.get("/tools.history")
def history(tool: str = Query(max_length=40), offset: int = Query(0, ge=0, le=1000)):
    if tool not in TOOLS:
        raise HTTPException(404, "Unknown tool")
    if tool not in SCANNER_PROFILES:
        return []
    with database() as db:
        schema(db)
        scope, parameters = scope_clause()
        profiles = [SCANNER_PROFILES[tool]]
        if tool in JAVA_PAIR_TOOLS:
            profiles.append(SCANNER_PROFILES["java_pair"])
        rows = db.execute(f"""SELECT j.id,j.run,j.status,f.created,s.body,s.sha,last.body
            FROM fresh_runs f JOIN audit_jobs j ON j.id=f.id
            JOIN (SELECT id FROM reports WHERE {scope}) r ON r.id=j.run
            LEFT JOIN audit_steps s ON s.job=j.id AND s.position=0
            LEFT JOIN audit_steps last ON last.job=j.id AND last.position=j.cursor-1
            WHERE substr(j.profile,1,instr(j.profile,':')-1) IN (SELECT value FROM json_each(?))
            ORDER BY f.created DESC,j.id DESC LIMIT 30 OFFSET ?""",
            (*parameters, json.dumps(profiles), offset))
        result = []
        for job, run, state, created, body, receipt, last in rows:
            collect, final = json.loads(body) if body else {}, json.loads(last) if last else {}
            end = (final.get("started_at", created) + final.get("duration_ms", 0) / 1000
                   if state == "review_ready" else None)
            result.append(dict(id=job, run=run, op="scan", state=state, scope=authorized_report(db, run)["repo"],
                               started=stamp(collect.get("started_at", created)),
                               finished=stamp(end) if end is not None else None, receipt=receipt))
        return result


@router.post("/model.dispatch")
def external_operation(request: Request):
    require_reviewer(request)
    raise HTTPException(503, "This installation has no approved destination, grant and budget for the requested operation")
