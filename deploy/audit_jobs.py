"""Repository-scoped queue. Only the separate trusted worker may advance stages."""
import hashlib
import json
import os
from pathlib import Path
import time
from uuid import uuid4
from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict
from store import database, secret_paths
from workspace import authorized_report, require_reviewer

router = APIRouter(prefix="/api/workspace/{run}/audit-jobs")
STAGES = ("collect", "correlate", "investigate", "report")
PUBLIC = ("OWASP-Benchmark/BenchmarkJava", "cf1a3e951c25e07dee587d5d6f5474f22f81928c")
COLUMNS = "id,run,profile,inference,status,cursor,deadline,issue,report_id,version,source_sha"

COURSE_PROFILES = ("public_course_mcp", "public_course_analytics")


def validate_course_report(report, restricted):
    # Production uses a flat, allowlisted server payload.
    if Path(__file__).parent.name == "deploy":
        from app.course_admission import allowed_report
    else:
        from course_admission import allowed_report
    allowed_report(report, restricted)


class Admission(BaseModel):
    model_config = ConfigDict(extra="forbid")
    profile: Literal["admitted_evidence", "public_java_rescan", "public_java_context", "enrolled_pair", "enrolled_full", "public_course_mcp", "public_course_analytics"] = "admitted_evidence"
    inference: Literal["hosted", "offline"] = "offline"
    fresh: bool = False


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def schema(db):
    db.execute("""CREATE TABLE IF NOT EXISTS audit_jobs (
        id TEXT PRIMARY KEY, run TEXT NOT NULL, profile TEXT NOT NULL, inference TEXT NOT NULL,
        status TEXT NOT NULL, cursor INTEGER NOT NULL, deadline INTEGER NOT NULL, issue TEXT,
        report_id TEXT, version INTEGER NOT NULL, source_sha TEXT NOT NULL,
        UNIQUE(run,profile,inference))""")
    db.execute("""CREATE TABLE IF NOT EXISTS audit_steps (
        job TEXT NOT NULL, position INTEGER NOT NULL, body TEXT NOT NULL, sha TEXT NOT NULL,
        PRIMARY KEY(job,position))""")
    db.execute("CREATE INDEX IF NOT EXISTS audit_queue ON audit_jobs(status,deadline)")


def select_job(db, run, job):
    row = db.execute(f"SELECT {COLUMNS} FROM audit_jobs WHERE run=? AND id=?", (run,job)).fetchone()
    if row is None:
        raise HTTPException(404, "Unknown audit job")
    return dict(zip(COLUMNS.split(","),row))


def steps(db, job):
    result = {}
    for pos,raw,sha in db.execute("SELECT position,body,sha FROM audit_steps WHERE job=? ORDER BY position",(job["id"],)):
        val = json.loads(raw)
        if pos != len(result) or pos >= len(STAGES) or digest(val) != sha:
            raise ValueError("Invalid audit checkpoint")
        result[STAGES[pos]] = val
    if len(result) != job["cursor"]:
        raise ValueError("Incomplete audit checkpoint")
    return result


@router.post("")
def create(run: str, body: Admission, request: Request):
    require_reviewer(request)
    if body.fresh and body.profile != "public_course_mcp":
        raise HTTPException(422, "A new attempt is available for the public MCP workflow")
    with database() as db:
        schema(db)
        db.execute("BEGIN IMMEDIATE")
        report = authorized_report(db,run)
        if "gitleaks" in report["tools"]:
            raise HTTPException(422, "Restricted secret reports require the existing restricted workflow")
        if body.profile.startswith("public_java") and ((report["repo"],report["commit"]) != PUBLIC or
                report.get("snapshot_scope") != "public_owasp_digest_cohort"):
            raise HTTPException(422, "Trusted public Java snapshot required")
        if body.profile.startswith("enrolled_") and body.inference != "offline":
            raise HTTPException(422, "Enrolled repository scans are local only")
        if body.profile.startswith("public_course_"):
            try:
                if body.inference != "offline":
                    raise ValueError("offline_required")
                validate_course_report(report, secret_paths(report, db))
            except (OSError, ValueError) as exc:
                raise HTTPException(422, "Exact public course receipt and offline mode required") from exc
            configured = os.getenv("APPSEC_COURSE_PROFILES")
            if configured is not None and body.profile not in configured.split(","):
                raise HTTPException(503, "Course runtime unavailable")
        if body.fresh:
            existing = db.execute("""SELECT id FROM audit_jobs WHERE run=? AND instr(profile,?)=1
                AND status IN ('queued','running') ORDER BY rowid DESC LIMIT 1""",
                                  (run, body.profile + ":")).fetchone()
        else:
            existing = db.execute("SELECT id FROM audit_jobs WHERE run=? AND profile=? AND inference=?",
                                  (run,body.profile,body.inference)).fetchone()
        if existing:
            return select_job(db,run,existing[0])
        if db.execute("SELECT count(*) FROM audit_jobs WHERE status IN ('queued','running')").fetchone()[0] >= 32:
            raise HTTPException(429, "Audit queue is full")
        job = uuid4().hex
        profile = body.profile + ":" + job if body.fresh else body.profile
        db.execute("INSERT INTO audit_jobs VALUES(?,?,?,?,'queued',0,?,NULL,NULL,0,?)",
                   (job,run,profile,body.inference,int(time.time())+1800,digest(report)))
        return select_job(db,run,job)


@router.get("")
def history(run: str):
    with database() as db:
        schema(db)
        authorized_report(db,run)
        return [select_job(db,run,row[0]) for row in db.execute("SELECT id FROM audit_jobs WHERE run=? ORDER BY rowid DESC",(run,))]


@router.get("/profiles")
def profiles(run: str):
    with database() as db:
        report = authorized_report(db, run)
        configured = os.getenv("APPSEC_COURSE_PROFILES", "").split(",")
        available = [] if "gitleaks" in report["tools"] else ["admitted_evidence"]
        if any(profile in configured for profile in COURSE_PROFILES):
            try:
                validate_course_report(report, secret_paths(report, db))
            except (OSError, ValueError):
                pass
            else:
                available.extend(profile for profile in COURSE_PROFILES if profile in configured)
        return {"available": available}


@router.get("/{job}")
def status(run: str, job: str):
    with database() as db:
        schema(db)
        authorized_report(db,run)
        record = select_job(db,run,job)
        return dict(record,completed=list(STAGES[:record["cursor"]]),total_stages=len(STAGES))


@router.get("/{job}/trace")
def trace(run: str, job: str):
    with database() as db:
        schema(db)
        authorized_report(db,run)
        record = select_job(db,run,job)
        try:
            return steps(db,record)
        except ValueError as exc:
            raise HTTPException(409,"Audit checkpoint integrity failure") from exc



@router.get("/{job}/integrations")
def integration_status(run: str, job: str):
    """Read-only status from the exact authorized audit checkpoint.

    This is neither a new scan nor a claim that an external service is
    installed. Never expose credentials, host paths or raw tool output.
    """
    with database() as db:
        schema(db)
        authorized_report(db,run)
        record=select_job(db,run,job)
        try:
            saved=steps(db,record)
            report=authorized_report(db,record["report_id"] or run)
            if saved and digest(report)!=saved["collect"]["report_sha"]:
                raise ValueError("Report changed")
        except ValueError as exc:
            raise HTTPException(409,"Audit checkpoint integrity failure") from exc
        collect=saved.get("collect",{})
        companions=collect.get("ecosystem",{}).get("tools",{})
        scanners=[{"tool":tool,"status":status,"kind":"scanner",
                   "observations":sum(x["tool"]==tool for x in report["findings"])}
                  for tool,status in sorted(report["tools"].items())]
        if "restricted_scanner" in collect:
            scanners.append({"tool":"gitleaks","status":"selected_scope_only","kind":"restricted_scanner",
                             "observations":collect["restricted_scanner"]["observations"]})
        extra=[]
        for tool in ("syft","osv","checkov","zizmor","conftest"):
            row=companions.get(tool,{})
            item={"tool":tool,"kind":"companion","status":row.get("status","not_requested")}
            if type(row.get("observations")) is int:
                item["observations"]=row["observations"]
            elif isinstance(row.get("observations"),list):
                item["observations"]=len(row["observations"])
            if isinstance(row.get("components"),list):
                item["components"]=len(row["components"])
            if tool=="conftest" and row.get("decision") in ("allow","deny","review"):
                item["decision"]=row["decision"]
            extra.append(item)
        # Do not present separate release-fixture results as per-job actions.
        external=[{"tool":tool,"status":"operator_profile_only","kind":"external"}
                  for tool in ("defectdojo","dependency-track","spotbugs-findsecbugs","cosign-in-toto","zap")]
        external.append({"tool":"scopeforge","status":"interface_unspecified","kind":"external"})
        return {"job":job,"status":record["status"],"revision":report["commit"],
                "scanners":scanners,"companions":extra,"external":external,
                "course":saved.get("investigate",{}).get("course",{"status":"not_requested"}),
                "review_required":True,"production_approved":False}

@router.post("/{job}/{action}")
def control(run: str, job: str, action: Literal["cancel","recover"], expected_version: int, request: Request):
    require_reviewer(request)
    with database() as db:
        schema(db)
        db.execute("BEGIN IMMEDIATE")
        authorized_report(db,run)
        record = select_job(db,run,job)
        if record["version"] != expected_version:
            raise HTTPException(409,"Audit changed")
        if action == "cancel" and record["status"] in ("queued","running"):
            state = "cancelled"
        elif action == "recover" and record["status"] in ("interrupted","timed_out","failed"):
            if record["issue"] in ("uncertain_model_dispatch","checkpoint_integrity"):
                raise HTTPException(409,"Operator reconciliation required")
            try:
                steps(db,record)
            except ValueError as exc:
                raise HTTPException(409,"Audit checkpoint integrity failure") from exc
            state = "queued"
        else:
            raise HTTPException(409,"Invalid audit transition")
        db.execute("UPDATE audit_jobs SET status=?,deadline=?,version=version+1,issue=NULL WHERE id=?",
                   (state,int(time.time())+1800,job))
        return select_job(db,run,job)
