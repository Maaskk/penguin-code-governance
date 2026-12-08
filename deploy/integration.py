"""Versioned application-side receipt boundary for trusted engine publishers."""
import hashlib
import json
import os
from typing import Literal

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from store import database, scope_clause
from workspace import authorized_report, cases, require_reviewer
from hosted_receipt_schema import verify_hosted, canonical
from delegation_receipt_schema import verify_delegation
from starlette.concurrency import run_in_threadpool

router = APIRouter()


class ExecutionReceipt(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: Literal[1]
    execution_id: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,80}$")
    expected_version: int = Field(ge=0, strict=True)
    result: dict


def execution_table(db):
    db.execute("""CREATE TABLE IF NOT EXISTS engine_receipts (
        run TEXT NOT NULL, execution TEXT NOT NULL, version INTEGER NOT NULL,
        digest TEXT NOT NULL, body TEXT NOT NULL, actor TEXT NOT NULL,
        recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY(run,execution,version))""")


@router.get("/api/workspace/inbox/all")
def all_work(request: Request, offset: int = Query(0, ge=0), limit: int = Query(30, ge=1, le=100),
             q: str = Query("", max_length=200), owner: str | None = None,
             through_event: int | None = Query(None, ge=0), through_report: int | None = Query(None, ge=0),
             status: Literal["open","investigating","awaiting_evidence","reviewed"] | None = None):
    with database() as db:
        db.execute("BEGIN")
        clause, params = scope_clause()
        if through_event is None:
            through_event = db.execute("SELECT coalesce(max(seq),0) FROM events").fetchone()[0]
        if through_report is None:
            through_report = db.execute("SELECT coalesce(max(rowid),0) FROM reports").fetchone()[0]
        result = []
        for key, raw in db.execute(f"SELECT id,body FROM reports WHERE {clause} AND rowid<=? ORDER BY rowid DESC,id", (*params,through_report)):
            report = json.loads(raw)
            for item in cases(db, key, report, through_event=through_event).values():
                target_owner = request.state.username if owner == "me" else owner
                if target_owner and item["owner"] != target_owner:
                    continue
                if status and item["status"] != status:
                    continue
                if q.casefold() not in " ".join(str(item.get(f) or "") for f in ["title","file","owner","family"]).casefold():
                    continue
                result.append({k:item.get(k) for k in ["id","title","status","owner","version","priority","proposed_severity"]} |
                              dict(run=key, repo=report["repo"], commit=report["commit"]))
        return dict(items=result[offset:offset+limit], total=len(result), offset=offset,
                    snapshot=dict(through_event=through_event,through_report=through_report))


@router.get("/api/workspace/activity/all")
def activity(limit: int = Query(30, ge=1, le=100), before: int | None = Query(None, ge=1)):
    with database() as db:
        clause, params = scope_clause()
        rows = db.execute(f"""SELECT e.seq,e.run,e.finding,e.kind,e.body,r.body FROM events e
            JOIN (SELECT id,body FROM reports WHERE {clause}) r ON r.id=e.run
            WHERE (? IS NULL OR e.seq<?) ORDER BY e.seq DESC LIMIT ?""", (*params,before,before,limit))
        return [dict(seq=seq,run=key,case_id=fid,kind=kind,value=json.loads(body),
                     repo=json.loads(report)["repo"]) for seq,key,fid,kind,body,report in rows]


@router.post("/api/workspace/{key}/executions")
def ingest(key: str, receipt: ExecutionReceipt, request: Request):
    require_reviewer(request)
    publishers = os.getenv("REVIEW_ENGINE_PUBLISHERS", "").split(",")
    if request.state.username not in publishers:
        raise HTTPException(403, "Engine publisher access required")
    result = receipt.result
    try:
        encoded = json.dumps(result, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except ValueError:
        raise HTTPException(422, "Execution receipt contains non-finite numbers")
    if len(encoded.encode()) > 262144:
        raise HTTPException(422, "Execution receipt exceeds limit")
    if (result.get("mode") != "deterministic_four_role_control" or result.get("review_required") is not True
            or type(result.get("model_attempts")) is not int or result["model_attempts"] != 0
            or any(not isinstance(result.get(role), dict) for role in ["A1","A2","A3","A4"])):
        raise HTTPException(422, "Unsupported engine result contract")
    groups = result["A2"].get("groups", [])
    if (not isinstance(groups, list) or any(not isinstance(group, dict) or
            not isinstance(group.get("observations"), list) or
            any(not isinstance(row, dict) for row in group["observations"]) for group in groups)):
        raise HTTPException(422, "Invalid engine observation groups")
    if "binding" in result["A3"] and not isinstance(result["A3"]["binding"], dict):
        raise HTTPException(422, "Invalid claim subject binding")
    digest = hashlib.sha256(encoded.encode()).hexdigest()
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        report = authorized_report(db, key)
        if result.get("commit") != report["commit"]:
            raise HTTPException(422, "Execution revision differs from report")
        execution_table(db)
        prior = db.execute("SELECT version,digest FROM engine_receipts WHERE run=? AND execution=? ORDER BY version DESC LIMIT 1",
                           (key,receipt.execution_id)).fetchone()
        version = prior[0] if prior else 0
        # Replay of the exact immediately preceding publication is safe.
        if prior and receipt.expected_version == version-1 and prior[1] == digest:
            return dict(version=version, digest=digest)
        if receipt.expected_version != version:
            raise HTTPException(409, dict(message="Execution receipt changed", version=version))
        db.execute("INSERT INTO engine_receipts(run,execution,version,digest,body,actor) VALUES(?,?,?,?,?,?)",
                   (key,receipt.execution_id,version+1,digest,encoded,request.state.username))
        return dict(version=version+1, digest=digest)


@router.get("/api/workspace/{key}/executions")
def executions(key: str, history: bool = False):
    with database() as db:
        authorized_report(db, key)
        execution_table(db)
        latest = "" if history else " AND version=(SELECT max(version) FROM engine_receipts WHERE run=e.run AND execution=e.execution)"
        rows = db.execute("""SELECT execution,version,digest,body,actor,recorded_at FROM engine_receipts e
            WHERE run=?""" + latest + " ORDER BY recorded_at DESC,execution,version DESC", (key,))
        report = authorized_report(db, key)
        return [dict(id=i,version=v,digest=d,result=json.loads(b),publisher=a,recorded_at=t,
                     associations=associate(report, json.loads(b))) for i,v,d,b,a,t in rows]


def associate(report, result):
    """Exact raw observation identity only. Never infer links by line or title."""
    observations = [row for group in result.get("A2", {}).get("groups", [])
                    for row in group.get("observations", []) if isinstance(row, dict)]
    links = []
    for review in report["reviews"]:
        matched = []
        for row in review["evidence"]:
            if not row.get("source_ref"):
                continue
            for observation in observations:
                identity = ("tool", "source_ref", "location_index")
                if all(observation.get(k) == row.get(k) for k in identity):
                    matched.append(observation)
        if matched:
            binding = result.get("A3", {}).get("binding", {})
            claim_subject = (isinstance(binding.get("source"), str) and
                             type(binding.get("sink_line")) is int and
                             any(row.get("source_path") == binding["source"] and
                                 row.get("line") == binding["sink_line"] for row in matched))
            links.append(dict(case_id=review["id"], observations=matched,
                              relationship="exact_observation_identity", claim_subject=claim_subject))
    return links


class PipelineReceipt(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: Literal[1]
    id: int = Field(gt=0, strict=True)
    attempt: int = Field(ge=1, strict=True)
    commit: str = Field(pattern=r"^[a-f0-9]{40}$")
    repo: str = Field(min_length=3, max_length=256)
    status: Literal["queued", "in_progress", "completed"]
    conclusion: Literal["success","failure","cancelled","skipped","timed_out","neutral","action_required","stale"] | None = None
    expected_version: int = Field(ge=0, strict=True)


def pipeline_table(db):
    db.execute("""CREATE TABLE IF NOT EXISTS pipeline_attempts (
        run TEXT NOT NULL, external_id INTEGER NOT NULL, attempt INTEGER NOT NULL,
        version INTEGER NOT NULL, body TEXT NOT NULL, actor TEXT NOT NULL,
        recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY(run,external_id,attempt,version))""")


@router.post("/api/workspace/{key}/pipelines")
def publish_pipeline(key: str, receipt: PipelineReceipt, request: Request):
    require_reviewer(request)
    if request.state.username not in os.getenv("REVIEW_ENGINE_PUBLISHERS", "").split(","):
        raise HTTPException(403, "Pipeline publisher access required")
    if (receipt.status == "completed") != (receipt.conclusion is not None):
        raise HTTPException(422, "Conclusion must accompany a completed pipeline")
    body = receipt.model_dump(exclude={"expected_version"})
    raw = json.dumps(body, sort_keys=True)
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        report = authorized_report(db, key)
        if receipt.commit != report["commit"] or receipt.repo != report["repo"]:
            raise HTTPException(422, "Pipeline identity differs from report")
        pipeline_table(db)
        previous = db.execute("""SELECT version,body FROM pipeline_attempts
            WHERE run=? AND external_id=? AND attempt=? ORDER BY version DESC LIMIT 1""",
            (key, receipt.id, receipt.attempt)).fetchone()
        version = previous[0] if previous else 0
        if previous and receipt.expected_version == version - 1 and raw == previous[1]:
            return dict(version=version)
        if receipt.expected_version != version:
            raise HTTPException(409, dict(version=version))
        db.execute("INSERT INTO pipeline_attempts(run,external_id,attempt,version,body,actor) VALUES(?,?,?,?,?,?)",
                   (key,receipt.id,receipt.attempt,version+1,raw,request.state.username))
        return dict(version=version+1)


@router.get("/api/workspace/{key}/pipelines")
def pipeline_history(key: str):
    with database() as db:
        authorized_report(db, key)
        pipeline_table(db)
        return [dict(receipt=json.loads(body),version=v,publisher=actor,recorded_at=t)
                for body,v,actor,t in db.execute("""SELECT body,version,actor,recorded_at
                    FROM pipeline_attempts WHERE run=? ORDER BY external_id DESC,attempt DESC,version DESC""", (key,))]



def hosted_table(db):
    db.execute("""CREATE TABLE IF NOT EXISTS hosted_claim_receipts (
        run TEXT NOT NULL, digest TEXT NOT NULL, body TEXT NOT NULL, actor TEXT NOT NULL,
        recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY(run,digest))""")


@router.post("/api/workspace/{key}/hosted-claims")
def ingest_hosted(key: str, envelope: dict, request: Request):
    require_reviewer(request)
    if request.state.username not in os.getenv("REVIEW_ENGINE_PUBLISHERS", "").split(","):
        raise HTTPException(403, "Engine publisher access required")
    try:
        if len(canonical(envelope)) > 17000:
            raise ValueError("Receipt exceeds limit")
        p = verify_hosted(envelope)
    except (ValueError, TypeError, KeyError, RecursionError, AttributeError):
        raise HTTPException(422, "Invalid hosted claim receipt")
    digest = envelope["sha256"]
    body = canonical(envelope).decode()
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        report = authorized_report(db, key)
        if p["commit"] != report["commit"] or p["repository"] != report["repo"]:
            raise HTTPException(422, "Hosted claim identity differs from report")
        hosted_table(db)
        db.execute("INSERT OR IGNORE INTO hosted_claim_receipts(run,digest,body,actor) VALUES(?,?,?,?)",
                   (key, digest, body, request.state.username))
        return {"digest": digest}


@router.get("/api/workspace/{key}/hosted-claims")
def hosted_claims(key: str, limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0)):
    with database() as db:
        authorized_report(db, key)
        hosted_table(db)
        rows = db.execute("""SELECT digest,body,actor,recorded_at FROM hosted_claim_receipts
            WHERE run=? ORDER BY rowid DESC LIMIT ? OFFSET ?""", (key, limit, offset))
        return [dict(digest=d, receipt=json.loads(b), publisher=a, recorded_at=t)
                for d,b,a,t in rows]


# Delegation receipts remain distinct from scanner findings and hosted-claim v1.
DELEGATION_BODY_LIMIT = 131072


def delegation_table(db):
    db.execute("""CREATE TABLE IF NOT EXISTS delegation_receipts (
        run TEXT NOT NULL, digest TEXT NOT NULL, body TEXT NOT NULL,
        actor TEXT NOT NULL, recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY(run,digest))""")


def unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def store_delegation(key, envelope, actor):
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        report = authorized_report(db, key)
        try:
            verify_delegation(envelope, repository=report["repo"], commit=report["commit"])
            body = canonical(envelope).decode()
        except (ValueError, TypeError, KeyError, RecursionError, AttributeError):
            raise HTTPException(422, "Invalid delegation receipt or report scope")
        digest = envelope["sha256"]
        delegation_table(db)
        db.execute("INSERT OR IGNORE INTO delegation_receipts(run,digest,body,actor) VALUES(?,?,?,?)",
                   (key,digest,body,actor))
        # Idempotency preserves the original publisher and recording time.
        stored = db.execute("SELECT body FROM delegation_receipts WHERE run=? AND digest=?",
                            (key,digest)).fetchone()
        if stored is None or stored[0] != body:
            raise HTTPException(409, "Conflicting immutable receipt")
        return {"digest":digest}


@router.post("/api/workspace/{key}/delegations")
async def ingest_delegation(key: str, request: Request):
    require_reviewer(request)
    if request.state.username not in os.getenv("REVIEW_ENGINE_PUBLISHERS", "").split(","):
        raise HTTPException(403, "Engine publisher access required")
    if request.headers.get("content-type", "").split(";",1)[0].strip().lower() != "application/json":
        raise HTTPException(415, "JSON receipt required")
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > DELEGATION_BODY_LIMIT:
            raise HTTPException(413, "Delegation receipt exceeds limit")
        raw.extend(chunk)
    try:
        envelope = json.loads(raw, object_pairs_hook=unique_json_object)
    except (ValueError, TypeError, RecursionError, UnicodeError):
        raise HTTPException(422, "Invalid delegation JSON")
    return await run_in_threadpool(store_delegation,key,envelope,request.state.username)


@router.get("/api/workspace/{key}/delegations")
def delegation_receipts(key: str, limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0)):
    with database() as db:
        authorized_report(db,key)
        delegation_table(db)
        rows = db.execute("""SELECT digest,body,actor,recorded_at FROM delegation_receipts
            WHERE run=? ORDER BY rowid DESC LIMIT ? OFFSET ?""",(key,limit,offset))
        return [dict(digest=d,receipt=json.loads(b),publisher=a,recorded_at=t)
                for d,b,a,t in rows]
