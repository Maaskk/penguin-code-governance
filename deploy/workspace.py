"""Team-scoped human investigations. The scan report stays immutable."""
import json
import hashlib
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Literal

from fastapi import APIRouter, Header, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from store import database, scope_clause, secret_paths
from source_evidence import EvidenceError, GitEvidence

router = APIRouter()
Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=2000)]
Level = Literal["error", "warning", "note"]


class Versioned(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_version: int = Field(ge=0, strict=True)


class Decision(Versioned):
    status: Literal["confirmed", "dismissed", "deferred"]
    priority: Level
    reason: Text


class Note(Versioned):
    kind: Literal["comment", "evidence_request"]
    text: Text


class Assignment(Versioned):
    owner: str | None = Field(max_length=80)


class Transition(Versioned):
    status: Literal["open", "investigating", "awaiting_evidence", "reviewed"]


class EvidenceResponse(Versioned):
    request_version: int = Field(ge=1, strict=True)
    text: Text


class Intake(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=3, max_length=160)
    description: Text
    proposed_severity: Level


def authorized_report(db, key):
    clause, params = scope_clause()
    row = db.execute(f"SELECT body FROM reports WHERE id=? AND {clause}", (key, *params)).fetchone()
    if row is None:
        raise HTTPException(404, "Unknown scan")
    return json.loads(row[0])


def cases(db, key, report, fid=None, through_event=None):
    items = {}
    for review in report["reviews"]:
        if fid is None or fid == review["id"]:
            items[review["id"]] = dict(**review, title=review["evidence"][0]["message"], origin="scanner")
    sql = "SELECT finding,kind,body FROM events WHERE run=?"
    params = (key,)
    if fid is not None:
        sql += " AND finding=?"
        params += (fid,)
    if through_event is not None:
        sql += " AND seq<=?"
        params += (through_event,)
    for case_id, kind, raw in db.execute(sql + " ORDER BY seq", params):
        value = json.loads(raw)
        if kind == "submitted":
            items[case_id] = dict(id=case_id, origin="manual", evidence=[], title=value["title"],
                                  description=value["description"], proposed_severity=value["proposed_severity"])
        item = items.get(case_id)
        if item is None:
            continue
        if kind == "advice":
            item["advice"] = value
            continue
        item["version"] = item.get("version", 0) + 1
        item.setdefault("history", []).append(dict(kind=kind, value=value, version=item["version"]))
        if kind == "decision":
            item.update(decision=value, status="reviewed")
        elif kind == "assignment":
            item["owner"] = value["owner"]
        elif kind == "status":
            item["status"] = value["status"]
        elif kind == "evidence_request":
            item["status"] = "awaiting_evidence"
            item.setdefault("evidence_requests", []).append(dict(version=item["version"],text=value["text"],resolved=False))
        elif kind == "evidence_response":
            for evidence_request in item.get("evidence_requests", []):
                if evidence_request["version"] == value["request_version"]:
                    evidence_request.update(resolved=True,response=value["text"])
            if item["status"] == "awaiting_evidence" and all(r["resolved"] for r in item.get("evidence_requests", [])):
                item["status"] = "investigating"
    for item in items.values():
        item.setdefault("version", 0)
        item.setdefault("history", [])
        item.setdefault("status", "open")
        item.setdefault("owner", None)
    if fid is not None and fid not in items:
        raise HTTPException(404, "Unknown investigation")
    return items


def require_reviewer(request):
    if not request.state.can_review:
        raise HTTPException(403, "A named reviewer account is required")


def append(db, key, fid, kind, value, actor, version):
    value.update(reviewer=actor, recorded_at=datetime.now(timezone.utc).isoformat(), version=version)
    db.execute("INSERT INTO events(run,finding,kind,body) VALUES(?,?,?,?)",
               (key, fid, kind, json.dumps(value)))
    return value


def save_event(key, fid, kind, model, request):
    require_reviewer(request)
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        report = authorized_report(db, key)
        item = cases(db, key, report, fid)[fid]
        if model.expected_version != item["version"]:
            raise HTTPException(409, {"message": "Investigation changed", "version": item["version"]})
        if kind == "evidence_response":
            pending = [r for r in item.get("evidence_requests", []) if r["version"] == model.request_version and not r["resolved"]]
            if not pending:
                raise HTTPException(422, "Evidence request is unavailable or already answered")
        if kind == "assignment" and model.owner is not None:
            owner = db.execute("SELECT u.role,s.repos FROM users u LEFT JOIN scopes s ON s.name=u.name WHERE u.name=?",
                               (model.owner,)).fetchone()
            if not owner or owner[0] != "reviewer" or (owner[1] and report["repo"] not in json.loads(owner[1])):
                raise HTTPException(422, "Choose a reviewer with repository access")
        if kind == "status" and model.status == "reviewed" and not item.get("decision"):
            raise HTTPException(422, "Record a decision before marking reviewed")
        return append(db, key, fid, kind, model.model_dump(exclude={"expected_version", "kind"}),
                      request.state.username, item["version"] + 1)


@router.get("/workspace", response_class=HTMLResponse)
def workspace():
    return Path(__file__).with_name("workspace.html").read_text(encoding="utf-8")


@router.get("/api/workspace/context/me")
def identity(request: Request):
    return {"user": request.state.username, "can_review": request.state.can_review}


@router.get("/api/workspace/research/cohorts")
def archived_cohorts():
    # Fixed projection of the verified retrospective public development result.
    return {
        "scope": "public_development_cohort",
        "cohort": "OWASP Benchmark Java CWE-328",
        "revision": "cf1a3e951c25e07dee587d5d6f5474f22f81928c",
        "evidence_path": "docs/research/course-final-hash-evaluation.md",
        "evidence_sha256": "0decd3410ecde2634f76340e362ec10d4430eef8b4d1c0b11ee9031e50527a91",
        "files": 236,
        "methods": [
            {"name": "Archived scanner union", "tp": 89, "fp": 0, "fn": 40, "tn": 107},
            {"name": "Archived configuration-aware union", "tp": 129, "fp": 0, "fn": 0, "tn": 107},
        ],
        "holdout": None,
        "review_time": None,
    }


@router.get("/api/workspace/{key}")
def inbox(key: str, request: Request):
    with database() as db:
        db.execute("BEGIN")
        report = authorized_report(db, key)
        items = cases(db, key, report)
        pipeline = None
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='pipelines'").fetchone():
            row = db.execute("SELECT external_id,conclusion FROM pipelines WHERE run=? ORDER BY external_id DESC LIMIT 1", (key,)).fetchone()
            if row:
                pipeline = dict(id=row[0], conclusion=row[1])
        result = dict(repo=report["repo"], commit=report["commit"], tools=report["tools"],
                      pipeline=pipeline, coverage=report.get("coverage"), can_review=request.state.can_review,
                      user=request.state.username, investigations=list(items.values()))
        if "personal_audit" in report:
            result["personal_audit"] = report["personal_audit"]
        return result


@router.post("/api/workspace/{key}/reports", status_code=201)
def submit(key: str, data: Intake, request: Request,
           idempotency_key: Annotated[uuid.UUID | None, Header()] = None):
    require_reviewer(request)
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        authorized_report(db, key)
        db.execute("""CREATE TABLE IF NOT EXISTS submissions (
            run TEXT NOT NULL, actor TEXT NOT NULL, token TEXT NOT NULL,
            digest TEXT NOT NULL, finding TEXT NOT NULL,
            PRIMARY KEY (run,actor,token))""")
        payload = data.model_dump()
        digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
        token = str(idempotency_key) if idempotency_key else None
        actor = request.state.username
        if token:
            prior = db.execute("SELECT digest,finding FROM submissions WHERE run=? AND actor=? AND token=?",
                               (key, actor, token)).fetchone()
            if prior:
                if prior[0] != digest:
                    raise HTTPException(409, "Submission key was already used with different content")
                return {"id": prior[1], "version": 1}
        fid = "manual-" + uuid.uuid4().hex
        append(db, key, fid, "submitted", payload, actor, 1)
        if token:
            db.execute("INSERT INTO submissions VALUES(?,?,?,?,?)", (key, actor, token, digest, fid))
        return {"id": fid, "version": 1}


@router.get("/api/workspace/{key}/{fid}/source/{index}")
def source(key: str, fid: str, index: int):
    with database() as db:
        report = authorized_report(db, key)
    review = next((r for r in report["reviews"] if r["id"] == fid), None)
    if review is None or not 0 <= index < len(review["evidence"]):
        raise HTTPException(404, "Unknown observation")
    row = review["evidence"][index]
    if row["tool"]=="gitleaks" or row["file"] in secret_paths(report):
        raise HTTPException(403, "Source restricted because a secret candidate was reported in this file")
    # The operator supplies the checkout map. The browser can select only a
    # published observation, never a checkout, file, commit or line range.
    try:
        checkout = json.loads(os.getenv("REVIEW_SOURCE_CHECKOUTS", "{}"))[report["repo"]]
        row = review["evidence"][index]
        evidence = GitEvidence(checkout, report["commit"])
        line = row["line"]
        citation = evidence.lookup(row["file"], max(1, line - 3), line)
        if not evidence.verify(citation):
            raise EvidenceError("Citation mismatch")
    except (ValueError, KeyError, TypeError):
        raise HTTPException(503, "Verified source unavailable for this observation")
    return citation


@router.post("/api/workspace/{key}/{fid}/notes")
def note(key: str, fid: str, data: Note, request: Request):
    return save_event(key, fid, data.kind, data, request)


@router.post("/api/workspace/{key}/{fid}/assignment")
def assign(key: str, fid: str, data: Assignment, request: Request):
    return save_event(key, fid, "assignment", data, request)


@router.post("/api/workspace/{key}/{fid}/status")
def transition(key: str, fid: str, data: Transition, request: Request):
    return save_event(key, fid, "status", data, request)


@router.post("/api/workspace/{key}/{fid}/evidence-response")
def respond(key: str, fid: str, data: EvidenceResponse, request: Request):
    return save_event(key, fid, "evidence_response", data, request)

