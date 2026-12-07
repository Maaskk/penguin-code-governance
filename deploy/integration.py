"""Versioned application-side receipt boundary for trusted engine publishers."""
import hashlib
import json
import os
from typing import Literal

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from store import database, scope_clause
from workspace import authorized_report, cases, require_reviewer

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
             status: Literal["open","investigating","awaiting_evidence","reviewed"] | None = None):
    with database() as db:
        db.execute("BEGIN")
        clause, params = scope_clause()
        result = []
        for key, raw in db.execute(f"SELECT id,body FROM reports WHERE {clause} ORDER BY published DESC,id", params):
            report = json.loads(raw)
            for item in cases(db, key, report).values():
                target_owner = request.state.username if owner == "me" else owner
                if target_owner and item["owner"] != target_owner:
                    continue
                if status and item["status"] != status:
                    continue
                if q.casefold() not in " ".join(str(item.get(f) or "") for f in ["title","file","owner","family"]).casefold():
                    continue
                result.append({k:item.get(k) for k in ["id","title","status","owner","version","priority","proposed_severity"]} |
                              dict(run=key, repo=report["repo"], commit=report["commit"]))
        return dict(items=result[offset:offset+limit], total=len(result), offset=offset)


@router.post("/api/workspace/{key}/executions")
def ingest(key: str, receipt: ExecutionReceipt, request: Request):
    require_reviewer(request)
    publishers = os.getenv("REVIEW_ENGINE_PUBLISHERS", "").split(",")
    if request.state.username not in publishers:
        raise HTTPException(403, "Engine publisher access required")
    result = receipt.result
    encoded = json.dumps(result, sort_keys=True, separators=(",", ":"))
    if len(encoded.encode()) > 262144:
        raise HTTPException(422, "Execution receipt exceeds limit")
    if (result.get("mode") != "deterministic_four_role_control" or result.get("review_required") is not True
            or type(result.get("model_attempts")) is not int or result["model_attempts"] != 0
            or any(not isinstance(result.get(role), dict) for role in ["A1","A2","A3","A4"])):
        raise HTTPException(422, "Unsupported engine result contract")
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
def executions(key: str):
    with database() as db:
        authorized_report(db, key)
        execution_table(db)
        rows = db.execute("""SELECT execution,version,digest,body,actor,recorded_at FROM engine_receipts e
            WHERE run=? AND version=(SELECT max(version) FROM engine_receipts WHERE run=e.run AND execution=e.execution)
            ORDER BY recorded_at DESC,execution""", (key,))
        return [dict(id=i,version=v,digest=d,result=json.loads(b),publisher=a,recorded_at=t) for i,v,d,b,a,t in rows]

