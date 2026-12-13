"""Scoped credentials checks and bounded public evidence suggestions."""

from datetime import datetime, timezone
import http.client
import json
from pathlib import Path
import re
import time
from typing import Literal
from uuid import uuid4

from fastapi import APIRouter, Header, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, StrictBool

from app import provider_gateway as gateway
from audit_jobs import PUBLIC
from store import database, scope_clause
from workspace import authorized_report, require_reviewer

router = APIRouter(prefix="/api/operations")
SETTINGS_FILE = Path("/model-config/settings.json")
DAILY_LIMIT = 4
PROBE_PATH = {
    "Groq": "/openai/v1/models",
    "OpenRouter": "/api/v1/key",
    "Gemini": "/v1beta/models?pageSize=1",
    "Alibaba": "/compatible-mode/v1/models",
}
MENU = [
    {"action": "t1", "kind": "osv", "operation": "repeat_exact"},
    {"action": "t2", "kind": "certfr", "operation": "repeat_exact"},
    {"action": "t3", "kind": "attack_patterns", "operation": "repeat_exact"},
]


class Dispatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    provider: Literal["Groq", "OpenRouter", "Gemini", "Alibaba"]
    run: str = Field(pattern=r"^[a-f0-9]{12,64}$")
    consent: StrictBool


def settings():
    try:
        with SETTINGS_FILE.open("rb") as stream:
            raw = stream.read(16385)
        if len(raw) > 16384:
            return {}
        parsed = json.loads(raw)
        if isinstance(parsed, dict) and all(isinstance(v, str) for v in parsed.values()):
            return parsed
    except (OSError, ValueError, RecursionError):
        pass
    return {}


def configuration(values, provider):
    try:
        return gateway.config(provider, values.get("APPSEC_WORKSPACE_" + provider.upper() + "_MODEL"), settings=values)
    except ValueError:
        return None


def schema(db):
    db.execute("""CREATE TABLE IF NOT EXISTS workspace_model_attempts (
        id TEXT PRIMARY KEY, actor TEXT NOT NULL, idem TEXT NOT NULL,
        run TEXT NOT NULL, provider TEXT NOT NULL, operation TEXT NOT NULL,
        started INTEGER NOT NULL, status TEXT NOT NULL, receipt TEXT,
        UNIQUE(actor, idem))""")


def pinned_report(db):
    scope, parameters = scope_clause()
    row = db.execute(f"""SELECT id FROM reports WHERE {scope}
        AND json_extract(body,'$.repo')=? AND json_extract(body,'$.commit')=?
        AND json_extract(body,'$.snapshot_scope')='public_owasp_digest_cohort'
        AND json_type(body,'$.tools.gitleaks') IS NULL
        ORDER BY published DESC, rowid DESC LIMIT 1""", (*parameters, *PUBLIC)).fetchone()
    return row[0] if row else None


def hourstamp(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat()


def attempts_today(db, provider, operation, now):
    start = now - now % 86400
    return db.execute("""SELECT count(*) FROM workspace_model_attempts
        WHERE provider=? AND operation=? AND started>=?""", (provider, operation, start)).fetchone()[0]


def entries(db, values):
    rows = []
    now = int(time.time())
    for provider in gateway.PROVIDERS:
        cfg = configuration(values, provider)
        key_present = bool(re.fullmatch(r"[!-~]{1,4096}", values.get(gateway.KEYS[provider], "")))
        reason = gateway.readiness(cfg, settings=values) if cfg else "configuration_missing"
        reads = {}
        for action in ("verify", "dispatch"):
            row = db.execute("""SELECT id, started, status, receipt FROM workspace_model_attempts
                WHERE provider=? AND operation=? ORDER BY started DESC, rowid DESC LIMIT 1""",
                (provider, action)).fetchone()
            reads[action] = render(row) if row else None
        rows.append({"provider": provider, "model": cfg["model"] if cfg else gateway.DEFAULTS[provider],
                     "credential_present": key_present, "can_verify": bool(cfg and key_present),
                     "dispatch_status": reason,
                     "remaining_today": max(0, DAILY_LIMIT - attempts_today(db, provider, "dispatch", now)),
                     "verification": reads["verify"], "suggestion": reads["dispatch"]})
    return rows


def render(row):
    ident, started, status, receipt = row
    return {"id": ident, "started_at": hourstamp(started), "status": status,
            "receipt": json.loads(receipt) if receipt else None}


def catalog_status(group):
    wanted = {"Groq", "Gemini"} if group == "hosted-models" else {"OpenRouter", "Alibaba"}
    with database() as db:
        schema(db)
        providers = [p for p in entries(db, settings()) if p["provider"] in wanted]
        ready = bool(pinned_report(db) and any(p["dispatch_status"] == "ready" for p in providers))
    configured = any(p["credential_present"] for p in providers)
    verifications = [p["verification"]["started_at"] for p in providers if p["verification"]]
    return dict(availability="available" if ready else "not_configured", configured=configured,
                eligible=ready, version=None, last_check=max(verifications, default=None),
                reason=("Public evidence suggestions available." if ready else
                        "Open provider settings to see credential tests and inference requirements."),
                allowed_actions=["open_providers"])


def connection_summary():
    with database() as db:
        schema(db)
        run = pinned_report(db)
        rows = [row for row in entries(db, settings()) if row["credential_present"]] if run else []
    verified = [row["verification"]["started_at"] for row in rows
                if row["verification"] and row["verification"]["status"] == "verified"]
    return dict(label="Public evidence providers" if rows else "No destination registered",
                credential_present=bool(rows), last_test=max(verified, default=None),
                test_state="verified" if verified else "configured" if rows else "not_configured",
                api="Public evidence suggestions" if rows else "Unavailable",
                mappings=[], publishable_mappings=[])


@router.get("/model.providers")
def providers(request: Request):
    with database() as db:
        schema(db)
        run = pinned_report(db)
        return {"run": run, "can_review": bool(request.state.can_review and run),
                "providers": entries(db, settings()) if run else []}


def credential_check(cfg, values):
    provider = cfg["provider"]
    key = values[gateway.KEYS[provider]]
    headers = {"x-goog-api-key": key} if provider == "Gemini" else {"Authorization": "Bearer " + key}
    conn = http.client.HTTPSConnection(cfg["host"], timeout=8)
    try:
        conn.request("GET", PROBE_PATH[provider], headers=headers)
        response = conn.getresponse()
        receipt = {"provider": provider, "http_status": response.status}
        if response.status == 200:
            return dict(receipt, status="verified")
        return dict(receipt, status="failed", diagnostic=gateway.error_diagnostic(response.read(65537), response.status))
    except (OSError, http.client.HTTPException):
        return {"provider": provider, "status": "uncertain", "reason": "provider_unreachable"}
    finally:
        conn.close()


def attempt(body, request, key, operation):
    require_reviewer(request)
    if not body.consent:
        raise HTTPException(422, "Confirm the provider operation")
    if not key or not re.fullmatch(r"[a-f0-9-]{32,36}", key):
        raise HTTPException(422, "A valid Idempotency-Key is required")
    values = settings()
    provider = body.provider
    cfg = configuration(values, provider)
    now = int(time.time())
    identifier = uuid4().hex
    actor = request.state.username
    with database() as db:
        schema(db)
        authorized_report(db, body.run)
        if body.run != pinned_report(db):
            raise HTTPException(403, "The operation requires the approved public evidence scope")
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("""SELECT id, started, status, receipt, run, provider, operation
            FROM workspace_model_attempts WHERE actor=? AND idem=?""", (actor, key)).fetchone()
        if prior:
            if prior[4:] != (body.run, provider, operation):
                raise HTTPException(409, "The request key was used for another operation")
            return render(prior[:4])
        if operation == "dispatch":
            reason = gateway.readiness(cfg, settings=values) if cfg else "configuration_missing"
            if reason != "ready":
                raise HTTPException(503, reason)
        elif not cfg or not re.fullmatch(r"[!-~]{1,4096}", values.get(gateway.KEYS[provider], "")):
            raise HTTPException(503, "A server-side credential is required")
        if attempts_today(db, provider, operation, now) >= DAILY_LIMIT:
            raise HTTPException(429, "Today's provider operation limit has been reached")
        db.execute("INSERT INTO workspace_model_attempts VALUES(?,?,?,?,?,?,?,?,NULL)",
                   (identifier, actor, key, body.run, provider, operation, now, "in_flight"))
    # Commit the budget reservation before the call. A lost response never launches a retry.
    if operation == "verify":
        receipt = credential_check(cfg, values)
    else:
        receipt = gateway.choose(cfg, MENU, settings=values)
    with database() as db:
        db.execute("UPDATE workspace_model_attempts SET status=?,receipt=? WHERE id=? AND status='in_flight'",
                   (receipt["status"], json.dumps(receipt, separators=(",", ":")), identifier))
    return {"id": identifier, "started_at": hourstamp(now), "status": receipt["status"], "receipt": receipt}


@router.post("/model.verify")
def verify(body: Dispatch, request: Request, key: str | None = Header(None, alias="Idempotency-Key")):
    return attempt(body, request, key, "verify")


@router.post("/model.dispatch")
def dispatch(body: Dispatch, request: Request, key: str | None = Header(None, alias="Idempotency-Key")):
    return attempt(body, request, key, "dispatch")
