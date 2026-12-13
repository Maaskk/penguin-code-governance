"""Browser sessions for named workspace accounts."""
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
import re
import secrets
import time

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from accounts import authenticate, derive, validate_repos
from store import database, scope_clause

router = APIRouter(prefix="/api/operations")
COOKIE = "__Host-penguin_session"
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
ACCOUNT = re.compile(r"[A-Za-z0-9_.@+\-]{1,80}")
MAX_AGE = 8 * 3600
IDLE = 45 * 60
PUBLIC_OPERATIONS = {"auth.login", "auth.invite", "auth.recovery", "auth.sign-up"}
AUTH_PAGES = {"login", "sign-up", "accept-invite", "forgot-password", "reset-password"}


def enabled():
    return os.getenv("APPSEC_SESSION_AUTH") == "1" and os.getenv("PENGUIN_AUTH") == "accounts"


def signup_enabled():
    return enabled() and os.getenv("APPSEC_PUBLIC_SIGN_UP") == "1"


def digest(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def stamp(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat()


def schema(db):
    db.execute("""CREATE TABLE IF NOT EXISTS web_sessions (
        id TEXT PRIMARY KEY, token TEXT UNIQUE NOT NULL, user TEXT NOT NULL,
        created INTEGER NOT NULL, seen INTEGER NOT NULL, label TEXT NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS web_limits (
        bucket TEXT PRIMARY KEY, since INTEGER NOT NULL, hits INTEGER NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS personal_accounts (
        user TEXT PRIMARY KEY, namespace TEXT NOT NULL UNIQUE)""")
    db.execute("""CREATE TABLE IF NOT EXISTS web_links (
        token TEXT PRIMARY KEY, kind TEXT NOT NULL, user TEXT NOT NULL,
        role TEXT, repos TEXT, expires INTEGER NOT NULL, used INTEGER)""")


def rate_limit(request, kind, name=""):
    now = int(time.time())
    address = request.client.host if request.client else "local"
    with database() as db:
        schema(db)
        db.execute("BEGIN IMMEDIATE")
        db.execute("DELETE FROM web_limits WHERE since<=?", (now - 300,))
        for scope, limit in ((address, 60), (name, 8)) if name else ((address, 30),):
            key = digest(kind + "/" + scope)
            db.execute("""INSERT INTO web_limits VALUES(?,?,1)
                ON CONFLICT(bucket) DO UPDATE SET hits=hits+1""", (key, now))
            if db.execute("SELECT hits FROM web_limits WHERE bucket=?", (key,)).fetchone()[0] > limit:
                break
        else:
            return
    raise HTTPException(429, "Too many requests. Try again in five minutes.")


def identity(token):
    if not token or not TOKEN.fullmatch(token):
        return None
    now = int(time.time())
    with database() as db:
        schema(db)
        row = db.execute("""SELECT w.id,w.user,w.seen,u.role,s.repos
            FROM web_sessions w JOIN users u ON u.name=w.user
            LEFT JOIN scopes s ON s.name=w.user
            WHERE w.token=? AND w.created>? AND w.seen>?""",
            (digest(token), now - MAX_AGE, now - IDLE)).fetchone()
        if not row or row[3] not in {"viewer", "reviewer"}:
            return None
        try:
            repos = None if row[4] is None else validate_repos(json.loads(row[4]))
        except (TypeError, ValueError, RecursionError):
            return None
        if row[2] < now - 60:
            db.execute("UPDATE web_sessions SET seen=? WHERE id=?", (now, row[0]))
        return row[0], row[1], row[3], repos


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Credentials(Input):
    user: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=256)


class Signup(Input):
    user: str = Field(pattern=r"^[a-z][a-z0-9_-]{2,29}$")
    password: str = Field(min_length=14, max_length=256)


class LinkInput(Input):
    token: str = Field(min_length=43, max_length=43)
    password: str = Field(min_length=14, max_length=256)


class RecoveryInput(Input):
    email: str = Field(min_length=3, max_length=80)


class Revoke(Input):
    id: str = Field(pattern=r"^[a-f0-9]{32}$")


class TeamLink(Input):
    user: str = Field(pattern=ACCOUNT.pattern, max_length=80)
    role: str | None = Field(default=None, pattern=r"^(viewer|reviewer)$")
    repos: list[str] | None = Field(default=None, min_length=1, max_length=64)
    action: str = Field(pattern=r"^(invite|reset)$")


def require_enabled():
    if not enabled():
        raise HTTPException(503, "Browser sign-in is unavailable on this installation")


def require_operator(request):
    require_enabled()
    operators = os.getenv("APPSEC_SESSION_OPERATORS", "").split(",")
    if not request.state.can_review or request.state.username not in operators:
        raise HTTPException(403, "Operator access is required")


@router.post("/auth.login")
def login(body: Credentials, request: Request):
    require_enabled()
    rate_limit(request, "login", body.user.casefold().encode("utf8").hex())
    encoded = base64.b64encode(f"{body.user}:{body.password}".encode()).decode()
    if not ACCOUNT.fullmatch(body.user) or authenticate("Basic " + encoded, "GET")[0] != 200:
        raise HTTPException(401, "Those credentials were not accepted")
    with database() as db:
        schema(db)
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT salt,digest FROM users WHERE name=?", (body.user,)).fetchone()
        if not row or not secrets.compare_digest(derive(body.password, row[0]), row[1]):
            raise HTTPException(401, "Those credentials were not accepted")
        return create_session(db, body.user, request)


def create_session(db, user, request, *, personal=None):
    token = secrets.token_urlsafe(32)
    now = int(time.time())
    agent = request.headers.get("user-agent", "")[:256]
    label = next((name for name in ("Firefox", "Edg", "Chrome", "Safari") if name in agent), "Browser")
    old_token = request.cookies.get(COOKIE, "")
    db.execute("DELETE FROM web_sessions WHERE created<=? OR seen<=?", (now - MAX_AGE, now - IDLE))
    if TOKEN.fullmatch(old_token):
        db.execute("DELETE FROM web_sessions WHERE token=?", (digest(old_token),))
    db.execute("""DELETE FROM web_sessions WHERE id IN (
        SELECT id FROM web_sessions WHERE user=? ORDER BY created DESC, rowid DESC LIMIT -1 OFFSET 9)""",
        (user,))
    db.execute("INSERT INTO web_sessions VALUES(?,?,?,?,?,?)",
               (secrets.token_hex(16), digest(token), user, now, now, label))
    if personal is None:
        personal = bool(db.execute("SELECT 1 FROM personal_accounts WHERE user=?", (user,)).fetchone())
    response = JSONResponse({"ok": True, "personal": personal})
    response.set_cookie(COOKIE, token, max_age=MAX_AGE, secure=True, httponly=True, samesite="strict", path="/")
    return response


@router.get("/auth.sign-up")
def signup_status():
    return {"enabled": signup_enabled()}


@router.post("/auth.sign-up", status_code=201)
def signup(body: Signup, request: Request):
    if not signup_enabled():
        raise HTTPException(503, "Public sign-up is currently closed")
    rate_limit(request, "signup")
    if (body.password != body.password.strip() or not re.search(r"[A-Za-z]", body.password)
            or not re.search(r"[0-9]", body.password)):
        raise HTTPException(422, "Use at least 14 characters, with a letter and a number")
    salt = secrets.token_bytes(16)
    password_hash = derive(body.password, salt)
    with database() as db:
        schema(db)
        db.execute("BEGIN IMMEDIATE")
        taken = db.execute("SELECT 1 FROM users WHERE name=? COLLATE NOCASE", (body.user,)).fetchone()
        reserved = {name.casefold() for name in os.getenv("APPSEC_SESSION_OPERATORS", "").split(",")}
        invited = db.execute("""SELECT 1 FROM web_links
            WHERE user=? COLLATE NOCASE AND kind='invite' AND used IS NULL AND expires>?""",
            (body.user, int(time.time()))).fetchone()
        if taken or invited or body.user in reserved:
            raise HTTPException(409, "Choose a different username")
        db.execute("INSERT INTO users VALUES(?,?,?,?)", (body.user, "viewer", salt, password_hash))
        db.execute("INSERT INTO scopes VALUES(?,?)", (body.user, "[]"))
        db.execute("INSERT INTO personal_accounts VALUES(?,?)", (body.user, "personal-" + secrets.token_hex(12)))
        response = create_session(db, body.user, request, personal=True)
        response.status_code = 201
        return response


@router.post("/logout")
def logout(request: Request):
    require_enabled()
    if request.state.session:
        with database() as db:
            schema(db)
            db.execute("DELETE FROM web_sessions WHERE id=? AND user=?", (request.state.session, request.state.username))
    response = JSONResponse({"ok": True})
    response.delete_cookie(COOKIE, secure=True, httponly=True, samesite="strict", path="/")
    return response


@router.get("/auth.sessions")
def sessions(request: Request):
    require_enabled()
    now = int(time.time())
    with database() as db:
        schema(db)
        rows = db.execute("""SELECT id,created,seen,label FROM web_sessions
            WHERE user=? AND created>? AND seen>? ORDER BY created DESC,rowid DESC""",
            (request.state.username, now - MAX_AGE, now - IDLE))
        return [dict(id=i, label=label, created=stamp(created), last_seen=stamp(seen),
                     current=i == request.state.session) for i, created, seen, label in rows]


@router.post("/auth.sessions")
def revoke(body: Revoke, request: Request):
    require_enabled()
    if body.id == request.state.session:
        raise HTTPException(409, "Use sign out for this session")
    with database() as db:
        schema(db)
        db.execute("DELETE FROM web_sessions WHERE id=? AND user=?", (body.id, request.state.username))
    return {"ok": True}


@router.get("/team.members")
def members(request: Request, offset: int = 0):
    require_operator(request)
    if not 0 <= offset <= 10000:
        raise HTTPException(422, "Invalid page")
    with database() as db:
        schema(db)
        rows = db.execute("""SELECT u.name,u.role,s.repos,'active' FROM users u LEFT JOIN scopes s ON s.name=u.name
            WHERE NOT EXISTS (SELECT 1 FROM personal_accounts WHERE user=u.name)
            UNION ALL SELECT user,role,repos,'invited' FROM web_links
            WHERE kind='invite' AND used IS NULL AND expires>? AND NOT EXISTS (SELECT 1 FROM users WHERE name=user)
            ORDER BY 1 LIMIT 50 OFFSET ?""", (int(time.time()), offset))
        return [dict(user=user, role=role, scope=", ".join(json.loads(repos)) if repos else "Team-wide", state=state)
                for user, role, repos, state in rows]


@router.post("/team.members")
def issue(body: TeamLink, request: Request):
    require_operator(request)
    token = secrets.token_urlsafe(32)
    now = int(time.time())
    with database() as db:
        schema(db)
        db.execute("BEGIN IMMEDIATE")
        exists = db.execute("SELECT 1 FROM users WHERE name=?", (body.user,)).fetchone()
        if db.execute("SELECT 1 FROM personal_accounts WHERE user=?", (body.user,)).fetchone():
            raise HTTPException(404, "Select a team account")
        if body.action == "invite":
            if exists or body.role is None or not body.repos:
                raise HTTPException(409, "New account, role and explicit repository scope required")
            try:
                repos = validate_repos(body.repos)
            except ValueError as exc:
                raise HTTPException(422, "Invalid repository scope") from exc
            scope, params = scope_clause()
            allowed = {row[0] for row in db.execute(
                f"SELECT DISTINCT json_extract(body,'$.repo') FROM reports WHERE {scope}", params)}
            if not set(repos) <= allowed:
                raise HTTPException(422, "Select a repository already present in this workspace")
        else:
            if not exists or body.role is not None or body.repos is not None:
                raise HTTPException(409, "Select an existing account for recovery")
            repos = None
        db.execute("DELETE FROM web_links WHERE expires<=? OR (kind=? AND user=? AND used IS NULL)",
                   (now, body.action, body.user))
        db.execute("INSERT INTO web_links VALUES(?,?,?,?,?,?,NULL)",
                   (digest(token), body.action, body.user, body.role, json.dumps(repos), now + 1800))
    return {"token": token, "expires_at": stamp(now + 1800)}


def redeem(body, request, kind):
    require_enabled()
    rate_limit(request, kind)
    if (not TOKEN.fullmatch(body.token) or body.password != body.password.strip()
            or not re.search(r"[A-Za-z]", body.password) or not re.search(r"[0-9]", body.password)):
        raise HTTPException(422, "Invalid link or password")
    now = int(time.time())
    salt = secrets.token_bytes(16)
    password = derive(body.password, salt)
    with database() as db:
        schema(db)
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("""SELECT user,role,repos FROM web_links WHERE token=? AND kind=?
            AND used IS NULL AND expires>?""", (digest(body.token), kind, now)).fetchone()
        if not row:
            raise HTTPException(410, "The link has expired or has already been used")
        user, role, repos = row
        if kind == "invite":
            if db.execute("SELECT 1 FROM users WHERE name=?", (user,)).fetchone():
                raise HTTPException(409, "Account already exists")
            db.execute("INSERT INTO users VALUES(?,?,?,?)", (user, role, salt, password))
            db.execute("INSERT INTO scopes VALUES(?,?)", (user, repos))
        else:
            changed = db.execute("UPDATE users SET salt=?,digest=? WHERE name=?", (salt, password, user))
            if not changed.rowcount:
                raise HTTPException(410, "The link has expired")
            db.execute("DELETE FROM web_sessions WHERE user=?", (user,))
        db.execute("UPDATE web_links SET used=? WHERE token=?", (now, digest(body.token)))
    return {"ok": True, "state": "verified"}


@router.post("/auth.invite")
def accept(body: LinkInput, request: Request):
    return redeem(body, request, "invite")


@router.post("/auth.recovery")
def recovery(body: LinkInput | RecoveryInput, request: Request):
    if isinstance(body, RecoveryInput):
        require_enabled()
        rate_limit(request, "recovery")
        raise HTTPException(503, "Email delivery is unavailable. Contact your workspace operator for a recovery link.")
    return redeem(body, request, "reset")
