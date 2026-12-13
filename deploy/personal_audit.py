"""Private dependency checks for self-registered accounts."""

import hashlib
import http.client
import json
import re
import time

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.concurrency import run_in_threadpool

from session_api import rate_limit, schema as account_schema, stamp
from store import database, publish

router = APIRouter(prefix="/api/operations")
MAX_LOCKFILE = 512 * 1024
MAX_BODY = 900 * 1024
MAX_PACKAGES = 512
MAX_RESULTS = 1024
MAX_REPORTS = 100
PACKAGE = re.compile(r"(?:@[a-zA-Z0-9_.-]+/)?[a-zA-Z0-9_.-]+")
VERSION = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[a-zA-Z0-9.-]+)?(?:\+[a-zA-Z0-9.-]+)?")
ADVISORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


class DependencyCheck(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    repository: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$")
    lockfile: str = Field(min_length=1, max_length=MAX_LOCKFILE)
    consent: bool


def owner(db, request):
    if not request.state.session:
        return None
    account_schema(db)
    row = db.execute("SELECT namespace FROM personal_accounts WHERE user=?",
                     (request.state.username,)).fetchone()
    return row[0] if row else None


@router.get("/personal.audit")
def availability(request: Request):
    with database() as db:
        return {"enabled": owner(db, request) is not None}


def lockfile_packages(raw):
    data = json.loads(raw)
    if (not isinstance(data, dict) or data.get("lockfileVersion") not in (2, 3)
            or not isinstance(data.get("packages"), dict)):
        raise ValueError("Use an npm package-lock.json with lockfile version 2 or 3")
    packages = set()
    skipped = 0
    for location, entry in data["packages"].items():
        if not location:
            continue
        name = entry.get("name", location.rsplit("node_modules/", 1)[-1]) if isinstance(entry, dict) else None
        version = entry.get("version") if isinstance(entry, dict) else None
        # Workspaces, local links, git/tar archives, and entries without exact
        # registry versions cannot be matched reliably against npm advisories.
        resolved = entry.get("resolved") if isinstance(entry, dict) else None
        if ("node_modules/" not in location or not isinstance(entry, dict) or entry.get("link")
                or (resolved is not None and (not isinstance(resolved, str)
                    or not resolved.startswith("https://registry.npmjs.org/")))
                or not isinstance(name, str) or len(name) > 214 or not PACKAGE.fullmatch(name)
                or not isinstance(version, str) or len(version) > 96 or not VERSION.fullmatch(version)):
            skipped += 1
            continue
        packages.add((name, version))
        if len(packages) > MAX_PACKAGES:
            raise ValueError(f"Use a lockfile with at most {MAX_PACKAGES} distinct npm package versions")
    if not packages:
        raise ValueError("This lockfile contains no supported exact npm package versions")
    return sorted(packages), skipped


def match_advisories(packages):
    queries = [{"package": {"name": name, "ecosystem": "npm"}, "version": version}
               for name, version in packages]
    conn = http.client.HTTPSConnection("api.osv.dev", timeout=12)
    try:
        conn.request("POST", "/v1/querybatch", json.dumps({"queries": queries}),
                     {"Content-Type": "application/json", "Accept": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError("OSV returned an error")
        raw = response.read(512 * 1024 + 1)
        if len(raw) > 512 * 1024:
            raise ValueError("OSV response exceeds the limit")
        results = json.loads(raw)["results"]
        if not isinstance(results, list) or len(results) != len(packages):
            raise ValueError("OSV response does not match the package list")
        matches = set()
        for (name, version), result in zip(packages, results, strict=True):
            if not isinstance(result, dict) or result.get("next_page_token"):
                raise ValueError("OSV response was incomplete")
            advisories = result.get("vulns", [])
            if not isinstance(advisories, list):
                raise ValueError("OSV response contains invalid advisories")
            for advisory in advisories:
                identifier = advisory.get("id") if isinstance(advisory, dict) else None
                if not isinstance(identifier, str) or not ADVISORY.fullmatch(identifier):
                    raise ValueError("OSV response contains an invalid advisory identifier")
                matches.add((name, version, identifier))
                if len(matches) > MAX_RESULTS:
                    raise ValueError("OSV response exceeds the advisory limit")
    finally:
        conn.close()
    return sorted(matches), hashlib.sha256(raw).hexdigest()


def execute(body, request):
    with database() as db:
        namespace = owner(db, request)
    if namespace is None:
        raise HTTPException(403, "Use a personal workspace to check your own repository")
    rate_limit(request, "personal-audit", request.state.username.encode("utf-8").hex())
    raw = body.lockfile.encode("utf-8")
    if len(raw) > MAX_LOCKFILE:
        raise HTTPException(413, "Use a lockfile smaller than 512 KiB")
    try:
        packages, skipped = lockfile_packages(raw)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise HTTPException(422, "Use a valid npm package-lock.json") from None
    except ValueError as error:
        raise HTTPException(422, str(error)) from None
    try:
        matches, response_sha = match_advisories(packages)
    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError, RecursionError):
        raise HTTPException(502, "OSV did not return a complete result. Try again shortly.") from None

    now = int(time.time())
    lockfile_sha = hashlib.sha256(raw).hexdigest()
    repo = namespace + "/" + body.repository.lower()
    findings = [
        {"tool": "osv", "rule": advisory, "file": "package-lock.json", "line": 0,
         "message": f"{name}@{version} matches {advisory}",
         "severity": "unknown", "state": "Advisory match",
         "package": name, "package_version": version}
        for name, version, advisory in matches
    ]
    receipt = {"repository": body.repository, "ecosystem": "npm", "packages_checked": len(packages),
               "entries_skipped": skipped, "matches": len(matches), "checked_at": stamp(now),
               "lockfile_sha256": lockfile_sha, "osv_response_sha256": response_sha}
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT repos FROM scopes WHERE name=?", (request.state.username,)).fetchone()
        if not row or any(not item.startswith(namespace + "/") for item in json.loads(row[0])):
            raise HTTPException(403, "Personal repository scope is unavailable")
        repos = json.loads(row[0])
        count = db.execute("""SELECT count(*) FROM reports
            WHERE json_extract(body,'$.repo') GLOB ?""", (namespace + "/*",)).fetchone()[0]
        if count >= MAX_REPORTS:
            raise HTTPException(409, "Your workspace has reached its saved report limit")
        run = publish({"title": f"{body.repository} dependency check", "repo": repo,
                       "commit": lockfile_sha, "tools": {"osv": "incomplete" if skipped else "complete"},
                       "findings": findings}, now, db=db, personal_audit=receipt)
        if repo not in repos:
            db.execute("UPDATE scopes SET repos=? WHERE name=?",
                       (json.dumps([*repos, repo]), request.state.username))
    return {"run": run, **receipt}


@router.post("/personal.audit", status_code=201)
async def submit(request: Request):
    if not request.state.session:
        raise HTTPException(403, "Sign in to a personal workspace")
    raw = bytearray()
    async for part in request.stream():
        if len(raw) + len(part) > MAX_BODY:
            raise HTTPException(413, "This lockfile submission is too large")
        raw.extend(part)
    try:
        body = DependencyCheck.model_validate_json(raw)
    except ValidationError:
        raise HTTPException(422, "Enter a repository name and select an npm package-lock.json") from None
    if not body.consent:
        raise HTTPException(422, "Confirm sending package names and versions to OSV")
    return await run_in_threadpool(execute, body, request)
