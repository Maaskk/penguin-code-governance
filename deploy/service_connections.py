"""Operator-defined vulnerability service destinations and scoped operations."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import ssl
import time
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request as UpstreamRequest, build_opener
from uuid import UUID, uuid4

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from agents import sarif
from audit_jobs import digest, schema as audit_schema, select_job, steps
from dependency_inventory import parse_sbom
from store import database, repo_scope
from workspace import authorized_report, require_reviewer

SERVICE_KINDS = ("defectdojo", "dependency-track")

router = APIRouter(prefix="/api/operations")
MAX_DOCUMENT = 4 * 1024 * 1024
SHA = r"^[a-f0-9]{64}$"
SLUG = r"^[a-z0-9][a-z0-9-]{0,63}$"
REPORT = r"^[a-f0-9]{24}$"
PMD_TEST_TYPES = {"pmd (SARIF)", "pmd Scan (SARIF)"}


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Mapping(Input):
    id: str = Field(pattern=SLUG)
    repo: str = Field(pattern=r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", max_length=200)
    publishers: list[str] = Field(default_factory=list, max_length=32)


class DojoMapping(Mapping):
    product_type: int = Field(gt=0, strict=True)
    product: int = Field(gt=0, strict=True)
    engagement: int = Field(gt=0, strict=True)
    test: int = Field(gt=0, strict=True)


class TrackMapping(Mapping):
    project: UUID
    name: str = Field(min_length=1, max_length=200)
    version: str = Field(min_length=1, max_length=200)
    bom_sha256: str = Field(pattern=SHA)


class Destination(Input):
    origin: str = Field(min_length=8, max_length=300)
    label: str = Field(min_length=1, max_length=100)


class Dojo(Destination):
    mappings: list[DojoMapping] = Field(min_length=1, max_length=32)


class Track(Destination):
    mappings: list[TrackMapping] = Field(min_length=1, max_length=32)


class Registry(Input):
    defectdojo: Dojo | None = None
    dependency_track: Track | None = None


class Export(Input):
    mapping: str = Field(pattern=SLUG)
    preview_sha256: str | None = Field(default=None, pattern=SHA)


class DojoExport(Export):
    report: str = Field(pattern=REPORT)


def encoded(data):
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def trusted_file(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022 or info.st_size > limit:
            raise ValueError("Service input must be a bounded operator-owned file")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Service input exceeds limit")
    return data


def registry():
    source = os.getenv("APPSEC_SERVICE_REGISTRY")
    if not source:
        return Registry()
    try:
        config = Registry.model_validate_json(trusted_file(source, 128 * 1024))
        for service, destination in ((config.defectdojo, "test"), (config.dependency_track, "project")):
            if service and (len({row.id for row in service.mappings}) != len(service.mappings)
                            or len({getattr(row, destination) for row in service.mappings}) != len(service.mappings)):
                raise ValueError("Duplicate mappings")
        return config
    except (OSError, ValueError):
        raise HTTPException(503, "The operator service registry is invalid") from None


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Vendor:
    def __init__(self, config, credential, kind):
        origin = urlsplit(config.origin)
        if (not origin.hostname or origin.username or origin.password or origin.path not in {"", "/"}
                or origin.query or origin.fragment
                or (origin.scheme != "https" and not (origin.scheme == "http" and origin.hostname == "127.0.0.1"))
                or config.origin.rstrip("/") != f"{origin.scheme}://{origin.netloc}"):
            raise ValueError("Expected a fixed HTTPS origin")
        if not re.fullmatch(r"[!-~]{8,512}", credential):
            raise ValueError("Invalid service credential")
        self.origin = config.origin.rstrip("/")
        self.header = {"Authorization": "Token " + credential} if kind == "defectdojo" else {"X-Api-Key": credential}
        context = ssl.create_default_context()
        if path := os.getenv("APPSEC_SERVICE_CA_FILE"):
            context.load_verify_locations(cadata=trusted_file(path, 64 * 1024).decode("ascii"))
        self.opener = build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=context))

    def request(self, path, *, method="GET", body=None, content_type="application/json"):
        request = UpstreamRequest(self.origin + path, method=method, data=body,
                                  headers={"Accept": "application/json", "Content-Type": content_type, **self.header})
        with self.opener.open(request, timeout=18 if method != "GET" else 8) as response:
            data = response.read(MAX_DOCUMENT + 1)
            if len(data) > MAX_DOCUMENT:
                raise ValueError("Upstream response exceeds budget")
            result = json.loads(data)
            if not isinstance(result, (list, dict)):
                raise ValueError("Invalid upstream JSON")
            return result


def credential(setting):
    if path := os.getenv(setting + "_FILE"):
        try:
            return trusted_file(path, 1024).decode("ascii").strip()
        except (OSError, ValueError):
            raise HTTPException(503, "The operator service credential is not readable") from None
    return os.getenv(setting, "")


def connection_state(kind):
    if kind == "defectdojo":
        config = registry().defectdojo
        return config, credential("APPSEC_DOJO_API_TOKEN") if config else "", "DefectDojo API v2"
    if kind == "dependency-track":
        config = registry().dependency_track
        return config, credential("APPSEC_DTRACK_API_KEY") if config else "", "Dependency-Track API v1"
    raise HTTPException(404, "Unknown integration")


def select_mapping(kind, identifier):
    config, token, _ = connection_state(kind)
    if not config or not token:
        raise HTTPException(503, "No operator-approved connection and credential are registered")
    repos = repo_scope.get()
    visible = [row for row in config.mappings if repos is None or row.repo in repos]
    mapping = next((row for row in visible if row.id == identifier), None) if identifier else next(iter(visible), None)
    if not mapping:
        raise HTTPException(404, "No matching repository mapping in your scope")
    try:
        return config, Vendor(config, token, kind), mapping
    except (OSError, ValueError):
        raise HTTPException(503, "The operator service configuration is invalid") from None


def get_remote(client, path):
    try:
        return client.request(path)
    except (OSError, ValueError, TypeError, RecursionError):
        raise HTTPException(502, "The approved service did not complete the readback") from None


def target_key(origin, mapping):
    resource = mapping.test if isinstance(mapping, DojoMapping) else str(mapping.project)
    return digest({"origin":origin.rstrip("/"), "resource":resource})


def new_reservation(kind, mapping, target, preview, actor):
    with database() as db:
        schema(db)
        db.execute("BEGIN IMMEDIATE")
        db.execute("""UPDATE vendor_operations SET state='uncertain'
            WHERE kind=? AND target=? AND state='dispatching' AND created<=?""",
            (kind, target, int(time.time()) - 180))
        prior = db.execute("SELECT id,state,result FROM vendor_operations WHERE kind=? AND binding=?",
                           (kind, preview)).fetchone()
        if prior:
            return operation_row(*prior), False
        # One active external write per destination. Uncertain publications
        # require reconciliation before this target may accept another write.
        existing = db.execute("""SELECT 1 FROM vendor_operations WHERE kind=? AND target=?
            AND state IN ('dispatching','processing','acknowledged','uncertain') LIMIT 1""", (kind, target)).fetchone()
        if existing:
            raise HTTPException(409, "A previous operation for this target still requires readback")
        identifier = uuid4().hex
        db.execute("""INSERT INTO vendor_operations VALUES(?,?,?,?,?,?,?, 'dispatching', '{}')""",
                   (identifier, kind, target, mapping.repo, preview, actor, int(time.time())))
        return operation_row(identifier, "dispatching", "{}"), True


def schema(db):
    db.execute("""CREATE TABLE IF NOT EXISTS vendor_operations (
        id TEXT PRIMARY KEY, kind TEXT NOT NULL, target TEXT NOT NULL, repo TEXT NOT NULL,
        binding TEXT NOT NULL, actor TEXT NOT NULL, created INTEGER NOT NULL, state TEXT NOT NULL,
        result TEXT NOT NULL, UNIQUE(kind,binding))""")
    db.execute("""CREATE TABLE IF NOT EXISTS vendor_check (
        kind TEXT NOT NULL, target TEXT NOT NULL, checked INTEGER NOT NULL,
        PRIMARY KEY(kind,target))""")


def operation_row(identifier, status, raw):
    data = json.loads(raw)
    return {"id": identifier, "state": status,
            **{key: value for key, value in data.items() if key not in {"token", "poll_deadline", "previous_import"}}}


def list_operations(kind, offset, operation_id=None):
    if kind not in SERVICE_KINDS:
        raise HTTPException(404, "Unknown integration")
    repos = repo_scope.get()
    with database() as db:
        schema(db)
        rows = db.execute("""SELECT id,state,result,repo,created FROM vendor_operations
            WHERE kind=? AND (? IS NULL OR id=?) AND (? IS NULL OR repo IN (SELECT value FROM json_each(?)))
            ORDER BY created DESC,id DESC LIMIT 30 OFFSET ?""",
            (kind, operation_id, operation_id, json.dumps(repos) if repos is not None else None, json.dumps(repos), offset))
        return [dict(operation_row(identifier,state,result), repo=repo, created_at=timestamp(created))
                for identifier,state,result,repo,created in rows]


@router.get("/service.operations")
def operations(kind: str = Query(max_length=40), offset: int = Query(0, ge=0, le=1000)):
    return list_operations(kind, offset)


@router.get("/service.operations/{operation_id}")
def operation(operation_id: str, kind: str = Query(max_length=40)):
    rows = list_operations(kind, 0, operation_id)
    if not rows:
        raise HTTPException(404, "Unknown integration operation")
    return rows[0]


def timestamp(epoch):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def save(identifier, before, after, result):
    raw = encoded(result).decode()
    with database() as db:
        schema(db)
        db.execute("UPDATE vendor_operations SET state=?,result=? WHERE id=? AND state=?",
                   (after, raw, identifier, before))
        return operation_row(*db.execute("SELECT id,state,result FROM vendor_operations WHERE id=?",
                                        (identifier,)).fetchone())


def checked(kind, client, mapping):
    with database() as db:
        schema(db)
        db.execute("INSERT OR REPLACE INTO vendor_check VALUES(?,?,?)", (kind, target_key(client.origin, mapping), int(time.time())))


def record(client, resource, identifier):
    row = get_remote(client, f"/api/v2/{resource}/{identifier}/")
    if not isinstance(row, dict) or row.get("id") != identifier:
        raise HTTPException(502, "DefectDojo object identity does not match the approved mapping")
    return row


def dojo_target(client, mapping):
    org = record(client, "product_types", mapping.product_type)
    product = record(client, "products", mapping.product)
    engagement = record(client, "engagements", mapping.engagement)
    test = record(client, "tests", mapping.test)
    if (product.get("prod_type"), engagement.get("product"), test.get("engagement")) != (
            mapping.product_type, mapping.product, mapping.engagement):
        raise HTTPException(409, "DefectDojo product hierarchy has changed")
    test_type = test.get("test_type")
    if type(test_type) is not int or test_type < 1 or record(client, "test_types", test_type).get("name") not in PMD_TEST_TYPES:
        raise HTTPException(409, "The mapped test must be a PMD SARIF test")
    checked("defectdojo", client, mapping)
    return org, product, engagement, test


def findings(client, test, offset=0):
    params = urlencode({"test": test, "limit": 25, "offset": offset})
    page = get_remote(client, "/api/v2/findings/?" + params)
    if (not isinstance(page, dict) or type(page.get("count")) is not int
            or not isinstance(page.get("results"), list) or len(page["results"]) > 25
            or any(not isinstance(row, dict) or row.get("test") != test for row in page["results"])):
        raise HTTPException(502, "DefectDojo findings do not match the mapped test")
    return page


def remote_string(row, key):
    value = row.get(key)
    return value[:240] if isinstance(value, str) else None


@router.get("/connections.get")
def connection(request: Request, tool: str = Query(max_length=40)):
    publisher = request.state.username if request.state.can_review else None
    return connection_data(tool, publisher)


def connection_data(tool, publisher=None):
    if tool == "hosted-models":
        return dict(label="No destination registered", credential_present=False,
                    last_test=None, test_state="not_configured", api="Unavailable", mappings=[],
                    publishable_mappings=[])
    config, token, api = connection_state(tool)
    repos = repo_scope.get()
    visible = [row for row in config.mappings if repos is None or row.repo in repos] if config else []
    if not visible:
        return dict(label="No destination registered", credential_present=False,
                    last_test=None, test_state="not_configured", api=api, mappings=[],
                    publishable_mappings=[])
    with database() as db:
        schema(db)
        checks = dict(db.execute("SELECT target,checked FROM vendor_check WHERE kind=?", (tool,)))
    epoch = max((checks.get(target_key(config.origin, mapping), 0) for mapping in visible), default=0)
    return dict(label=config.label, credential_present=bool(token),
                last_test=timestamp(epoch) if epoch else None,
                test_state="verified_readback" if token and epoch else "configured" if token else "not_configured",
                api=api, mappings=[{"id": row.id, "repo": row.repo} for row in visible],
                publishable_mappings=[row.id for row in visible if token and publisher in row.publishers])


@router.get("/dojo.mapping")
def dojo_mapping(mapping: str | None = Query(None, pattern=SLUG)):
    _, client, m = select_mapping("defectdojo", mapping)
    org, product, engagement, test = dojo_target(client, m)
    page = findings(client, m.test)
    return {"product_type": {"id": m.product_type, "name": remote_string(org,"name")},
            "products": [{"id": m.product, "name": remote_string(product,"name"), "engagements": [
                {"id": m.engagement, "name": remote_string(engagement,"name"),
                 "status": remote_string(engagement,"status"), "tests": [
                     {"id": m.test, "title": remote_string(test,"title"), "scan_type": "PMD SARIF",
                      "last_import": remote_string(test,"updated"), "findings": page["count"]}]}]}]}


@router.get("/dojo.findings")
def dojo_findings(mapping: str | None = Query(None, pattern=SLUG), offset: int = Query(0, ge=0, le=5000)):
    _, client, m = select_mapping("defectdojo", mapping)
    dojo_target(client, m)
    return [{"id": row["id"], "title": remote_string(row,"title"), "severity": remote_string(row,"severity"),
             "active": row.get("active") is True, "verified": row.get("verified") is True,
             "mitigated": bool(row.get("mitigated")), "case": None}
            for row in findings(client, m.test, offset)["results"] if type(row.get("id")) is int]


def vendor_status(tool):
    result = connection_data(tool)
    configured = bool(result["mappings"] and result["credential_present"])
    verified = configured and result["test_state"] == "verified_readback"
    return dict(availability="available" if verified else "unknown" if configured else "not_configured",
                version=None, configured=configured, eligible=verified, last_check=result["last_test"],
                reason=None if verified else "Open the mapped scope to verify the connection" if configured
                else "No operator-approved service connection or repository mapping is available",
                allowed_actions=[])


def require_publish(request, mapping):
    require_reviewer(request)
    if request.state.username not in mapping.publishers:
        raise HTTPException(403, "The operator has not granted publication to this destination")


def check_preview(body, preview):
    if body.preview_sha256 is None:
        return False
    if not secrets.compare_digest(body.preview_sha256, preview):
        raise HTTPException(409, "The approved destination or evidence has changed")
    return True


@router.get("/dojo.reports")
def dojo_reports(mapping: str | None = Query(None, pattern=SLUG), offset: int = Query(0, ge=0, le=1000)):
    _, _, selected = select_mapping("defectdojo", mapping)
    with database() as db:
        audit_schema(db)
        rows = db.execute("""SELECT j.report_id,json_extract(r.body,'$.title'),
            json_extract(r.body,'$.commit'),json_array_length(r.body,'$.findings')
            FROM audit_jobs j JOIN reports r ON r.id=j.report_id
            WHERE j.status='review_ready' AND json_extract(r.body,'$.repo')=?
            AND json_extract(r.body,'$.audit_attempt_id')=j.id
            AND json_extract(r.body,'$.tools.pmd')='complete'
            AND (SELECT COUNT(*) FROM json_each(r.body,'$.tools'))=1
            ORDER BY j.rowid DESC LIMIT 30 OFFSET ?""", (selected.repo, offset))
        return [dict(id=report, title=title, revision=revision, observations=count)
                for report,title,revision,count in rows]


def pmd_artifact(report_id, repository):
    with database() as db:
        audit_schema(db)
        report = authorized_report(db, report_id)
        attempt = report.get("audit_attempt_id")
        if (report["repo"] != repository or report["tools"] != {"pmd":"complete"}
                or not isinstance(attempt, str) or not re.fullmatch(r"[a-f0-9]{32}", attempt)):
            raise HTTPException(422, "A complete, fresh scoped PMD report is required")
        saved = db.execute("SELECT run FROM audit_jobs WHERE id=? AND report_id=? AND status='review_ready'",
                           (attempt, report_id)).fetchone()
        if not saved:
            raise HTTPException(409, "The audit attempt has not completed")
        job = select_job(db, saved[0], attempt)
        try:
            trace = steps(db, job)
            if trace["collect"]["report_sha"] != digest(report):
                raise ValueError("Report integrity")
        except (ValueError, KeyError):
            raise HTTPException(409, "The audit evidence is inconsistent") from None
    rows = [row for row in report["findings"] if row.get("state") != "Fixed"]
    data = encoded(sarif({**report, "findings": rows}))
    if len(data) > MAX_DOCUMENT:
        raise HTTPException(422, "The scanner export exceeds the destination budget")
    return report["commit"], data


def publication_failure(identifier, error, details):
    rejected = isinstance(error, HTTPError) and error.code in {400, 401, 403, 404, 405, 413, 415, 422}
    if isinstance(error, HTTPError):
        details["upstream_status"] = error.code
    elif isinstance(error, (TimeoutError, OSError)):
        details["problem"] = "transport"
    else:
        details["problem"] = "unexpected_acknowledgement"
    return save(identifier, "dispatching", "rejected" if rejected else "uncertain", details)


def dojo_readback(client, mapping, op):
    try:
        dojo_target(client, mapping)
        receipt = record(client, "test_imports", op["test_import_id"])
        if (receipt.get("test"), receipt.get("commit_hash"), receipt.get("type")) != (
                mapping.test, op["commit"], "reimport"):
            raise ValueError("DefectDojo import history differs from acknowledgement")
        actions = receipt["test_import_finding_action_set"]
        codes = {"N":"created", "C":"closed", "R":"reactivated", "U":"untouched"}
        counts = dict.fromkeys(codes.values(), 0)
        if not isinstance(actions, list) or len(actions) > 10000:
            raise ValueError("Invalid lifecycle actions")
        for action in actions:
            counts[codes[action["action"]]] += 1
        count = findings(client, mapping.test)["count"]
    except (ValueError, AttributeError, KeyError, TypeError, HTTPException):
        # Acknowledged writes may only perform readback on retry.
        return op
    body = {k:v for k,v in op.items() if k not in {"id", "state"}}
    body.update(findings=count, action_counts=counts)
    state = "uncertain" if counts["closed"] or counts["reactivated"] else "confirmed"
    return save(op["id"], "acknowledged", state, body)


@router.post("/dojo.publish")
def publish(body: DojoExport, request: Request):
    _, client, m = select_mapping("defectdojo", body.mapping)
    require_publish(request, m)
    commit, raw = pmd_artifact(body.report, m.repo)
    dojo_target(client, m)
    fields = {"test":str(m.test), "scan_type":"SARIF", "commit_hash":commit,
              "close_old_findings":"false", "do_not_reactivate":"true", "auto_create_context":"false",
              "active":"true", "verified":"false", "background_import":"false"}
    artifact = hashlib.sha256(raw).hexdigest()
    plan = {"id":m.id, "repo":m.repo, "test":m.test, "report":body.report,
            "artifact_sha256":artifact, "close_old_findings":False}
    preview = digest({"destination":client.origin, "plan":plan, "fields":fields})
    if not check_preview(body, preview):
        return {"state":"preview", "preview_sha256":preview, **plan}
    op, send = new_reservation("defectdojo", m, target_key(client.origin, m), preview, request.state.username)
    if not send:
        return dojo_readback(client, m, op) if op["state"] == "acknowledged" else op
    boundary = "penguin-" + uuid4().hex
    parts = [f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
             for name, value in fields.items()]
    parts += [f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="pmd.sarif"\r\n'
              f'Content-Type: application/json\r\n\r\n'.encode(), raw, f'\r\n--{boundary}--\r\n'.encode()]
    try:
        reply = client.request("/api/v2/reimport-scan/", method="POST", body=b"".join(parts),
                               content_type="multipart/form-data; boundary=" + boundary)
        import_id = reply.get("test_import_id")
        if (reply.get("test_id") != m.test or reply.get("engagement_id") != m.engagement
                or type(import_id) is not int or import_id < 1 or reply.get("background_import") not in (False, None)):
            raise ValueError("DefectDojo acknowledgement scope changed")
    except (OSError, ValueError, AttributeError, TypeError, HTTPException, RecursionError) as exc:
        return publication_failure(op["id"], exc, {"test":m.test, "artifact_sha256":artifact})
    acknowledged = save(op["id"], "dispatching", "acknowledged",
                        {"test":m.test,"test_import_id":import_id,"commit":commit,"artifact_sha256":artifact})
    return dojo_readback(client, m, acknowledged)


def track_target(client, mapping):
    project = str(mapping.project)
    row = get_remote(client, "/api/v1/project/" + project)
    if not isinstance(row, dict) or (row.get("uuid"), row.get("name"), row.get("version")) != (
            project, mapping.name, mapping.version):
        raise HTTPException(409, "Dependency-Track project or version has changed")
    checked("dependency-track", client, mapping)
    return row


def components(client, project):
    rows = get_remote(client, "/api/v1/component/project/" + project + "?pageNumber=1&pageSize=100")
    if not isinstance(rows, list) or len(rows) > 100 or any(not isinstance(row, dict) for row in rows):
        raise HTTPException(502, "Dependency-Track component readback is invalid")
    return rows


@router.get("/dtrack.projects")
def track_projects(mapping: str | None = Query(None, pattern=SLUG)):
    _, client, m = select_mapping("dependency-track", mapping)
    row = track_target(client, m)
    items = components(client, str(m.project))
    metrics = row.get("metrics") or {}
    count = metrics.get("components") if isinstance(metrics, dict) else None
    return [dict(id=str(m.project), name=m.name, version=m.version, last_bom_import=row.get("lastBomImport"),
                 components=count if type(count) is int and count >= len(items) else len(items),
                 component_count_source="project_metrics" if type(count) is int and count >= len(items) else "component_first_page",
                 component_rows=[{key: remote_string(item, key) for key in ("name","version","purl")} for item in items])]


def approved_bom(mapping):
    folder = os.getenv("APPSEC_APPROVED_BOMS")
    if not folder:
        raise HTTPException(503, "No operator-approved BOM directory is configured")
    try:
        raw = trusted_file(Path(folder)/(mapping.bom_sha256 + ".cdx.json"), MAX_DOCUMENT)
        if hashlib.sha256(raw).hexdigest() != mapping.bom_sha256:
            raise ValueError("BOM digest differs")
        document = json.loads(raw)
        component = document["metadata"]["component"]
        if (component.get("name"), component.get("version")) != (mapping.name, mapping.version):
            raise ValueError("BOM project differs")
        _, rows = parse_sbom(document, mapping.bom_sha256)
        purls = [row["purl"] for row in rows]
        if not 1 <= len(purls) <= 99 or not all(purls) or len(set(purls)) != len(purls):
            raise ValueError("Expected bounded, unique, versioned BOM components")
        return raw, set(purls)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        raise HTTPException(422, "The approved BOM cannot be bound to this project version") from None


@router.post("/dtrack.sync")
def track_sync(body: Export, request: Request):
    _, client, m = select_mapping("dependency-track", body.mapping)
    require_publish(request, m)
    row = track_target(client, m)
    raw, expected = approved_bom(m)
    project = str(m.project)
    plan = dict(id=m.id, repo=m.repo, project=project, version=m.version, bom_sha256=m.bom_sha256,
                components=len(expected))
    preview = digest({"destination":client.origin, "plan":plan})
    if not check_preview(body, preview):
        return {"state":"preview", "preview_sha256":preview, **plan}
    op, send = new_reservation("dependency-track", m, target_key(client.origin, m), preview, request.state.username)
    if send:
        try:
            reply = client.request("/api/v1/bom", method="PUT",
                                   body=encoded({"project":project, "bom":base64.b64encode(raw).decode()}))
            if reply.get("projectUuid",project) != project:
                raise ValueError("Dependency-Track acknowledgement scope changed")
            token = str(UUID(reply["token"]))
            return save(op["id"], "dispatching", "processing", {"token":token,"project":project,
                         "bom_sha256":m.bom_sha256,"previous_import":row.get("lastBomImport"),
                         "poll_deadline":int(time.time())+900})
        except (OSError, ValueError, TypeError, AttributeError, KeyError, HTTPException, RecursionError) as exc:
            return publication_failure(op["id"], exc, {"project":project, "bom_sha256":m.bom_sha256})
    if op["state"] != "processing":
        return op
    with database() as db:
        result = json.loads(db.execute("SELECT result FROM vendor_operations WHERE id=?", (op["id"],)).fetchone()[0])
    if "token" not in result:
        return operation_row(op["id"], "confirmed", encoded(result).decode())
    if int(time.time()) > result.get("poll_deadline", 0):
        return save(op["id"], "processing", "uncertain", {"project":project,"bom_sha256":m.bom_sha256})
    status = get_remote(client, "/api/v1/bom/token/" + result["token"])
    if not isinstance(status, dict) or type(status.get("processing")) is not bool:
        raise HTTPException(502, "Dependency-Track token status is unavailable")
    if status["processing"]:
        return op
    actual = {item.get("purl") for item in components(client, project)}
    observed = track_target(client, m).get("lastBomImport")
    if not observed or observed == result.get("previous_import") or actual != expected:
        return op
    return save(op["id"], "processing", "confirmed", {"project":project,"bom_sha256":m.bom_sha256,
                "components":len(actual),"last_bom_import":observed})
