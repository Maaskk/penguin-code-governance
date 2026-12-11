"""Disposable local backend for frontend development, browser tests and screenshots.

Runs the unmodified RC FastAPI application against a fresh temporary SQLite
database seeded only with public or synthetic fixtures:

* the archived public OWASP Benchmark report in docs/research/r0 (no checkout,
  so source is truthfully unavailable),
* a synthetic ``example/payments-service`` Git repository created on the fly,
  with semgrep/pmd/bandit SARIF written here, an older revision and a separate
  restricted gitleaks report,
* the synthetic catalog and SBOM fixtures already used by the unit tests.

The built bundle in deploy/frontend-dist is served at /workspace/app/ from this
process only. The RC server is not modified. Never point this at a production
database, real reports, real credentials or a hosted model.

    python frontend/scripts/dev_backend.py [--port 8765] [--state DIR]

Credentials for the disposable accounts are written to <state>/credentials.json
(mode 0600). Set DEV_WORKSPACE_PASSWORD to choose the shared test password.
"""
import argparse
import base64
import json
import os
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DIST = ROOT / "deploy" / "frontend-dist"
REPO = "example/payments-service"
ACCOUNTS = (
    ("dev-reviewer", "reviewer", None),
    ("dev-lead", "reviewer", None),
    ("dev-publisher", "reviewer", None),
    ("dev-viewer", "viewer", None),
    ("dev-scoped", "viewer", [REPO]),
    ("dev-empty", "viewer", []),
)

FILES_BASE = {
    "README.md": "# Payments service (synthetic fixture)\n\nNot a real service.\n",
    "src/main/java/com/example/payments/LedgerExport.java": """package com.example.payments;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

public final class LedgerExport {
    private LedgerExport() {}

    /** Fingerprint used to detect duplicate export files. */
    public static byte[] exportFingerprint(byte[] contents) throws NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("MD5");
        return digest.digest(contents);
    }
}
""",
    "app/admin.py": '''"""Administrative helpers for the payments service."""


def require_admin(user):
    assert user.is_admin, "admin required"
    return True
''',
}
FILES_HEAD = {
    **FILES_BASE,
    "src/main/java/com/example/payments/InvoiceQuery.java": """package com.example.payments;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public final class InvoiceQuery {
    private final Connection connection;

    public InvoiceQuery(Connection connection) {
        this.connection = connection;
    }

    public ResultSet byCustomer(String customerId) throws SQLException {
        Statement statement = connection.createStatement();
        String sql = "SELECT id, total FROM invoices WHERE customer = '" + customerId + "'";
        return statement.executeQuery(sql);
    }
}
""",
    "config/application.properties": "payments.api.endpoint=https://payments.example.invalid\n"
                                     "payments.api.key=EXAMPLE_ONLY_NOT_A_REAL_KEY_0000\n",
}


def sarif(tool, results, rules=(), ok=True):
    run = {"tool": {"driver": {"name": tool, "rules": list(rules)}}, "results": results}
    if not ok:
        run["invocations"] = [{"executionSuccessful": False}]
    return {"version": "2.1.0", "runs": [run]}


def result(rule, level, text, path, line):
    return {"ruleId": rule, "level": level, "message": {"text": text},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": path}, "region": {"startLine": line}}}]}


def rule(ident, *tags):
    return {"id": ident, "properties": {"tags": list(tags)}}


LEDGER = "src/main/java/com/example/payments/LedgerExport.java"
INVOICE = "src/main/java/com/example/payments/InvoiceQuery.java"
SEMGREP_RULES = (rule("weak-java-digest", "CWE-328"), rule("formatted-sql-string", "CWE-89"),
                 rule("review-python-assert", "CWE-703"))
MD5_SEMGREP = result("weak-java-digest", "warning", "MD5 digest selected; confirm it is not used for a security property.", LEDGER, 11)
MD5_PMD = result("WeakDigestLiteral", "warning", "Weak message digest algorithm literal 'MD5'.", LEDGER, 11)
SQL_SEMGREP = result("formatted-sql-string", "error",
                     "SQL statement built by string concatenation reaches Statement.executeQuery.", INVOICE, 18)
ASSERT_SEMGREP = result("review-python-assert", "note", "assert used for an authorization check; removed under -O.", "app/admin.py", 5)
ASSERT_BANDIT = result("B101", "warning", "Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.", "app/admin.py", 5)


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], text=True,
                                   env={**os.environ, "GIT_AUTHOR_NAME": "Fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
                                        "GIT_COMMITTER_NAME": "Fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
                                        "GIT_AUTHOR_DATE": "2026-12-01T10:00:00Z", "GIT_COMMITTER_DATE": "2026-12-01T10:00:00Z"}).strip()


def commit(root, files, message):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", message)
    return git(root, "rev-parse", "HEAD")


def write_scan(folder, tool, base, head):
    folder.mkdir(parents=True, exist_ok=True)
    for side, doc in (("base", base), ("head", head)):
        path = folder / f"{side}-{tool}.sarif"
        path.write_text(json.dumps(doc), encoding="utf-8")
        path.with_suffix(".exitcode").write_text("0")


def seed(state):
    """Create the database, checkout and catalog. Imports happen after env setup."""
    import store
    from accounts import provision
    from review import compare
    from vulnerability_catalog import build
    from test_vulnerability_catalog import fixture_inputs
    from test_dependency_inventory import fixture_payloads
    from dependency_inventory import project
    from app.gitleaks_scan import normalize
    from app.secret_restrictions import validate_secret_sarif

    build(Path(os.environ["PENGUIN_CATALOG_DB"]), fixture_inputs(), "2026-01-01")

    checkout = state / "checkouts" / "payments-service"
    checkout.mkdir(parents=True)
    git(checkout, "init", "-q", "-b", "main")
    base_commit = commit(checkout, FILES_BASE, "Initial synthetic payments service")
    head_commit = commit(checkout, FILES_HEAD, "Add invoice lookup and API configuration")

    keys = {}
    # 1. Archived public report: no checkout is configured, so source reads return 503.
    r0 = ROOT / "docs/research/r0"
    original = json.loads((r0 / "report.json").read_text(encoding="utf-8"))
    coverage = {}
    tools, findings = compare(r0, ["semgrep", "pmd"], coverage)
    keys["public"] = store.publish(dict(repo=original["repo"], commit=original["commit"], tools=tools,
                                        title="Public development scan with intentionally absent base",
                                        findings=findings, coverage=coverage), 4090)

    # 2. Older revision of the synthetic repository (all observations pre-existing).
    scan = state / "scans" / "older"
    write_scan(scan, "semgrep", sarif("semgrep", [MD5_SEMGREP], SEMGREP_RULES), sarif("semgrep", [MD5_SEMGREP], SEMGREP_RULES))
    coverage = {}
    tools, findings = compare(scan, ["semgrep"], coverage)
    keys["older"] = store.publish(dict(repo=REPO, commit=base_commit, title="Nightly scan", tools=tools,
                                       findings=findings, coverage=coverage), 4101)

    # 3. Head revision: three scanners, bandit execution unconfirmed (partial coverage), SBOM.
    scan = state / "scans" / "head"
    write_scan(scan, "semgrep", sarif("semgrep", [MD5_SEMGREP], SEMGREP_RULES),
               sarif("semgrep", [MD5_SEMGREP, SQL_SEMGREP, ASSERT_SEMGREP], SEMGREP_RULES))
    write_scan(scan, "pmd", sarif("pmd", [MD5_PMD]), sarif("pmd", [MD5_PMD]))
    write_scan(scan, "bandit", sarif("bandit", []), sarif("bandit", [ASSERT_BANDIT], ok=False))
    coverage = {}
    tools, findings = compare(scan, ["semgrep", "pmd", "bandit"], coverage)
    head = dict(repo=REPO, commit=head_commit, title="Pull request #42 scan", tools=tools, findings=findings,
                coverage=coverage, dependency_inventory=project(fixture_payloads()))
    keys["head"] = store.publish(head, 4182, dict(id=4182, repo=REPO, commit=head_commit, conclusion="failure"))

    # 4. Separate restricted secret report for the same revision.
    scan = state / "scans" / "secret"
    path = "config/application.properties"
    manifest = {path: {"lines": 2}}
    def limited(rows):
        data = normalize(rows, manifest, 42 if rows else 0)
        data["runs"][0]["invocations"][0]["toolExecutionNotifications"] = [
            {"level": "warning", "message": {"text": "Selected tracked files only; repository-wide coverage not established."}}]
        return validate_secret_sarif(data)
    write_scan(scan, "gitleaks", limited([]), limited([{"File": path, "StartLine": 2, "EndLine": 2}]))
    coverage = {}
    tools, findings = compare(scan, ["gitleaks"], coverage)
    keys["secret"] = store.publish(dict(repo=REPO, commit=head_commit, title="Restricted secret pair", tools=tools,
                                        findings=findings, coverage=coverage), 4183)

    password = os.environ.get("DEV_WORKSPACE_PASSWORD") or secrets.token_urlsafe(18)
    for name, role, repos in ACCOUNTS:
        provision(name, role, password, repos)
    os.environ["REVIEW_SOURCE_CHECKOUTS"] = json.dumps({REPO: str(checkout)})
    return keys, password, head_commit


def mount_bundle(app):
    from fastapi import HTTPException
    from fastapi.responses import FileResponse, RedirectResponse

    @app.get("/workspace/app", include_in_schema=False)
    def bundle_root():
        return RedirectResponse("/workspace/app/")

    @app.get("/workspace/app/{path:path}", include_in_schema=False)
    def bundle(path: str):
        if not (DIST / "index.html").exists():
            raise HTTPException(503, "Frontend bundle not built. Run pnpm --dir frontend run build.")
        target = (DIST / path).resolve()
        if path and target.is_file() and DIST.resolve() in target.parents:
            return FileResponse(target)
        return FileResponse(DIST / "index.html")


class Client:
    def __init__(self, base, password):
        self.base, self.password = base, password

    def call(self, method, path, user, body=None, headers=None):
        token = base64.b64encode(f"{user}:{self.password}".encode()).decode()
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, method=method, headers={
            "Authorization": "Basic " + token, "Content-Type": "application/json", **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=30) as reply:
                return json.load(reply)
        except urllib.error.HTTPError as error:
            raise RuntimeError(f"{method} {path} -> {error.code} {error.read()[:300]!r}") from None


def activity(client, keys, commit):
    """Human review history and publisher receipts through the real HTTP API."""
    head = keys["head"]
    ws = client.call("GET", f"/api/workspace/{head}", "dev-reviewer")
    by_file = {}
    for item in ws["investigations"]:
        by_file.setdefault(item.get("file"), []).append(item)
    sql = next(i for i in ws["investigations"] if i.get("file") == INVOICE)
    md5 = next(i for i in ws["investigations"] if i.get("file") == LEDGER)
    base = f"/api/workspace/{head}"
    client.call("POST", f"{base}/{sql['id']}/assignment", "dev-lead", dict(owner="dev-reviewer", expected_version=0))
    client.call("POST", f"{base}/{sql['id']}/status", "dev-reviewer", dict(status="investigating", expected_version=1))
    client.call("POST", f"{base}/{sql['id']}/notes", "dev-reviewer", dict(kind="comment", expected_version=2,
                text="customerId comes from the request path in InvoiceController; confirming whether a validator runs first."))
    client.call("POST", f"{base}/{md5['id']}/notes", "dev-lead", dict(kind="evidence_request", expected_version=0,
                text="Please confirm where exportFingerprint values are stored and whether they protect integrity."))
    client.call("POST", f"/api/workspace/{head}/reports", "dev-reviewer", dict(
        title="Invoice export endpoint lacks rate limiting", proposed_severity="warning",
        description="Manual review: the export endpoint can be called repeatedly without throttling. No scanner reported this."),
        {"Idempotency-Key": "5b0f1c7e-1d2a-4c8e-9a51-6b9a0b5d7e11"})
    older = client.call("GET", f"/api/workspace/{keys['older']}", "dev-reviewer")["investigations"][0]
    client.call("POST", f"/api/runs/{keys['older']}/findings/{older['id']}/decision", "dev-lead", dict(
        status="deferred", priority="note", expected_version=0,
        reason="Fingerprint only deduplicates exports; revisit when the integrity design is documented."))
    for attempt, status, conclusion in ((1, "completed", "failure"), (2, "in_progress", None)):
        client.call("POST", f"/api/workspace/{head}/pipelines", "dev-publisher", dict(
            schema_version=1, id=4182, attempt=attempt, commit=commit, repo=REPO, status=status,
            conclusion=conclusion, expected_version=0))


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--port", type=int, default=int(os.environ.get("DEV_BACKEND_PORT", "8765")))
    parser.add_argument("--state", type=Path, help="Empty directory for the disposable state (default: new temp dir)")
    args = parser.parse_args()
    state = args.state or Path(tempfile.mkdtemp(prefix="workspace-dev-"))
    state.mkdir(parents=True, exist_ok=True)
    if (state / "workspace.db").exists():
        sys.exit("State directory already contains a database; choose an empty directory.")
    os.environ.update(AUDIT_DB=str(state / "workspace.db"), PENGUIN_AUTH="accounts",
                      PENGUIN_CATALOG_DB=str(state / "catalog.sqlite"), REVIEW_ENGINE_PUBLISHERS="dev-publisher")
    for env in ("MODEL_ENDPOINT", "GROQ_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "DASHSCOPE_API_KEY"):
        os.environ.pop(env, None)
    sys.path[:0] = [str(ROOT / "app"), str(ROOT / "deploy"), str(ROOT / "tests"), str(ROOT)]

    keys, password, commit = seed(state)
    import uvicorn
    from server import app
    import audit_worker
    mount_bundle(app)

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=args.port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(0.05)
    client = Client(f"http://127.0.0.1:{args.port}", password)
    activity(client, keys, commit)
    jobs = f"/api/workspace/{keys['head']}/audit-jobs"
    client.call("POST", jobs, "dev-reviewer", dict(profile="admitted_evidence", inference="offline"))
    audit_worker.drain(state / "worker", once=True)
    client.call("POST", f"/api/workspace/{keys['public']}/audit-jobs", "dev-reviewer",
                dict(profile="admitted_evidence", inference="offline"))

    creds = state / "credentials.json"
    creds.write_text(json.dumps({"password": password, "accounts": [a[0] for a in ACCOUNTS],
                                 "runs": keys, "base": f"http://127.0.0.1:{args.port}"}, indent=2))
    creds.chmod(0o600)
    print(f"Disposable workspace backend on http://127.0.0.1:{args.port}/workspace/app/", flush=True)
    print(f"State and credentials: {state}", flush=True)
    try:
        thread.join()
    except KeyboardInterrupt:
        server.should_exit = True


if __name__ == "__main__":
    main()
