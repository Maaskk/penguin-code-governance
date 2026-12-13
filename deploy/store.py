import contextlib
from contextvars import ContextVar
import hashlib
import json
import os
import re
import sqlite3
import sys
from pathlib import Path
from agents import audit
from vulnerability_metadata import validate
from dependency_inventory import validate_inventory
from secret_restrictions import validate_secret_row

DB = Path(os.environ.get("AUDIT_DB", "/state/audit.db"))
repo_scope = ContextVar("repo_scope", default=None)


def scope_clause():
    allowed = repo_scope.get()
    if allowed is None:
        return "json_type(body, '$.personal_audit') IS NULL", ()
    return "json_extract(body,'$.repo') IN (SELECT value FROM json_each(?))", (json.dumps(allowed),)


@contextlib.contextmanager
def database():
    conn = sqlite3.connect(DB, timeout=10)
    try:
        with conn:
            conn.execute("CREATE TABLE IF NOT EXISTS reports (id TEXT PRIMARY KEY, body TEXT NOT NULL, published INTEGER NOT NULL)")
            conn.execute("CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, run TEXT, finding TEXT, kind TEXT, body TEXT)")
            conn.execute("CREATE TABLE IF NOT EXISTS users (name TEXT PRIMARY KEY, role TEXT NOT NULL, salt BLOB NOT NULL, digest BLOB NOT NULL)")
            conn.execute("CREATE TABLE IF NOT EXISTS scopes (name TEXT PRIMARY KEY, repos TEXT NOT NULL)")
            conn.execute("CREATE INDEX IF NOT EXISTS case_history ON events(run,finding,seq)")
            yield conn
    finally:
        conn.close()


def publish(data, sequence=0, pipeline=None, *, db=None, public_snapshot=False, attempt=None, personal_audit=None):
    # A trusted local importer may supply its own transaction to admit a pair atomically.
    fields = ("title","repo","commit")
    if any(not isinstance(data.get(k),str) or len(data[k]) > 256 for k in fields):
        raise ValueError("Invalid report identity")
    tools=data["tools"]
    if not isinstance(tools,dict) or len(tools)>16 or any(v not in ("complete","incomplete") for v in tools.values()):
        raise ValueError("Invalid scanner status")
    if "gitleaks" in tools and (tools != {"gitleaks":"incomplete"} or "coverage" not in data or "dependency_inventory" in data):
        raise ValueError("Restricted secret report must remain separate and incomplete")
    if public_snapshot:
        if (data.get("snapshot_scope")!="public_owasp_digest_cohort" or data["repo"]!="OWASP-Benchmark/BenchmarkJava"
                or data["commit"]!="cf1a3e951c25e07dee587d5d6f5474f22f81928c"
                or set(tools)!={"semgrep","pmd","codeql"} or pipeline is not None or sequence!=0
                or "dependency_inventory" in data or "coverage" not in data):
            raise ValueError("Only the trusted local public snapshot is admitted")
        notices=data.get("codeql_diagnostics")
        if not isinstance(notices,list) or len(notices)>128 or any(
                not isinstance(n,dict) or set(n)!={"run","kind","level","message","truncated"}
                or type(n["run"]) is not int or n["run"]<0 or n["kind"] not in ("toolExecutionNotifications","toolConfigurationNotifications")
                or n["level"] not in ("warning","error") or not isinstance(n["message"],str) or len(n["message"])>2048
                or type(n["truncated"]) is not bool for n in notices):
            raise ValueError("Invalid public scanner diagnostics")
    elif "snapshot_scope" in data:
        raise ValueError("Public snapshot requires explicit local admission")
    rows=data["findings"]
    if not isinstance(rows,list) or len(rows)>10000:
        raise ValueError("Invalid findings")
    for row in rows:
        if public_snapshot and (row.get("state")!="Snapshot" or (row.get("tool")=="codeql" and
                not re.fullmatch(r"[a-f0-9]{64}",str(row.get("source_citation_id",""))))):
            raise ValueError("Snapshot evidence binding required")
        if row.get("tool")=="gitleaks":
            if "coverage" not in data or tools["gitleaks"]!="incomplete":
                raise ValueError("Restricted secret scan requires limited coverage")
            validate_secret_row(row)
        if "vulnerability_metadata" in row:
            validate(row["vulnerability_metadata"])
        if not isinstance(row["line"],int) or row["line"] < 0 or row["tool"] not in tools:
            raise ValueError("Invalid evidence")
        for k in ("tool","rule","file","message","severity","state"):
            if not isinstance(row[k],str) or len(row[k])>8192:
                raise ValueError("Invalid evidence text")
    if "coverage" in data:
        coverage = data["coverage"]
        if not isinstance(coverage, dict) or set(coverage) != set(tools):
            raise ValueError("Invalid coverage tools")
        for tool, sides in coverage.items():
            if not isinstance(sides, dict) or set(sides) != ({"head"} if public_snapshot else {"base", "head"}):
                raise ValueError("Invalid comparison sides")
            partial = False
            for receipt in sides.values():
                if not isinstance(receipt, dict) or set(receipt) != {"sha256", "issues", "results_read"}:
                    raise ValueError("Invalid scanner receipt")
                digest, issues, count = receipt["sha256"], receipt["issues"], receipt["results_read"]
                if not isinstance(issues, list) or len(issues) > 32 or any(not isinstance(x, str) or not re.fullmatch(r"[a-z_]{1,48}", x) for x in issues):
                    raise ValueError("Invalid coverage diagnostics")
                if digest is None:
                    if not issues or count != 0:
                        raise ValueError("Missing artifact identity")
                elif not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
                    raise ValueError("Invalid artifact identity")
                if type(count) is not int or count < 0:
                    raise ValueError("Invalid result count")
                partial |= bool(issues)
            if tools[tool] != ("incomplete" if partial else "complete"):
                raise ValueError("Conflicting scanner receipt")
        seen_refs = set()
        for row in rows:
            pos = row.get("location_index")
            if "location_index" not in row or (pos is not None and (type(pos) is not int or pos < 0)):
                raise ValueError("Invalid observation location")
            digest = coverage[row["tool"]]["head"]["sha256"]
            reference = row.get("source_ref")
            if not digest or not isinstance(reference, str) or not re.fullmatch(digest + r"#/runs/[0-9]+/results/[0-9]+", reference):
                raise ValueError("Observation is not bound to head artifact")
            identity = (row["tool"],reference,pos)
            if identity in seen_refs:
                raise ValueError("Repeated raw observation")
            seen_refs.add(identity)
    body={k:data[k] for k in (*fields,"tools","findings")}
    if public_snapshot:
        body.update(snapshot_scope=data["snapshot_scope"],codeql_diagnostics=notices,review_required=True,
                    automatic_decisions=0,production_approved=False,
                    note="Reduced public OWASP snapshot; no base comparison. Scanner claims require review; incomplete coverage is preserved.")
        if "codeql_execution" in data:
            execution = data["codeql_execution"]
            if (not isinstance(execution, dict) or set(execution) != {"run", "workflow_commit", "version"}
                    or not re.fullmatch(r"[1-9][0-9]{0,19}", str(execution["run"]))
                    or not re.fullmatch(r"[a-f0-9]{40}", str(execution["workflow_commit"]))
                    or execution["version"] != "2.27.6"
                    or coverage["codeql"]["head"]["sha256"] is None):
                raise ValueError("Invalid hosted CodeQL execution")
            body["codeql_execution"] = execution
    if personal_audit is not None:
        body["personal_audit"] = personal_audit
    report=audit(body)
    if personal_audit is not None:
        report.pop("trace", None)
    if "coverage" in data:
        report["coverage"] = coverage
    if "dependency_inventory" in data:
        if "coverage" not in data:
            raise ValueError("Dependency inventory requires scan coverage")
        report["dependency_inventory"] = validate_inventory(data["dependency_inventory"])
    if attempt is not None:
        if not isinstance(attempt, str) or not re.fullmatch(r"[a-f0-9]{32}", attempt):
            raise ValueError("Invalid audit attempt")
        report["audit_attempt_id"] = attempt
    key=hashlib.sha256(json.dumps(report, sort_keys=True).encode()).hexdigest()[:24]
    with (database() if db is None else contextlib.nullcontext(db)) as db:
        if pipeline is not None:
            if (type(sequence) != int or sequence <= 0 or pipeline.get("id") != sequence
                    or pipeline.get("repo") != report["repo"] or pipeline.get("commit") != report["commit"]
                    or pipeline.get("conclusion") not in {"success","failure","cancelled","skipped","timed_out","neutral","action_required","stale"}
                    or not re.fullmatch(r"[\w.-]+/[\w.-]+", report["repo"])):
                raise ValueError("Invalid pipeline receipt")
            db.execute("CREATE TABLE IF NOT EXISTS pipelines (run TEXT, external_id INTEGER, conclusion TEXT, PRIMARY KEY(run,external_id))")
            db.execute("INSERT OR REPLACE INTO pipelines VALUES(?,?,?)", (key, sequence, pipeline["conclusion"]))
        db.execute("INSERT INTO reports VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET published=max(published,excluded.published)",
                   (key,json.dumps(report),sequence))
    return key


def secret_paths(report,db=None):
    """Restrict known candidate files across all authorized reports of this exact revision."""
    if db is None:
        with database() as connection:
            return secret_paths(report,connection)
    clause, params = scope_clause()
    rows=db.execute("SELECT body FROM reports WHERE "+clause+
        " AND json_extract(body,'$.repo')=? AND json_extract(body,'$.commit')=?"
        " AND json_extract(body,'$.tools.gitleaks') IS NOT NULL",
        (*params,report["repo"],report["commit"]))
    return {row["file"] for raw, in rows for row in json.loads(raw)["findings"] if row["tool"]=="gitleaks"}


def read(key=None):
    with database() as db:
        clause, params = scope_clause()
        sql = "SELECT id,body FROM reports WHERE " + clause
        if key is not None:
            sql += " AND id=?"
            params += (key,)
        row = db.execute(sql + " ORDER BY published DESC,rowid DESC LIMIT 1", params).fetchone()
        if not row:
            raise KeyError("Unknown scan")
        key, raw=row
        report=json.loads(raw)
        by_id={r["id"]:r for r in report["reviews"]}
        for finding,kind,body in db.execute("SELECT finding,kind,body FROM events WHERE run=? ORDER BY seq",(key,)):
            if finding in by_id:
                if kind in {"decision", "advice"}:
                    by_id[finding][kind] = json.loads(body)
                if kind != "advice":
                    group = by_id[finding]
                    group["version"] = group.get("version", 0) + 1
        for review in by_id.values():
            review["adjudicated_severity"] = review.get("decision", {}).get("priority")
        report["run_id"]=key
        return report


if __name__ == "__main__":
    raw=sys.stdin.buffer.read(8_000_001)
    if len(raw)>8_000_000:
        raise ValueError("Report too large")
    envelope=json.loads(raw)
    print(publish(envelope["report"],int(envelope.get("sequence",0)),envelope.get("pipeline")))
