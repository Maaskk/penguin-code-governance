"""Versioned inventory of role tools; availability is not execution evidence."""
TOOLS=(
    ("A1","scan.semgrep","existing_pr_pipeline","app/scan.sh"),
    ("A1","scan.bandit","existing_pr_pipeline","app/scan.sh"),
    ("A1","scan.trivy","existing_pr_pipeline",".github/workflows/scan.yml"),
    ("A1","scan.pmd","synthetic_live_validated","app/java_pipeline.py"),
    ("A1","scan.gitleaks","restricted_pair_live_validated","app/secret_pair.py"),
    ("A2","normalize.sarif","implemented","app/review.py"),
    ("A2","normalize.trivy_json","synthetic_live_validated","app/dependency_inventory.py"),
    ("A2","correlate.observations","implemented","app/agents.py"),
    ("A2","verify.git_source","implemented","app/source_evidence.py"),
    ("A2","memory.revision_scope","implemented","app/evidence_memory.py"),
    ("A3","catalog.cwe","snapshot_validated","app/vulnerability_catalog.py"),
    ("A3","catalog.cve","targeted_lookup_validated","app/vulnerability_catalog.py"),
    ("A3","catalog.cve_mirror","snapshot_validated","app/cve_mirror.py"),
    ("A3","catalog.osv","targeted_lookup_validated","app/vulnerability_catalog.py"),
    ("A3","catalog.kev","snapshot_validated","app/vulnerability_catalog.py"),
    ("A3","catalog.epss","bulk_snapshot_validated","app/vulnerability_catalog.py"),
    ("A3","catalog.nvd","bulk_snapshot_validated","app/bulk_intelligence.py"),
    ("A3","catalog.capec","bulk_snapshot_validated","app/bulk_intelligence.py"),
    ("A3","catalog.certfr","implemented_pending_import","app/certfr.py"),
    ("A3","trace.collection_sql","benchmark_validated","app/sql_read_flow.py"),
    ("A3","inspect.sql_argument","benchmark_validated","app/sql_argument_shape.py"),
    ("A3","verify.digest_purpose","benchmark_validated","app/digest_purpose.py"),
    ("A4","catalog.asvs","snapshot_validated","app/vulnerability_catalog.py"),
    ("A4","report.markdown_sarif","implemented","app/agents.py"),
    ("A4","review.human_decision","implemented","deploy/workspace.py"),
    ("A4","export.defectdojo","offline_validated","app/defectdojo_adapter.py"),
)
def inventory():
    return {"schema":"appsec.role-tool-inventory.v1","tools":[
        {"role":role,"id":ident,"status":state,"implementation":path}
        for role,ident,state,path in TOOLS],
        "dispatch":"not_unified_yet","model_required":False}
