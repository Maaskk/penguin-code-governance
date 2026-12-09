"""Local DefectDojo SARIF interoperability pilot, never a transport.

One file per SAST tool. Only authored synthetic fixture paths are permitted;
ordinary scanner reports can otherwise contain sensitive source and metadata.
"""
import hashlib
from pathlib import Path
import re

from .durable_workflow import encode,digest
from .product_receipt import binding

TOOLS=("semgrep","bandit","pmd")
PATHS={"demo.py","Example.java"}
REPO="synthetic/operational-fixture"


def require(ok):
    if not ok:
        raise ValueError("Unsupported synthetic export")


def project(report,tool):
    require(report["repo"]==REPO and tool in TOOLS)
    require(report["tools"].get(tool)=="complete")
    results=[]
    rule_ids=set()
    for row in report["findings"]:
        if row["tool"]!=tool:
            continue
        require(row["file"] in PATHS and type(row["line"]) is int and row["line"]>0)
        require(isinstance(row["rule"],str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,160}",row["rule"]))
        require(row["severity"] in ("error","warning","note"))
        rule_ids.add(row["rule"])
        results.append({"ruleId":row["rule"],"level":row["severity"],
            "message":{"text":"Scanner-reported candidate; independent human verification required."},
            "locations":[{"physicalLocation":{"artifactLocation":{"uri":row["file"]},
                         "region":{"startLine":row["line"]}}}]})
    return {"version":"2.1.0","$schema":"https://json.schemastore.org/sarif-2.1.0.json",
            "runs":[{"tool":{"driver":{"name":tool,"rules":[{"id":r,"shortDescription":{"text":r}}
                      for r in sorted(rule_ids)]}},"results":results}]}


def dry_run(report,out,*,synthetic=False):
    if not synthetic or report["repo"]!=REPO:
        return {"status":"not_authorized_for_export","files":[],"network_requests":0}
    out=Path(out);out.mkdir(mode=0o700)
    files=[]
    skipped=[]
    for tool in TOOLS:
        if report["tools"].get(tool)!="complete":
            skipped.append({"tool":tool,"reason":"incomplete_scanner"})
            continue
        doc=project(report,tool)
        raw=encode(doc)
        if not doc["runs"][0]["results"]:
            skipped.append({"tool":tool,"reason":"no_observations"})
            continue
        name=tool+".sarif"
        with (out/name).open("xb") as f:
            f.write(raw)
        files.append({"file":name,"sha256":hashlib.sha256(raw).hexdigest(),"tool":tool,
                      "expected_test_type":tool+" (SARIF)","observations":len(doc["runs"][0]["results"])})
    result={"schema":"appsec.dojo-product-dry-run.v1","status":"local_export_plan_only",
            "report_binding":binding(report),"commit":report["commit"],"files":files,"skipped":skipped,
            "fields":{"scan_type":"SARIF","verified":"false","active":"true","minimum_severity":"Info",
                      "close_old_findings":"false","auto_create_context":"false","do_not_reactivate":"true"},
            "destination":"not_selected","network_requests":0,"review_required":True,
            "limitations":["synthetic_only","sast_only_no_package_projection","no_secret_export",
                "parser_compatibility_not_live_validated","no_remote_scope_or_transport"]}
    (out/"plan.json").write_bytes(encode(result)+b"\n")
    return result
