"""Import a completed, pinned public CodeQL pilot without promoting incomplete coverage."""
from collections import Counter
import hashlib
import json
from pathlib import Path
from urllib.parse import unquote,urlparse
from .agents import audit
from .review import read_scan,MAX_SARIF_BYTES
from .workspace_recovery import private_file
from .native_sast_tools import require

def normalize_rows(rows,snapshot,known):
    normalized=[]; excluded=0
    for row in rows:
        uri=row["file"]; parsed=urlparse(uri)
        if parsed.scheme=="file" and not parsed.netloc:
            uri=unquote(parsed.path)
        if uri.startswith(str(snapshot)+"/"):
            uri=uri[len(str(snapshot))+1:]
        if uri in known:
            normalized.append(dict(row,file=uri,tool="codeql",state="Snapshot"))
        else:
            excluded+=1
    return normalized,excluded

def diagnostics(doc):
    """Retain bounded public scanner diagnostics, not infer their cause."""
    out=[]
    for idx,run in enumerate(doc["runs"]):
        driver=run.get("tool",{}).get("driver",{})
        require(driver.get("name","").lower().startswith("codeql"),"Expected CodeQL SARIF")
        for inv in run.get("invocations",[]):
            for field in ("toolExecutionNotifications","toolConfigurationNotifications"):
                for n in inv.get(field,[]):
                    if n.get("level","warning") not in ("warning","error"):
                        continue
                    message=n.get("message",{}).get("text","")
                    require(isinstance(message,str),"Invalid diagnostic message")
                    out.append({"run":idx,"kind":field,"level":n.get("level","warning"),
                                "message":message[:2048],"truncated":len(message)>2048})
                    require(len(out)<=128,"Diagnostic count exceeds bound")
    return out

def import_pilot(folder,receipt,manifest,source,original, *, scanner_snapshot=None):
    from benchmark.codeql_public_pilot import correlate
    require(receipt["schema"]=="appsec.codeql-public-pilot.v1"
            and receipt["phase"]=="completed"
            and receipt["status"] in ("verified_codeql_artifact","codeql_coverage_incomplete")
            and receipt["commit"]==source.commit==original["commit"]==manifest["commit"]
            and receipt["automatic_decisions"]==0 and receipt["production_approved"] is False
            and receipt["external_publications"]==0,"Unexpected CodeQL pilot")
    require(manifest["scope"]=="reduced_original_digest_cohort","Unexpected source scope")
    snapshot=folder/"source"
    expected=[]
    for path in sorted({r["file"] for r in original["findings"]}):
        cite=source.lookup(path,1,1)
        # The original scanner scope is reconstructed from immutable Git objects.
        target=snapshot/path
        require(target.is_file() and not target.is_symlink() and target.resolve().is_relative_to(snapshot.resolve())
                and target.stat().st_size<=256*1024,"Invalid snapshot file")
        require(hashlib.sha256(target.read_bytes()).hexdigest()==cite["sha256"],"Snapshot differs from Git")
        expected.append({"path":path,"sha256":cite["sha256"]})
    require(manifest["files"]==expected and receipt["source_files"]==len(expected),"Source manifest differs")
    sarif=private_file(folder/"codeql.sarif",MAX_SARIF_BYTES)
    require(sarif.stat().st_nlink==1,"Independent SARIF required")
    raw=sarif.read_bytes()
    alerts,parsed=read_scan(sarif)
    require(hashlib.sha256(raw).hexdigest()==parsed["sha256"] and parsed==receipt["codeql_artifact"],
            "CodeQL SARIF receipt differs")
    require((not parsed["issues"])==(receipt["status"]=="verified_codeql_artifact"),"Coverage status differs")
    normalized,excluded=normalize_rows(alerts,scanner_snapshot or snapshot,{x["path"] for x in expected})
    require(excluded==receipt["excluded_outside_cohort"]
            and correlate(original["findings"],normalized)==receipt["comparison"],"Comparison differs")
    for row in normalized:
        # Check only location/source identity, never assert the scanner claim is true.
        require(row["line"]>0,"Missing CodeQL source line")
        cite=source.lookup(row["file"],row["line"],row["line"])
        row["source_citation_id"]=cite["id"]
    notices=diagnostics(json.loads(raw))
    return normalized,parsed,notices

def combined_report(original,rows,parsed,notices):
    report={"repo":original["repo"],"commit":original["commit"],
            "title":"Public OWASP cohort — three-analyzer review",
            "tools":dict(original["tools"],codeql="incomplete" if parsed["issues"] else "complete"),
            "findings":[dict(r) for r in original["findings"]]+[dict(r) for r in rows],
            "coverage":{"codeql":{"head":parsed}},
            "snapshot_scope":"public_owasp_digest_cohort",
            "codeql_diagnostics":notices,"review_required":True,"automatic_decisions":0,
            "production_approved":False,
            "note":"Reduced public cohort. Original scanner observations, not verified vulnerabilities. "
                   "CodeQL diagnostics and coverage limits are retained. Different rules are not automatically equivalent. "
                   "No security or ASVS verdict is inferred."}
    audit(report)
    return report

def summarize(report):
    return {"observations":len(report["findings"]),"review_groups":len(report["reviews"]),
            "observations_by_tool":dict(Counter(r["tool"] for r in report["findings"])),
            "groups_by_family":dict(Counter(r["family"] for r in report["reviews"])),
            "severity_disagreement_groups":sum(len({x["severity"] for x in g["evidence"]})>1 for g in report["reviews"]),
            "coverage":report["tools"],"codeql_diagnostic_count":len(report["codeql_diagnostics"]),
            "human_review_groups":sum(g["needs_review"] for g in report["reviews"]),
            "automatic_decisions":0,"review_required":True,"production_approved":False}
