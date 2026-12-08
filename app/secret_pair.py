"""Compare explicitly selected tracked files without retaining secret material.

The selected paths must exist in both immutable revisions. Limited coverage is
always incomplete in the existing report schema; no New/Existing claim.
"""
import argparse
import json
import os
from pathlib import Path
import tempfile
import zipfile
from .gitleaks_scan import run_scan
from .secret_restrictions import validate_secret_sarif
from .review import compare,write_report
from .verify_bundle import verify

IMAGE="ghcr.io/gitleaks/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"


def selected_pair(checkout,base,head,paths,output,repository,*,synthetic=False):
    output=Path(output)
    if output.exists() or output.is_symlink():
        raise ValueError("New output required")
    output.mkdir(mode=0o700)
    evidence=output/"evidence"
    evidence.mkdir(mode=0o700)
    summaries={}
    for side,commit in (("base",base),("head",head)):
        with tempfile.TemporaryDirectory(prefix="penguin-secret-pair-") as tmp:
            result=run_scan(checkout,commit,paths,IMAGE,Path(tmp)/"scan",synthetic=synthetic)
            summaries[side]=result
            if result["status"]!="selected_scope_scanned":
                continue
            doc=json.loads((Path(tmp)/"scan/gitleaks.sarif").read_bytes())
            doc["runs"][0]["invocations"][0]["toolExecutionNotifications"]=[
                {"level":"warning","message":{"text":"Selected tracked files only; repository-wide coverage not established."}}]
            validate_secret_sarif(doc)
            path=evidence/(side+"-gitleaks.sarif")
            path.write_text(json.dumps(doc,sort_keys=True,separators=(",",":")))
            path.with_suffix(".exitcode").write_text("0\n")
    coverage={}
    tools,findings=compare(evidence,["gitleaks"],coverage)
    report={"repo":repository,"commit":head,"title":"Restricted selected-file secret review",
            "tools":tools,"findings":findings,"coverage":coverage}
    write_report(report,output)
    with zipfile.ZipFile(output/"bundle.zip","w",zipfile.ZIP_DEFLATED) as archive:
        archive.write(output/"report.json","report.json")
        for path in sorted(evidence.iterdir()):
            archive.write(path,"evidence/"+path.name)
        verification=verify(archive,report)
    summary={"schema":"appsec.secret-pair.v1","base":base,"head":head,"selected_files":len(paths),
             "sides":summaries,"bundle_verification":verification,"observations":len(findings),"coverage":coverage,"review_required":True,
             "status":"selected_scope_scanned" if all(s["status"]=="selected_scope_scanned" for s in summaries.values()) else "incomplete",
             "limitations":["same_explicit_paths_both_revisions","no_history","not_repository_wide",
                 "no_secret_value_or_validity_claim","no_automatic_closure","no_automatic_pr_publication"]}
    (output/"summary.json").write_text(json.dumps(summary,indent=2)+"\n")
    return summary


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--checkout",required=True,type=Path)
    p.add_argument("--base",required=True)
    p.add_argument("--head",required=True)
    p.add_argument("--repo",required=True)
    p.add_argument("--path",action="append",required=True)
    p.add_argument("--output",required=True,type=Path)
    a=p.parse_args()
    if os.getenv("APPSEC_SECRET_LOCAL_SCAN_CONSENT")!="yes":
        raise ValueError("Local secret scan consent required")
    os.umask(0o077)
    r=selected_pair(a.checkout,a.base,a.head,a.path,a.output,a.repo)
    print(json.dumps(r,indent=2))
    return 0 if r["status"]=="selected_scope_scanned" else 2


if __name__=="__main__":
    raise SystemExit(main())
