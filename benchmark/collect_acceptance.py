"""Read-only compact handoff of completed acceptance artifacts.

No scanning, inference, external publication or database writes. Does not
certify the source artifacts or the truth of trusted local reports.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from app.delegation_receipt_schema import verify_delegation,REPO,PIN,canonical

def require(ok):
    if not ok:
        raise ValueError("Invalid acceptance artifact")

def load(path,max_bytes=16*1024*1024):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size<=max_bytes)
    return json.loads(path.read_bytes())

def collect(folder):
    summary=load(folder/"summary.json")
    require(summary["schema"]=="appsec.acceptance.v1" and summary["benchmark_commit"]==PIN)
    steps=summary["steps"]
    counts=Counter(s["status"] for s in steps)
    require(len({s["step"] for s in steps})==len(steps))
    require(set(counts)<={"passed","failed","blocked","not_requested"} and summary["counts"]=={k:counts[k] for k in ("passed","failed","blocked","not_requested")})
    require(summary["status"]=="offline_checks_passed" and not counts["failed"] and not counts["blocked"])
    modules=[s for s in steps if "tests_run" in s]
    require(summary["python_tests_run"]==sum(s["tests_run"] for s in modules) and
            summary["python_tests_skipped"]==sum(s["skipped_tests"] for s in modules))
    require(all(s["status"]=="passed" and s["exit_code"]==0 for s in modules))
    passed={s["step"] for s in steps if s["status"]=="passed"}
    require({"delegate_coverage_gap_receipt","delegate_argument_shape_receipt","adaptive_feedback",
             "adaptive_feedback_resume","disjoint_sql","defectdojo_dry_run"}<=passed)
    receipts={}
    for goal in ("coverage_gap","argument_shape"):
        e=load(folder/f"delegate_{goal}-receipt.json",131072)
        p=verify_delegation(e,repository=REPO,commit=PIN)
        require(p["goal"]==goal and p["mode"]=="local_policy")
        receipts[goal]={"sha256":e["sha256"],"tool":p["tool"],"subject":p["subject"],
                         "result":p["result"],"review_required":True}
    a=load(folder/"adaptive.json")
    final=a["state"]["outputs"]["A4_final"]
    require(a["state"]["status"]=="review_ready" and a["commit"]==PIN and final["review_required"] is True and final["status"]=="insufficient_evidence")
    require(final["tool_executions"]==2 and len(set(final["tools"]))==2)
    scan=load(folder/"disjoint-sql"/"summary.json")
    require(scan["schema"]=="appsec.sqli-disjoint.v1" and scan["contract"]["commit"]==PIN and scan["files"]==40)
    require(scan["contract"]["excluded_development_files"]==100 and scan["model_requests"]==0)
    if summary["fresh_scanner_requested"]:
        require(scan["scanner_status"]=="scored" and scan["fresh_scanner_runs"]==1)
        for score in scan["scores"].values():
            tp,tn,fp,fn=(score[k] for k in ("tp","tn","fp","fn"))
            require(all(type(n) is int and n>=0 for n in (tp,tn,fp,fn)) and tp+fn==tn+fp==20)
            require(score["flagged_files"]==tp+fp)
    else:
        require(scan["scanner_status"]=="not_requested" and scan["fresh_scanner_runs"]==0)
    payload={"schema":"appsec.acceptance-handoff.v1","engine_commit":summary["engine_commit"],
             "benchmark_commit":PIN,"python_tests":summary["python_tests_run"],"test_modules":len(modules),
             "skipped_tests":summary["python_tests_skipped"],"counts":summary["counts"],
             "delegation":receipts,"adaptive":{"tools":final["tools"],"tool_executions":2,
                      "citation_ids":final["citation_ids"],"review_required":True},
             "disjoint_sql":{k:scan[k] for k in ("files","inventory_counts","dependency_witnesses","scanner_status","fresh_scanner_runs")},
             "optional_checks":sorted(s["step"] for s in steps if s["status"]=="not_requested"),
             "limitations":summary["limitations"]+["trusted_local_artifacts_not_attestation"]}
    if "scores" in scan:
        payload["disjoint_sql"]["scores"]=scan["scores"]
        payload["disjoint_sql"]["artifact_sha256"]=scan["artifact_sha256"]
    return {"payload":payload,"sha256":hashlib.sha256(canonical(payload)).hexdigest()}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("folder",type=Path)
    p.add_argument("--output",type=Path)
    a=p.parse_args()
    result=collect(a.folder)
    if a.output:
        with a.output.open("x") as f:
            json.dump(result,f,indent=2,allow_nan=False)
            f.write("\n")
    print(json.dumps(result,indent=2,allow_nan=False))

if __name__=="__main__":
    main()
