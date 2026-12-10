"""Revalidate the VPS CodeQL pilot and import into the existing review application."""
import argparse
import json
import os
from pathlib import Path
import tempfile
from app.codeql_review_import import import_pilot,combined_report,summarize
from app.native_sast_tools import require
from app.product_receipt import digest
from app.review import write_report,MAX_SARIF_BYTES
from app.sast_feedback_baseline import run as baseline
from app.source_evidence import GitEvidence
from app.trusted_pr import worker_environment
from app.workspace_recovery import private_dir,private_file,file_identity
from benchmark.product_cycle import read_doc,persist,revision
from benchmark.sast_feedback_baseline import load_report,PIN
from benchmark.replay_investigations import ROOT,ARTIFACTS
from app.review import read_scan
import sys

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("checkout",type=Path)
    p.add_argument("--pilot",type=Path,required=True)
    p.add_argument("--baseline",type=Path,required=True)
    a=p.parse_args()
    os.umask(0o077)
    folder=Path(tempfile.mkdtemp(prefix="course-three-scanner-",dir=private_dir(Path.home()/".penguin-experiments")))
    print("Evidence: "+str(folder),flush=True)
    with worker_environment():
        engine=revision()
        pilot=private_dir(a.pilot); base=private_dir(a.baseline)
        paths={}
        for path,limit in ((pilot/"receipt.json",8*1024*1024),(pilot/"manifest.json",8*1024*1024),
                           (pilot/"codeql.sarif",MAX_SARIF_BYTES),(base/"receipt.json",8*1024*1024)):
            path=private_file(path,limit)
            require(path.stat().st_nlink==1,"Independent artifact required")
            paths[path]=file_identity(path)
        receipt=read_doc(pilot/"receipt.json")
        manifest=read_doc(pilot/"manifest.json")
        original=load_report(); source=GitEvidence(a.checkout,PIN)
        old=read_doc(base/"receipt.json")
        require(baseline(original,source)==old,"Original baseline replay differs")
        print("CHECK CodeQL artifact, source manifest, coverage and diagnostic replay",flush=True)
        rows,parsed,notices=import_pilot(pilot,receipt,manifest,source,original)
        report=combined_report(original,rows,parsed,notices)
        for tool,(sha,_) in ARTIFACTS.items():
            _,head=read_scan(ROOT/"docs/research/r0"/("head-"+tool+".sarif"))
            require(head["sha256"]==sha and not head["issues"],"Archived scanner receipt differs")
            report["coverage"][tool]={"head":head}
        write_report(report,folder)
        # Exercise the existing application database, isolated from all live workspaces.
        sys.path[:0]=[str(ROOT/"deploy"),str(ROOT/"app")]
        import store
        from unittest.mock import patch
        dbpath=folder/"audit.db"
        with patch.object(store,"DB",dbpath):
            run_id=store.publish(report,public_snapshot=True)
            require(store.publish(report,public_snapshot=True)==run_id,"Snapshot admission is not idempotent")
            saved=store.read(run_id)
            require(saved["findings"]==report["findings"] and saved["coverage"]==report["coverage"]
                    and saved["codeql_diagnostics"]==notices
                    and all(g["needs_review"] for g in saved["reviews"])
                    and saved["snapshot_scope"]==report["snapshot_scope"],"Stored evidence differs")
            token=store.repo_scope.set(["other/repo"])
            try:
                try:
                    store.read(run_id)
                except KeyError:
                    pass
                else:
                    raise ValueError("Unauthorized repository visible")
            finally:
                store.repo_scope.reset(token)
        summary={"schema":"appsec.course-three-scanner.v1","status":"verified_three_scanner_import",
                 "engine_commit":engine,"source_commit":PIN,"pilot_receipt_sha256":digest(receipt),
                 "codeql_artifact":parsed,"comparison":receipt["comparison"],
                 **summarize(report),"model_requests":0,"new_scans":0,
                 "isolated_workspace":{"run_id":run_id,"database":str(dbpath),"idempotent":True,"scope_isolation_verified":True},
                 "limitations":["public_reduced_cohort","no_independent_vulnerability_validation",
                                "incomplete_coverage_preserved","portable_review_not_live_product_deployment"]}
        require(all(file_identity(p)==v for p,v in paths.items()) and revision()==engine,"Historical evidence changed")
        summary["historical_inputs_unchanged"]=True
        persist(folder,"diagnostics",{"notifications":notices})
        persist(folder,"receipt",summary)
        print(json.dumps(summary,indent=2))
        print("===== CODEQL DIAGNOSTICS =====")
        print(json.dumps(notices,indent=2))
    return 0

if __name__=="__main__":
    raise SystemExit(main())
