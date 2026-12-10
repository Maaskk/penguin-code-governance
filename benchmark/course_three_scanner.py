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
        write_report(report,folder)
        summary={"schema":"appsec.course-three-scanner.v1","status":"verified_three_scanner_import",
                 "engine_commit":engine,"source_commit":PIN,"pilot_receipt_sha256":digest(receipt),
                 "codeql_artifact":parsed,"comparison":receipt["comparison"],
                 **summarize(report),"model_requests":0,"new_scans":0,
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
