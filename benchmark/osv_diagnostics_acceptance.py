"""Opt-in diagnosis of accepted malformed OSV records, no data mutation."""
import argparse
from collections import Counter
from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from app.osv_diagnostics import investigate,require
from app.legacy_osv import discover,bind_archives
from app.vulnerability_catalog import Catalog
from app.trusted_pr import worker_environment
from app.workspace_recovery import private_dir,private_file,file_identity
from benchmark.r3_runtime_acceptance import accepted_fixtures
from benchmark.product_cycle import read_doc,persist,revision
from benchmark.next_acceptance import failure
from benchmark.release_rehearsal import ROOT

ACCEPTED="fb83b36910d12910533a5a3777ab72c2a4e4f328"

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("operational","exact-baseline","recovered","source-followup","catalog"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--prior-diagnostics",type=Path,help="Reproduce accepted diagnostics and explain interval failures")
    p.add_argument("--authorize-osv-diagnostics",action="store_true",required=True)
    a=p.parse_args()
    os.umask(0o077)
    root=private_dir(Path.home()/".penguin-experiments")
    folder=Path(tempfile.mkdtemp(prefix="osv-diagnostics-",dir=root))
    print("Evidence: "+str(folder),file=sys.stderr,flush=True)
    result={"schema":"appsec.osv-diagnostics-acceptance.v1","status":"incomplete",
            "output":str(folder),"production_approved":False,"model_requests":0,
            "automatic_decisions":0,"external_writes":0,"new_scans":0}
    try:
        with worker_environment():
            result["engine_commit"]=revision()
            result["phase"]="historical_evidence"
            fixtures,files,history=accepted_fixtures(a.operational,a.exact_baseline,a.recovered)
            prior=private_dir(a.source_followup)
            previous=read_doc(prior/"receipt.json")
            require(previous["engine_commit"]==ACCEPTED and previous["status"]=="verified_source_followup"
                    and previous["tool_executions"]==40 and previous["historical_evidence_unchanged"] is True,
                    "Accepted source follow-up required")
            for name in ("receipt.json","introduced.json","corrected.json"):
                path=private_file(prior/name);files[path]=file_identity(path)
            for role in fixtures:
                output=read_doc(prior/(role+".json"))
                require(output["status"]=="review_ready" and output["outputs"]["A4_verify"]==previous["roles"][role],
                        "Historical source receipt differs")
            old=None
            if a.prior_diagnostics:
                old=private_dir(a.prior_diagnostics)
                checkpoint=read_doc(old/"receipt.json")
                require(checkpoint["engine_commit"]=="14b97e8a33b07de20226c5dd5c17a8725fbd9061" and checkpoint["status"]=="verified_osv_diagnostics" and checkpoint["historical_evidence_unchanged"] is True,"Accepted diagnostic checkpoint required")
                for name in ("receipt.json","introduced.json","corrected.json"):
                    path=private_file(old/name);files[path]=file_identity(path)
            result["phase"]="unit_tests"
            print("CHECK OSV diagnostic unit tests",file=sys.stderr,flush=True)
            with (folder/"tests.log").open("xb") as log:
                proc=subprocess.run([sys.executable,"-m","unittest","discover","-s","tests",
                                     "-p","test_osv_diagnostics.py","-v"],cwd=ROOT,stdout=log,
                                     stderr=subprocess.STDOUT,timeout=120)
            require(proc.returncode==0,"OSV diagnostic tests failed")
            result["phase"]="retained_archives"
            cat=Catalog(a.catalog)
            paths,discovery=discover(cat,root)
            require(paths and not discovery["missing_sources"],"Retained source archives missing")
            result["archive_discovery"]=discovery
            archives=bind_archives(cat,paths)
            result["phase"]="diagnostics"
            print("CHECK original archive evidence and accepted assessment digests",file=sys.stderr,flush=True)
            roles=investigate(fixtures,a.catalog,archives,explain_ranges=old is not None)
            require(all(row["malformed_records"]==2 for row in roles.values()),"Expected two malformed records per revision")
            if old is not None:
                details=[]
                for role,rows in roles.items():
                    stripped=deepcopy(rows)
                    for row in stripped["cases"]:
                        for record in row["diagnostics"]:
                            details.append(record.pop("range_detail"))
                    require(stripped==read_doc(old/(role+".json")),"Accepted diagnostic details differ")
                require(len(details)==4,"Expected four interval diagnostics")
                result["range_diagnostic_counts"]=dict(Counter(d["category"] for d in details))
                result["disjoint_reordering_candidates"]=sum(d["reorder_candidate"] for d in details)
                result["counterfactual_range_counts"]=dict(Counter(d["hypothetical_range_result"] for d in details if d["reorder_candidate"]))
                result["accepted_diagnostics_reproduced"]=True
                result["policy_changed"]=False
            from benchmark.intelligence_bundle_matrix import accepted_reports
            require(all(file_identity(path)==value for path,value in files.items())
                    and accepted_reports(a.operational)==history and revision()==result["engine_commit"],"Historical evidence changed")
            for role,rows in roles.items():
                persist(folder,role,rows)
            result.update(status="verified_osv_diagnostics",phase="completed",unit_tests=12,
                          roles={role:{k:v for k,v in row.items() if k!="cases"} for role,row in roles.items()},
                          historical_evidence_unchanged=True)
    except Exception as exc:
        result["failure"]=failure(exc)
    result["limitations"]=["diagnostic_categories_not_new_range_policy","unknown_records_preserved",
                           "synthetic_archived_reports","no_production_approval"]
    persist(folder,"receipt",result)
    print(json.dumps(result,indent=2))
    return 0 if result["status"]=="verified_osv_diagnostics" else 2

if __name__=="__main__":
    raise SystemExit(main())
