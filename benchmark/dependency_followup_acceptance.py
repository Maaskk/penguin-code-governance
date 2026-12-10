"""Evaluate the opt-in dependency follow-up tool on accepted synthetic R3 evidence."""
import argparse
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from app.dependency_followup import plan,execute,verify,require
from app.product_receipt import digest
from app.trusted_pr import worker_environment
from app.workspace_recovery import private_dir,file_identity
from benchmark.r3_runtime_acceptance import accepted_fixtures
from benchmark.r3_browser_acceptance import historical_runtime
from benchmark.product_cycle import read_doc,persist,revision
from benchmark.next_acceptance import failure
from benchmark.release_rehearsal import ROOT

BROWSER="4ad146fadfc6f30f4ebca6db04b6eb290669758e"


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("operational","exact-baseline","recovered","runtime","browser"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--authorize-followup",action="store_true",required=True)
    a=p.parse_args()
    os.umask(0o077)
    folder=Path(tempfile.mkdtemp(prefix="dependency-followup-acceptance-",
                                dir=private_dir(Path.home()/".penguin-experiments")))
    print("Evidence: "+str(folder),file=sys.stderr,flush=True)
    result={"schema":"appsec.dependency-followup-acceptance.v1","status":"incomplete",
            "production_approved":False,"model_requests":0,"new_scans":0,"external_writes":0,
            "automatic_decisions":0,"output":str(folder)}
    try:
        with worker_environment():
            result["engine_commit"]=revision()
            result["phase"]="historical_evidence"
            fixtures,files,history=accepted_fixtures(a.operational,a.exact_baseline,a.recovered)
            result["runtime"]=historical_runtime(a.runtime,fixtures)
            browser=read_doc(private_dir(a.browser)/"receipt.json")
            require(browser["engine_commit"]==BROWSER and browser["status"]=="verified_r3_browser"
                    and browser["historical_evidence_unchanged"] is True
                    and browser["browser"]["page_errors"]==0,"Accepted browser evidence required")
            result["phase"]="unit_tests"
            print("CHECK follow-up unit tests",file=sys.stderr,flush=True)
            with (folder/"tests.log").open("xb") as log:
                proc=subprocess.run([sys.executable,"-m","unittest","discover","-s","tests",
                                     "-p","test_dependency_followup.py","-v"],cwd=ROOT,stdout=log,
                                     stderr=subprocess.STDOUT,timeout=120)
            require(proc.returncode==0,"Follow-up unit tests failed")
            result["phase"]="followup"
            summaries={}
            for role,peer in (("introduced","corrected"),("corrected","introduced")):
                print("CHECK "+role+" bounded follow-up",file=sys.stderr,flush=True)
                x,y=fixtures[role],fixtures[peer]
                args=(x["report"],x["envelopes"][-1],y["report"],y["envelopes"][-1])
                message=plan(*args)
                response=execute(message,*args)
                verified=verify(message,response,*args)
                require(verified["tool_executions"]==10 and verified["automatic_decisions"]==0,
                        "Expected ten bounded tasks")
                require(verified["human_followup_counts"].get("preserve_unresolved_source_evidence")==10,
                        "Unknown source follow-up missing")
                smaller=plan(*args,budget=3)
                require(smaller["deferred_cases"]==7 and verify(smaller,execute(smaller,*args),*args)["tool_executions"]==3,
                        "Budget deferral differs")
                tampered=copy.deepcopy(response)
                tampered["response"]["results"][0]["observation"]["status"]="confirmed_fixed"
                tampered["sha256"]=digest(tampered["response"])
                try:
                    verify(message,tampered,*args)
                except ValueError:
                    pass
                else:
                    raise ValueError("Tampered follow-up accepted")
                persist(folder,role,{"plan":message,"response":response,"verification":verified})
                summaries[role]=verified
            from benchmark.intelligence_bundle_matrix import accepted_reports
            require(all(file_identity(path)==value for path,value in files.items())
                    and accepted_reports(a.operational)==history and revision()==result["engine_commit"],
                    "Historical evidence changed")
            result.update(status="verified_dependency_followup",phase="completed",
                          roles=summaries,tool_executions=20,unit_tests=6,
                          budget_deferral_verified=True,tampered_response_rejected=True,
                          historical_evidence_unchanged=True)
    except Exception as exc:
        result["failure"]=failure(exc)
    result["limitations"]=["deterministic_opt_in_tool_not_hosted_autonomy","exact_reported_purl_only",
                           "synthetic_reports_only","no_remediation_or_exploitability_verdict",
                           "not_admitted_to_workspace_or_default_worker"]
    persist(folder,"receipt",result)
    print(json.dumps(result,indent=2))
    return 0 if result["status"]=="verified_dependency_followup" else 2


if __name__=="__main__":
    raise SystemExit(main())
