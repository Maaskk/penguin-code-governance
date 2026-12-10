"""Execute bounded source-projection follow-ups from accepted R3 task receipts."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from app.source_followup import run,require,STAGES
from app.snapshot_session import VerifiedDatabase
from app.trusted_pr import worker_environment
from app.workspace_recovery import private_dir,private_file,file_identity
from benchmark.r3_runtime_acceptance import accepted_fixtures
from benchmark.product_cycle import read_doc,persist,revision
from benchmark.next_acceptance import failure
from benchmark.release_rehearsal import ROOT

ACCEPTED="6d006a8dad45849ca5deace5f7a5b40683091ef5"


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("operational","exact-baseline","recovered","followup","catalog"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--authorize-source-followup",action="store_true",required=True)
    a=p.parse_args()
    os.umask(0o077)
    folder=Path(tempfile.mkdtemp(prefix="source-followup-acceptance-",
                                dir=private_dir(Path.home()/".penguin-experiments")))
    print("Evidence: "+str(folder),file=sys.stderr,flush=True)
    result={"schema":"appsec.source-followup-acceptance.v1","status":"incomplete","output":str(folder),
            "production_approved":False,"model_requests":0,"new_scans":0,"external_writes":0,"automatic_decisions":0}
    try:
        with worker_environment():
            result["engine_commit"]=revision()
            result["phase"]="historical_evidence"
            fixtures,files,history=accepted_fixtures(a.operational,a.exact_baseline,a.recovered)
            prior=private_dir(a.followup)
            accepted=read_doc(prior/"receipt.json")
            require(accepted["engine_commit"]==ACCEPTED and accepted["status"]=="verified_dependency_followup"
                    and accepted["tool_executions"]==20 and accepted["historical_evidence_unchanged"] is True,
                    "Expected accepted dependency follow-up")
            for name in ("receipt.json","introduced.json","corrected.json"):
                path=private_file(prior/name);files[path]=file_identity(path)
            result["phase"]="unit_tests"
            print("CHECK source follow-up tests",file=sys.stderr,flush=True)
            with (folder/"tests.log").open("xb") as log:
                proc=subprocess.run([sys.executable,"-m","unittest","discover","-s","tests",
                                     "-p","test_source_followup.py","-v"],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT,timeout=120)
            require(proc.returncode==0,"Source follow-up unit tests failed")
            result["phase"]="catalog_followup"
            expected=fixtures["introduced"]["envelopes"][-1]["receipt"]["catalog_sha256"]
            require(expected==fixtures["corrected"]["envelopes"][-1]["receipt"]["catalog_sha256"],"Catalog binding differs")
            roles={}
            with VerifiedDatabase(a.catalog,expected_sha256=expected) as session:
                for role,peer in (("introduced","corrected"),("corrected","introduced")):
                    print("CHECK "+role+" source investigation",file=sys.stderr,flush=True)
                    x,y=fixtures[role],fixtures[peer]
                    previous=read_doc(prior/(role+".json"))
                    require(previous["verification"]==accepted["roles"][role],"Previous role receipt differs")
                    args=(folder/(role+".sqlite"),session,previous,x["report"],x["envelopes"][-1],y["report"],y["envelopes"][-1])
                    output=run(*args)
                    require(output["status"]=="review_ready" and output["completed"]==list(STAGES),"Durable source investigation incomplete")
                    verified=output["outputs"]["A4_verify"]
                    require(verified["tool_executions"]==20 and verified["deferred_tasks"]==2
                            and len(verified["tool_counts"])==3 and verified["automatic_decisions"]==0,
                            "Expected bounded three-tool follow-up")
                    require(run(*args)==output,"Durable replay differs")
                    persist(folder,role,output)
                    roles[role]=verified
            from benchmark.intelligence_bundle_matrix import accepted_reports
            require(all(file_identity(path)==value for path,value in files.items())
                    and accepted_reports(a.operational)==history and revision()==result["engine_commit"],
                    "Historical evidence changed")
            result.update(status="verified_source_followup",phase="completed",roles=roles,
                          tool_executions=40,unit_tests=6,hash_passes=len(session.hash_pass_seconds),
                          durable_replay_verified=True,historical_evidence_unchanged=True)
    except Exception as exc:
        result["failure"]=failure(exc)
    result["limitations"]=["deterministic_local_tools_not_hosted_autonomy","catalog_projection_not_raw_source",
                           "no_reviewed_cpe_mapping_or_applicability","synthetic_reports_only","not_default_worker"]
    persist(folder,"receipt",result)
    print(json.dumps(result,indent=2))
    return 0 if result["status"]=="verified_source_followup" else 2


if __name__=="__main__":
    raise SystemExit(main())
