"""Offline and explicitly opted-in hosted investigation on accepted synthetic reports."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch

from app.hosted_investigation import run,choose_hosted,require,STAGES
from app.snapshot_session import VerifiedDatabase
from app.trusted_pr import worker_environment
from app.workspace_recovery import private_dir,private_file,file_identity
from benchmark.r3_runtime_acceptance import accepted_fixtures
from benchmark.product_cycle import read_doc,persist,revision
from benchmark.next_acceptance import failure
from benchmark.release_rehearsal import ROOT

ENV_KEYS=("GROQ_API_KEY","APPSEC_HOSTED_OPT_IN","APPSEC_PUBLIC_BENCHMARK_CONSENT","APPSEC_GROQ_FREE_CONFIRMED")
TLS_KEYS=("SSL_CERT_FILE","SSL_CERT_DIR")


def hosted_environment(environ):
    # Trusted operator certificate configuration only, scoped to HTTPS.
    # Do not preserve proxy settings, GitHub credentials, or arbitrary env.
    return {k:environ[k] for k in ENV_KEYS+TLS_KEYS if k in environ}

def hosted_status(verified):
    failed=any(s!="accepted" for s in verified["decision_statuses"])
    if verified["tool_executions"] and verified["accepted_model_responses"]:
        return "verified_hosted_partial" if failed else "verified_hosted_planner"
    if verified["accepted_model_responses"] and verified["decision_actions"]==["stop"]:
        return "verified_hosted_abstention"
    return "hosted_provider_failed_or_unavailable"


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("operational","exact-baseline","recovered","followup","catalog","diagnostics"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--authorize-hosted-planner",action="store_true")
    p.add_argument("--require-initial-selection",action="store_true",help="Explicit tool-selection benchmark; second round may abstain")
    a=p.parse_args()
    if a.require_initial_selection and not a.authorize_hosted_planner:
        p.error("--require-initial-selection requires --authorize-hosted-planner")
    mode="hosted" if a.authorize_hosted_planner else "offline_policy"
    credentials=hosted_environment(os.environ) if mode=="hosted" else {}
    os.umask(0o077)
    folder=Path(tempfile.mkdtemp(prefix="hosted-investigation-",dir=private_dir(Path.home()/".penguin-experiments")))
    print("Evidence: "+str(folder),file=sys.stderr,flush=True)
    result={"schema":"appsec.hosted-investigation-acceptance.v1","status":"incomplete","mode":mode,
            "output":str(folder),"production_approved":False,"new_scans":0,"automatic_decisions":0,
            "external_publications":0,"model_requests":0}
    def choose(cfg,view):
        # No subprocess or unrelated credentials in this temporary environment.
        with patch.dict(os.environ,credentials):
            return choose_hosted(cfg,view)
    try:
        with worker_environment():
            result["engine_commit"]=revision()
            result["phase"]="historical_evidence"
            fixtures,files,history=accepted_fixtures(a.operational,a.exact_baseline,a.recovered)
            prior=private_dir(a.followup);accepted=read_doc(prior/"receipt.json")
            require(accepted["engine_commit"]=="6d006a8dad45849ca5deace5f7a5b40683091ef5"
                    and accepted["status"]=="verified_dependency_followup","Accepted follow-up required")
            diag=private_dir(a.diagnostics);d=read_doc(diag/"receipt.json")
            require(d["engine_commit"]=="87da2a2f447cd8b55c21cf262623c195f9560cd2"
                    and d["status"]=="verified_osv_diagnostics" and d["policy_changed"] is False
                    and d["accepted_diagnostics_reproduced"] is True,"Accepted diagnostic checkpoint required")
            for path in (prior/"receipt.json",prior/"introduced.json",diag/"receipt.json"):
                path=private_file(path);files[path]=file_identity(path)
            previous=read_doc(prior/"introduced.json")
            require(previous["verification"]==accepted["roles"]["introduced"],"Prior receipt differs")
            x,y=fixtures["introduced"],fixtures["corrected"]
            result["phase"]="unit_tests"
            print("CHECK hosted planner unit tests",file=sys.stderr,flush=True)
            with (folder/"tests.log").open("xb") as log:
                proc=subprocess.run([sys.executable,"-m","unittest","discover","-s","tests",
                                     "-p","test_hosted_investigation.py","-v"],cwd=ROOT,stdout=log,
                                     stderr=subprocess.STDOUT,timeout=120)
            require(proc.returncode==0,"Planner tests failed")
            result["unit_tests"]=15
            result["phase"]="planner"
            print("CHECK "+mode+" investigation",file=sys.stderr,flush=True)
            with VerifiedDatabase(a.catalog,expected_sha256=x["envelopes"][-1]["receipt"]["catalog_sha256"]) as session:
                args=(folder/"planner.sqlite",session,previous,x["report"],x["envelopes"][-1],y["report"],y["envelopes"][-1])
                opts={"mode":mode,"chooser":choose if mode=="hosted" else None,
                      "require_initial":a.require_initial_selection}
                if mode=="hosted":
                    result["model_requests"]=None
                output=run(*args,**opts)
                persist(folder,"planner",output)
                require(output["status"]=="review_ready" and output["completed"]==list(STAGES),"Durable planner incomplete")
                verified=output["outputs"]["A4_verify"]
                result.update(planner=verified,model_requests=verified["model_requests"])
                # Provider decision fields are already bounded and sanitized
                # by the gateway. Never emit raw response text or credentials.
                result["provider_attempts"]=[
                    {k:decision[k] for k in ("status","attempted","action","http_status","reason",
                                             "diagnostic","reported_model","total_tokens") if k in decision}
                    for name in ("A4_select_first","A4_select_second")
                    for decision in [output["outputs"][name].get("decision",{})]
                    if decision
                ]
                require(run(*args,**opts)==output,"Durable replay differs")
                result["durable_replay_verified"]=True
                require(verified["model_requests"]<=2 and verified["tool_executions"]<=6
                        and verified["automatic_decisions"]==0,"Planner budget exceeded")
                if mode=="offline_policy":
                    require(verified["model_requests"]==0 and verified["tool_executions"]==5
                            and len(verified["tool_counts"])==2,"Expected offline tool selection")
            from benchmark.intelligence_bundle_matrix import accepted_reports
            require(all(file_identity(path)==value for path,value in files.items())
                    and accepted_reports(a.operational)==history and revision()==result["engine_commit"],"Historical evidence changed")
            result["historical_evidence_unchanged"]=True
            result["phase"]="completed"
            if mode=="offline_policy":
                result["status"]="verified_offline_planner"
            else:
                result["status"]=hosted_status(verified)
    except Exception as exc:
        result["failure"]=failure(exc)
    result["limitations"]=["synthetic_archived_reports_only","anonymous_menu_not_raw_source",
                           "no_applicability_or_exploitability_decisions","not_default_worker",
                           "provider_free_tier_operator_attestation_not_billing_guarantee"]
    persist(folder,"receipt",result)
    print(json.dumps(result,indent=2))
    return 0 if result["status"] in ("verified_offline_planner","verified_hosted_planner") else 2

if __name__=="__main__":
    raise SystemExit(main())
