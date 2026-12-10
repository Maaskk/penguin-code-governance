"""Native function calling on one verified public scanner disagreement."""
import argparse
import json
import os
from pathlib import Path
import tempfile
from unittest.mock import patch
from app.agents import audit
from app.sast_feedback_baseline import run as baseline,case_for
from app.product_runtime import source_anchor
from app.product_investigation import inspect_case
from app.source_evidence import GitEvidence
from app.product_receipt import digest
from app.native_sast_tools import run,hosted,require
from app.trusted_pr import worker_environment
from app.workspace_recovery import private_dir,file_identity
from benchmark.sast_feedback_baseline import load_report,PIN
from benchmark.hosted_investigation_acceptance import hosted_environment
from benchmark.product_cycle import read_doc,persist,revision
from benchmark.next_acceptance import failure

def scripted(cfg,raw,used,ids,turn,required):
    names=("inspect_digest_source","inspect_asvs_requirement")
    if turn==3:
        return {"status":"accepted","attempted":False,"request_sha256":None,"kind":"stop","call":None}
    return {"status":"accepted","attempted":False,"request_sha256":None,"kind":"tool",
            "call":{"id":"fixture"+str(turn),"type":"function","function":{"name":names[turn-1],"arguments":'{"case":"c1"}'}}}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("checkout",type=Path)
    p.add_argument("--baseline",type=Path,required=True)
    p.add_argument("--authorize-hosted",action="store_true")
    p.add_argument("--require-initial-selection",action="store_true")
    a=p.parse_args()
    if a.require_initial_selection and not a.authorize_hosted:
        p.error("Required initial selection is a hosted benchmark")
    credentials=hosted_environment(os.environ) if a.authorize_hosted else {}
    os.umask(0o077)
    folder=Path(tempfile.mkdtemp(prefix="native-sast-tools-",dir=private_dir(Path.home()/".penguin-experiments")))
    print("Evidence: "+str(folder),flush=True)
    result={"schema":"appsec.native-sast-acceptance.v1","status":"incomplete","output":str(folder),
            "new_scans":0,"automatic_decisions":0,"external_publications":0,"production_approved":False,
            "model_requests":0}
    def choose(*args):
        with patch.dict(os.environ,credentials):
            return hosted(*args)
    try:
        with worker_environment():
            result["engine_commit"]=revision()
            result["phase"]="baseline"
            path=private_dir(a.baseline)/"receipt.json"
            identity=file_identity(path)
            old=read_doc(path)
            report=load_report()
            source=GitEvidence(a.checkout,PIN)
            require(baseline(report,source)==old and old["cases"]==old["severity_disagreements"]==8,"Baseline differs")
            row=old["rows"][0]
            cases=audit(report)["reviews"]
            case=case_for(next(c for c in cases if c["id"]==row["case"]))
            def check_source():
                signal=inspect_case(source,case,source_anchor(source,case,set()))
                require(signal==row["external_feedback"],"Immutable source check differs")
                return signal
            args=(folder/"workflow.sqlite",digest({"baseline":old,"case":row["case"]}),check_source)
            opts={"chooser":choose if a.authorize_hosted else scripted,
                  "mode":"hosted" if a.authorize_hosted else "scripted_fixture","require_initial":a.require_initial_selection}
            result["phase"]="native_loop"
            if a.authorize_hosted:
                result["model_requests"]=None
            output=run(*args,**opts)
            persist(folder,"workflow",output)
            require(output["status"]=="review_ready","Native loop incomplete")
            verified=output["outputs"]["A4_verify"]
            result.update(planner=verified,model_requests=verified["model_requests"])
            result["provider_attempts"]=[{k:m[k] for k in ("status","attempted","kind","http_status","reason","diagnostic","reported_model","total_tokens") if k in m}
                for key in ("A3_model_1","A3_model_2","A4_model_3")
                for m in [output["outputs"][key]] if m["status"]!="skipped"]
            def forbidden(*args):
                raise AssertionError("Provider replay prohibited")
            require(run(*args,**dict(opts,chooser=forbidden))==output,"Durable replay differs")
            require(file_identity(path)==identity and revision()==result["engine_commit"],"Historical inputs changed")
            result["durable_replay_verified"]=True
            result["historical_evidence_unchanged"]=True
            result["phase"]="completed"
            if not a.authorize_hosted:
                require(verified["tool_executions"]==2 and verified["final_stop"],"Fixture loop differs")
                result["status"]="verified_scripted_native_loop"
            elif verified["tool_executions"] and verified["final_stop"] and verified["accepted_model_responses"]>=2:
                result["status"]="verified_live_native_loop"
            elif verified["tool_executions"]:
                result["status"]="verified_partial_native_loop"
            elif verified["final_stop"]:
                result["status"]="verified_native_abstention"
            else:
                result["status"]="hosted_unavailable_or_rejected"
    except Exception as exc:
        result["failure"]=failure(exc)
    result["limitations"]=["single_public_development_case","scripted_mode_not_model",
                           "syntax_not_security_purpose","no_automatic_asvs_verdict","not_default_worker",
                           "free_tier_operator_attestation_not_billing_guarantee"]
    persist(folder,"receipt",result)
    print(json.dumps(result,indent=2))
    return 0 if result["status"] in ("verified_scripted_native_loop","verified_live_native_loop") else 2

if __name__=="__main__":
    raise SystemExit(main())
