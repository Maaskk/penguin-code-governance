"""Continue independent pending checks from the accepted c64501d cycle.

Revalidate its sealed gate and exact suite inventory. Do not rerun accepted
regressions, mutate existing Dojo projects or claim the new code is accepted.
Execute intelligence only with separate explicit consent and interpreter.
"""
import argparse
import json
import os
from pathlib import Path
import tempfile

from app.release_evidence import verify
from app.workspace_recovery import private_dir
from app.trusted_pr import worker_environment
from benchmark.product_cycle import persist,read_doc
from benchmark.intelligence_preview import run
from benchmark.dojo_diagnosis import diagnose

ENGINE="c64501d07b2aad93b75bf2ede343d94966440107"
CANDIDATE="76e5cbd3e95d17bf9fe41a012cded6a3b52be2f2"


def require(ok,message):
    if not ok:
        raise ValueError(message)


def accepted(cycle):
    from benchmark.product_pr import SUITES
    cycle=private_dir(cycle)
    old=read_doc(cycle/"receipt.json")
    require(old["schema"]=="appsec.product-cycle.v1" and old["engine_commit"]==ENGINE
            and old["offline_evidence_verified"] is True and old["production_approved"] is False,
            "Expected exact historical accepted cycle")
    gate=private_dir(cycle/"gate")
    # New follow-up tests belong to the next engine, not the historical gate.
    suites=tuple(s for s in SUITES if s not in ("test_followup_acceptance","test_intelligence_resolution"))
    require(len(suites)==48,"Expected historical suite inventory")
    receipt=verify(gate,ENGINE,suites)
    require(receipt["tests_passed"]==269 and receipt["suites_passed"]==48
            and receipt["release_rehearsal"]=="verified_packaged_python_rollback_rehearsal",
            "Historical release evidence differs")
    return {"status":"verified_historical_gate","engine_commit":ENGINE,
            "tests":269,"suites":48,"new_engine_acceptance":False}


def followup(folder,cycle,directory,project,python,*,consent=False,
             gate_check=accepted,dojo_check=diagnose,preview_check=run):
    require(consent is True,"Explicit intelligence preview consent required")
    folder=private_dir(folder)
    result={"schema":"appsec.followup-acceptance.v1","status":"incomplete",
            "output":str(folder),"production_approved":False,"browser_required":False,
            "model_requests":0,"private_report_exports":0,"new_platform_regression_runs":0}
    def stage(name,fn):
        try:
            value=fn()
        except Exception as exc:
            value={"status":"incomplete","reason":type(exc).__name__}
        persist(folder,name,value)
        result[name]=value
        return value
    gate=stage("historical_gate",lambda:gate_check(cycle))
    stage("dojo_diagnosis",lambda:dojo_check(cycle,directory,project,runtime=True))
    if gate["status"]=="verified_historical_gate":
        def preview():
            path=folder/"intelligence"
            path.mkdir(mode=0o700)
            return preview_check(path,CANDIDATE,ENGINE,consent=True,python=python)
        intel=stage("intelligence_preview",preview)
        if intel["status"]=="verified_offline_preview":
            result["status"]="intelligence_preview_verified"
    else:
        result["intelligence_preview"]={"status":"blocked","reason":"historical_gate_invalid"}
    result["limitations"]=["historical_gate_not_new_engine_acceptance",
                           "no_live_dojo_retry","no_private_intelligence_execution",
                           "no_production_approval"]
    persist(folder,"receipt",result)
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--cycle",type=Path,required=True)
    p.add_argument("--dojo-directory",type=Path,required=True)
    p.add_argument("--dojo-project",required=True)
    p.add_argument("--python",type=Path,required=True)
    p.add_argument("--authorize-intelligence-preview",action="store_true",required=True)
    a=p.parse_args()
    os.umask(0o077)
    try:
        with worker_environment():
            parent=private_dir(a.cycle.absolute().parent)
            folder=Path(tempfile.mkdtemp(prefix="product-followup-",dir=parent))
            r=followup(folder,a.cycle,a.dojo_directory,a.dojo_project,a.python,
                       consent=a.authorize_intelligence_preview)
    except Exception as exc:
        r={"status":"incomplete","reason":type(exc).__name__,"production_approved":False}
    print(json.dumps(r,indent=2))
    return 0 if r["status"]=="intelligence_preview_verified" else 2


if __name__=="__main__":
    raise SystemExit(main())
