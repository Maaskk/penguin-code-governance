"""One terminal-only acceptance cycle, with independent checks and private receipts.

Default: new offline gate, historical actual-HTTP evidence comparison, existing
private PR review snapshot and fresh local Docker readiness. Dojo installation
is optional, explicitly authorized and gated on verified evidence plus resource
budgets. No production deployment, AI calls, browser, automatic retry or private
report export. Trusted local operator owns the experiment storage.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from app.workspace_recovery import private_dir,private_file
from app.trusted_pr import worker_environment
from app.release_evidence import verify
from app.dojo_preflight import inspect
from benchmark.release_rehearsal import ROOT,git
from benchmark.operational_checkpoint import runtime_evidence
from benchmark.terminal_review import snapshot

SCHEMA="appsec.product-cycle.v1"
MAX_RECEIPT=2*1024*1024


def require(ok,message):
    if not ok:
        raise ValueError(message)


def read_doc(path):
    path=private_file(path,MAX_RECEIPT)
    require(path.stat().st_nlink==1,"Independent private receipt required")
    raw=path.read_bytes()
    require(len(raw)<=MAX_RECEIPT,"Receipt exceeds budget")
    doc=json.loads(raw)
    require(isinstance(doc,dict),"Expected receipt object")
    return doc


def persist(folder,name,doc):
    data=(json.dumps(doc,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
    require(len(data)<=MAX_RECEIPT,"Receipt exceeds budget")
    # Each stage is written exactly once, no historical overwrite.
    fd=os.open(folder/(name+".json"),os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def revision():
    require(git(ROOT,"branch","--show-current").decode().strip()=="integration/r1-platform"
            and not git(ROOT,"status","--porcelain","--untracked-files=no").strip(),
            "Clean integration branch required")
    return git(ROOT,"rev-parse","HEAD").decode().strip()


def release_gate(folder,candidate,reuse=None):
    from benchmark.product_pr import SUITES
    gate=folder/"gate" if reuse is None else private_dir(reuse)
    code=0
    if reuse is None:
        command=[sys.executable,"-m","benchmark.product_pr","--recover-accepted-workspace",
                 "--release-evidence","--release-rehearsal","--dojo-preflight","--compact",
                 "--output-directory",str(gate)]
        # Keep full stdout/stderr private. Progress stays on terminal through
        # coarse-grained stage announcements, not raw scanner messages.
        with (folder/"gate.log").open("xb") as log:
            code=subprocess.run(command,cwd=ROOT,stdout=log,stderr=subprocess.STDOUT,
                                timeout=14400,check=False).returncode
    summary=read_doc(gate/"summary.json")
    from benchmark.compact_summary import compact
    result=compact(summary)
    result["gate_directory"]=str(gate)
    result["reused"]=reuse is not None
    result["exit_code"]=code
    require(summary["engine_commit"]==candidate,"Gate belongs to a different engine revision")
    if code!=0 or summary["status"] not in ("offline_checks_passed","pr_checks_passed"):
        result["status"]="incomplete"
        return result
    manifest=verify(gate,candidate,SUITES)
    require(manifest["release_rehearsal"]=="verified_packaged_python_rollback_rehearsal"
            and manifest["collaboration_recovery"]=="verified_synthetic_human_workflow",
            "Full release and collaboration evidence required")
    result.update(status="verified",verified_tests=manifest["tests_passed"],
                  verified_suites=manifest["suites_passed"],release_evidence_verified=True)
    return result


def dojo_stage(directory,project,job):
    from app.dojo_release_prepare import prepare
    from app.dojo_install import install
    from app.dojo_live_acceptance import execute
    result={"status":"incomplete","phase":"prepare","production_approved":False,
            "automatic_retry_authorized":False}
    try:
        plan=prepare(directory,project,consent=True)
        result["prepare"]={"status":plan["status"],"directory":plan["directory"]}
        require(plan["status"]=="configuration_rendered_verified","Preparation incomplete")
        result["phase"]="install"
        installed=install(directory,project,consent=True,allow_downloads=True)
        result["install"]=installed
        require(installed["status"]=="local_pilot_running","Installation incomplete")
        result["phase"]="synthetic_lifecycle"
        live=execute(directory,project,job,consent=True,issue_admin_token=True)
        result["lifecycle"]=live
        require(live["status"]=="synthetic_lifecycle_verified","Lifecycle incomplete")
        result.update(status="verified",phase="completed")
    except Exception as exc:
        result["reason"]=type(exc).__name__
    return result


def cycle(folder,candidate,review_args,runtime_args,*,reuse=None,dojo=None,intelligence_candidate=None,
          gate_check=release_gate,review_check=snapshot,runtime_check=runtime_evidence,
          resource_check=inspect,live_check=dojo_stage,revision_check=revision):
    folder=private_dir(folder)
    result={"schema":SCHEMA,"status":"incomplete","engine_commit":candidate,
            "output":str(folder),"production_approved":False,
            "browser_required":False,"model_requests":0,"private_report_exports":0,
            "stages":{}}
    def stage(name,call,expected):
        print("CHECK "+name,flush=True,file=sys.stderr)
        try:
            value=call()
            require(isinstance(value,dict),"Expected stage receipt")
            row={"status":"verified" if value.get("status") in expected else "incomplete",
                 "result_status":value.get("status","unknown")}
        except Exception as exc:
            value={"status":"incomplete","reason":type(exc).__name__}
            row={"status":"incomplete","reason":type(exc).__name__}
        persist(folder,name,value)
        result["stages"][name]=row
        print(name+": "+row["status"],flush=True,file=sys.stderr)
        return value,row["status"]=="verified"
    # Read-only independent checks still run if the regression gate fails.
    gate,gok=stage("gate",lambda:gate_check(folder,candidate,reuse),{"verified"})
    review,rok=stage("review",lambda:review_check(*review_args),{"verified_read_only"})
    runtime,tok=stage("runtime",lambda:runtime_check(*runtime_args,candidate),
                      {"verified_unchanged_deployment_payload"})
    resources,dok=stage("dojo_resources",lambda:resource_check(folder),
                         {"planning_budget_met"})
    same=revision_check()==candidate
    result["revision_unchanged"]=same
    ready=gok and rok and tok and same
    result["offline_evidence_verified"]=ready
    result["gate"]={k:gate[k] for k in ("verified_tests","verified_suites","failed_suites",
                                        "gate_directory","reused") if k in gate}
    if rok:
        result["review"]={"session_human_events":review["session_human_events"],
            "ordinary_cases":review["reports"]["ordinary"]["workspace_scanner_cases"],
            "decision_counts":review["reports"]["ordinary"]["current_decision_counts"],
            "selected_secret_coverage":review["selected_secret_execution"]["repository_coverage"]}
    result["dojo_resources"]={k:resources[k] for k in ("status","checks","docker_memory_bytes",
                                                       "host_free_bytes","docker_cpus") if k in resources}
    if intelligence_candidate is not None:
        def preview():
            from benchmark.intelligence_preview import run
            preview_folder=folder/"intelligence"
            preview_folder.mkdir(mode=0o700)
            return run(preview_folder,intelligence_candidate,candidate,consent=True)
        intel,iok=stage("intelligence_preview",preview,{"verified_offline_preview"})
        result["intelligence_preview"]={k:intel[k] for k in ("status","phase","tests_total","suites_passed","suites_total","dependencies") if k in intel}
    else:
        iok=True
        result["stages"]["intelligence_preview"]={"status":"not_requested"}
    if dojo is None:
        result["stages"]["dojo_live"]={"status":"not_requested"}
    elif not ready or not dok:
        result["stages"]["dojo_live"]={"status":"blocked",
             "reason":"offline_evidence_incomplete" if not ready else "resource_budget_unmet"}
    else:
        live,lok=stage("dojo_live",lambda:live_check(*dojo),{"verified"})
        result["dojo_live"]={k:live[k] for k in ("status","phase","reason","automatic_retry_authorized") if k in live}
        for name in ("install","lifecycle"):
            if isinstance(live.get(name),dict):
                result["dojo_live"][name]={k:live[name][k] for k in ("status","phase","reason") if k in live[name]}
        if lok:
            result["dojo_lifecycle_verified"]=True
    result["revision_unchanged"]=revision_check()==candidate
    if ready and result["revision_unchanged"]:
        result["status"]="verified_offline" if dojo is None else (
            "verified_with_live_dojo" if result.get("dojo_lifecycle_verified") else "live_dojo_pending")
    result["requested_checks_complete"]=ready and result["revision_unchanged"] and iok and (dojo is None or result.get("dojo_lifecycle_verified") is True)
    result["limitations"]=["local_consistency_not_attestation","historical_runtime_reuse",
                           "no_production_cutover","no_automatic_human_decisions",
                           "no_private_dojo_exports"]
    persist(folder,"receipt",result)
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--job",type=Path,required=True)
    p.add_argument("--database",type=Path,required=True)
    p.add_argument("--session",type=Path,required=True)
    p.add_argument("--repo",required=True)
    p.add_argument("--number",type=int,required=True)
    p.add_argument("--head",required=True)
    p.add_argument("--review-id",required=True)
    p.add_argument("--accepted-runtime-gate",type=Path,required=True)
    p.add_argument("--runtime-receipt",type=Path,required=True)
    p.add_argument("--image-id",required=True)
    p.add_argument("--reuse-gate",type=Path)
    p.add_argument("--intelligence-candidate")
    p.add_argument("--authorize-intelligence-preview",action="store_true")
    p.add_argument("--authorize-private-read",action="store_true",required=True)
    p.add_argument("--dojo-directory",type=Path)
    p.add_argument("--dojo-project")
    p.add_argument("--authorize-disposable-dojo",action="store_true")
    p.add_argument("--allow-image-downloads",action="store_true")
    a=p.parse_args()
    os.umask(0o077)
    try:
        choices=[bool(a.dojo_directory),bool(a.dojo_project),a.authorize_disposable_dojo,
                 a.allow_image_downloads]
        require(all(choices) or not any(choices),"All four explicit Dojo options required together")
        require(bool(a.intelligence_candidate)==a.authorize_intelligence_preview,
                "Exact intelligence candidate and explicit execution consent required together")
        with worker_environment():
            from benchmark.product_operational import STATE
            state=private_dir(STATE)
            candidate=revision()
            folder=Path(tempfile.mkdtemp(prefix="product-cycle-",dir=state))
            print("Cycle evidence: "+str(folder),flush=True,file=sys.stderr)
            dojo=(a.dojo_directory,a.dojo_project,state/"product-operational-w3d16qzn/job") if all(choices) else None
            result=cycle(folder,candidate,(a.job,a.database,a.session,a.repo,a.number,a.head,a.review_id),
                         (a.accepted_runtime_gate,a.runtime_receipt,a.image_id),reuse=a.reuse_gate,dojo=dojo,intelligence_candidate=a.intelligence_candidate)
    except KeyboardInterrupt:
        result={"status":"cancelled","production_approved":False}
    except Exception as exc:
        result={"status":"incomplete","reason":type(exc).__name__,"production_approved":False}
    print(json.dumps(result,indent=2))
    return 0 if result.get("requested_checks_complete") is True else 2


if __name__=="__main__":
    raise SystemExit(main())
