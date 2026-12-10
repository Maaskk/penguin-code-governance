"""Advance two independent integrations from accepted historical evidence.

Recheck the accepted platform gate and independent intelligence suite logs.
Execute exact candidate bytes in a fresh private archive using the previously
pinned interpreter. Never modify the original PR admission. Optional Dojo
installation uses the new public manifest transport, a fresh dedicated project,
and only accepted synthetic SARIF. No automatic retry or production approval.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from app.dojo_registry import RegistryTransportError
from app.trusted_pr import worker_environment
from app.workspace_recovery import private_dir,private_file,file_identity
from benchmark.followup_acceptance import ENGINE,CANDIDATE,accepted
from benchmark.intelligence_preview import (SUITES,PINS,validate_candidate,child_dependencies,
                                           materialize,verify_materialized)
from benchmark.product_cycle import persist,read_doc
from benchmark.release_rehearsal import ROOT,git

COUNTS=(10,29,12,5,1,3,12,4,3,4,8,5,3,4)
PRIVATE_OK={"verified_candidate_assessments","no_exact_candidate_links","no_dependency_inventory"}
MAX_LOG=4*1024*1024


def require(ok,message):
    if not ok:
        raise ValueError(message)


def verify_preview(folder,*,root=ROOT):
    folder=private_dir(folder)
    outer=read_doc(folder/"receipt.json")
    doc=read_doc(folder/"intelligence_preview.json")
    require(outer["schema"]=="appsec.followup-acceptance.v1"
            and outer["status"]=="intelligence_preview_verified"
            and outer["intelligence_preview"]==doc
            and outer["historical_gate"]["engine_commit"]==ENGINE
            and outer["historical_gate"]["tests"]==269,
            "Expected accepted historical follow-up")
    require(doc["schema"]=="appsec.intelligence-preview.v1"
            and doc["status"]=="verified_offline_preview"
            and doc["candidate"]==validate_candidate(CANDIDATE,ENGINE,root)
            and doc["separate_interpreter"] is True and doc["production_approved"] is False
            and doc["archive"]["candidate_blobs_verified"]==28
            and doc["suites_passed"]==doc["suites_total"]==len(SUITES)
            and doc["tests_total"]==sum(COUNTS)==103
            and all(doc[k]==0 for k in ("model_requests","remote_reads","external_writes","scanner_invocations")),
            "Historical preview identity or status differs")
    require(set(doc["dependencies"])==set(PINS)
            and all(doc["dependencies"][k]=={"required":v,"installed":v,"matches":True}
                    for k,v in PINS.items()),"Historical dependency pins differ")
    expected=[{"suite":suite,"tests":count,"passed":True,"exit_code":0}
              for suite,count in zip(SUITES,COUNTS)]
    require(doc["suites"]==expected,"Historical suite inventory differs")
    logs=private_dir(folder/"intelligence")
    checks=[]
    for suite,count in zip(SUITES,COUNTS):
        p=private_file(logs/(suite+".log"),MAX_LOG)
        require(p.stat().st_nlink==1,"Independent test log required")
        raw=p.read_bytes()
        require(0<len(raw)<=MAX_LOG,"Test log exceeds budget")
        text=raw.decode("utf-8",errors="replace")
        require(re.findall(r"^Ran (\d+) tests? in ",text,re.M)==[str(count)]
                and text.rstrip().endswith("\nOK") and not re.search(r"skipped=|^FAILED",text,re.M),
                "Historical test log is incomplete")
        checks.append({"suite":suite,"tests":count,"sha256":hashlib.sha256(raw).hexdigest()})
    return {"status":"verified_historical_preview","candidate_commit":CANDIDATE,
            "tests":103,"suites":14,"logs":checks,"new_execution":False,
            "limitations":["local_consistency_not_attestation","log_hashes_computed_at_reverification"]}


def private_assessment(folder,python,job,database,catalog,repo,number,head,review_id,*,consent=False):
    require(consent is True,"Explicit private assessment consent required")
    folder=private_dir(folder)
    python=Path(python).absolute()
    deps=child_dependencies(python)
    require(all(row["matches"] for row in deps.values()),"Interpreter dependency pins differ")
    identity=validate_candidate(CANDIDATE,ENGINE)
    stage=folder/"candidate-source"
    materialize(git(ROOT,"archive","--format=tar",CANDIDATE),stage)
    require(verify_materialized(stage,CANDIDATE)==28,"Candidate source verification incomplete")
    job=private_dir(job)
    database=private_file(database)
    before=file_identity(database)
    job_before=file_identity(private_file(job/"pr.sqlite"))
    # Candidate is a trusted, explicitly authorized local program. No network
    # namespace claim: it runs as the operator in a sanitized environment.
    cmd=[str(python),"-m","benchmark.admitted_intelligence",
         "--job",str(job),"--database",str(database),"--catalog",str(Path(catalog).absolute()),
         "--repo",repo,"--number",str(number),"--head",head,"--review-id",review_id,
         "--authorize-private-intelligence"]
    with worker_environment():
        env=dict(os.environ,PYTHONPATH=str(stage),PYTHONDONTWRITEBYTECODE="1")
        p=subprocess.run(cmd,cwd=stage,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL,timeout=900,check=False)
    require(0<len(p.stdout)<=MAX_LOG,"Unexpected private assessment result size")
    doc=json.loads(p.stdout)
    # All raw details stay local. Only allowlisted metadata in the outer receipt.
    result={"status":"incomplete","phase":"private_candidate_assessment",
            "candidate_commit":CANDIDATE,"production_approved":False,"review_required":True,
            "original_database_unchanged":file_identity(database)==before,
            "original_job_unchanged":file_identity(private_file(job/"pr.sqlite"))==job_before,
            "exit_code":p.returncode}
    require(result["original_database_unchanged"] and result["original_job_unchanged"],
            "Original admission changed")
    if p.returncode!=0 or doc.get("status") not in PRIVATE_OK:
        reason=doc.get("reason")
        if isinstance(reason,str) and re.fullmatch(r"[A-Za-z0-9_]{1,80}",reason):
            result["reason"]=reason
        return result
    require(doc["schema"]=="appsec.admitted-intelligence-preview.v1"
            and doc["workspace_review_id"]==review_id
            and doc["original_admission_unchanged"] is True
            and doc["production_approved"] is False and doc["review_required"] is True
            and all(doc[k]==0 for k in ("automatic_decisions","model_requests","scanner_invocations","external_writes"))
            and validate_candidate(CANDIDATE,ENGINE)==identity,
            "Private assessment receipt differs")
    output=private_dir(doc["output"])
    require(output.parent==database.parent.resolve()
            and output.name.startswith("admitted-intelligence-")
            and read_doc(output/"receipt.json")==doc,"Private assessment file differs")
    result.update(status=doc["status"],phase="completed",private_receipt_directory=str(output),
                  catalog_checked=doc["catalog_checked"],automatic_decisions=0,model_requests=0,
                  scanner_invocations=0,external_writes=0,
                  repository_dependency_coverage=doc["repository_dependency_coverage"])
    for key in ("component_count","native_observation_count","candidate_link_count",
                "candidate_components","budget_deferred_components"):
        if key in doc:
            require(type(doc[key]) is int and doc[key]>=0,"Invalid assessment count")
            result[key]=doc[key]
    result["assessment_count"]=len(doc["assessments"])
    result["semantic_status_counts"]=doc["semantic_status_counts"]
    return result


def live_dojo(directory,project,job,*,consent=False):
    require(consent is True,"Explicit fresh disposable installation consent required")
    from app.dojo_release_prepare import prepare,PreparationError
    from app.dojo_install import install
    from app.dojo_live_acceptance import execute
    from app.dojo_preflight import inspect
    from app.product_dojo import load_fixture,TOOLS
    result={"status":"incomplete","phase":"resource_preflight","production_approved":False,
            "automatic_retry_authorized":False,"private_report_exports":0}
    try:
        directory=Path(directory).absolute()
        require(not directory.exists() and not directory.is_symlink(),"Fresh pilot required")
        for tool in TOOLS:
            load_fixture(job,tool)
        resources=inspect(directory.parent)
        result["resources"]={k:resources[k] for k in ("status","checks","docker_memory_bytes",
                                                       "host_free_bytes","docker_cpus") if k in resources}
        require(resources["status"]=="planning_budget_met","Resource budget unmet")
        result["phase"]="registry_prepare"
        plan=prepare(directory,project,consent=True,transport="distribution")
        result["prepare"]={k:plan[k] for k in ("status","metadata_transport","external_metadata_requests")}
        require(plan["status"]=="configuration_rendered_verified","Preparation incomplete")
        result["phase"]="install"
        installed=install(directory,project,consent=True,allow_downloads=True)
        result["install"]={k:installed[k] for k in ("status","phase","reason","docker_rootfs_available_bytes_estimate") if k in installed}
        require(installed["status"]=="local_pilot_running","Installation incomplete")
        result["phase"]="synthetic_lifecycle"
        lifecycle=execute(directory,project,job,consent=True,issue_admin_token=True)
        result["lifecycle"]={k:lifecycle[k] for k in ("status","phase","reason","scope_writes_attempted",
                                                       "token_issuance_attempted") if k in lifecycle}
        if isinstance(lifecycle.get("lifecycle"),dict):
            inner=lifecycle["lifecycle"]
            result["imports"]={k:inner[k] for k in ("status","remote_writes_attempted","remote_reads_attempted") if k in inner}
        require(lifecycle["status"]=="synthetic_lifecycle_verified","Lifecycle incomplete")
        result.update(status="verified",phase="completed")
    except Exception as exc:
        result["reason"]=type(exc).__name__
        if isinstance(exc,RegistryTransportError):
            result.update(registry_phase=exc.phase,transport_category=exc.category,curl_exit_code=exc.curl_exit_code)
        elif isinstance(exc,PreparationError):
            result.update(preparation_phase=exc.phase,underlying_reason=exc.reason)
            if exc.phase=="effective_validation":
                from benchmark.dojo_diagnosis import configuration_diagnosis
                result["configuration_diagnosis"]=configuration_diagnosis(directory,project)
    return result


def advance(folder,cycle,followup,private_args,*,consent=False,dojo=None,
            gate_check=accepted,preview_check=verify_preview,assessment=private_assessment,install=live_dojo):
    require(consent is True,"Explicit private assessment consent required")
    folder=private_dir(folder)
    result={"schema":"appsec.integration-readiness.v1","status":"incomplete",
            "output":str(folder),"production_approved":False,"browser_required":False,
            "model_requests":0,"new_platform_regression_runs":0}
    def check(name,call):
        print("CHECK "+name,file=sys.stderr,flush=True)
        try:
            value=call()
        except Exception as exc:
            value={"status":"incomplete","reason":type(exc).__name__}
        persist(folder,name,value)
        result[name]=value
        return value
    gate=check("historical_gate",lambda:gate_check(cycle))
    preview=check("historical_preview",lambda:preview_check(followup))
    gate_ok=gate["status"]=="verified_historical_gate"
    if gate_ok and preview["status"]=="verified_historical_preview":
        private=check("private_assessment",lambda:assessment(folder,*private_args,consent=True))
    else:
        private=result["private_assessment"]={"status":"blocked"}
    # Independent Dojo work never consumes the private assessment output.
    if dojo is not None and gate_ok:
        live=check("dojo",lambda:install(*dojo,consent=True))
    else:
        live=result["dojo"]={"status":"not_requested" if dojo is None else "blocked"}
    if private["status"] in PRIVATE_OK:
        result["status"]="private_preview_verified" if dojo is None else (
            "both_integrations_verified" if live["status"]=="verified" else "dojo_pending")
    result["limitations"]=["historical_platform_gate_not_new_engine_acceptance",
                           "intelligence_preview_not_active_engine",
                           "no_full_feed_acceptance","no_production_cutover"]
    persist(folder,"receipt",result)
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("cycle","followup","python","job","database","catalog"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--repo",required=True)
    p.add_argument("--number",type=int,required=True)
    p.add_argument("--head",required=True)
    p.add_argument("--review-id",required=True)
    p.add_argument("--authorize-private-intelligence",action="store_true",required=True)
    p.add_argument("--dojo-directory",type=Path)
    p.add_argument("--dojo-project")
    p.add_argument("--authorize-fresh-dojo",action="store_true")
    p.add_argument("--allow-image-downloads",action="store_true")
    a=p.parse_args()
    os.umask(0o077)
    try:
        flags=(bool(a.dojo_directory),bool(a.dojo_project),a.authorize_fresh_dojo,a.allow_image_downloads)
        require(all(flags) or not any(flags),"All four fresh Dojo options required together")
        with worker_environment():
            state=private_dir(a.cycle.absolute().parent)
            folder=Path(tempfile.mkdtemp(prefix="integration-readiness-",dir=state))
            dojo=(a.dojo_directory,a.dojo_project,state/"product-operational-w3d16qzn/job") if all(flags) else None
            result=advance(folder,a.cycle,a.followup,(a.python,a.job,a.database,a.catalog,a.repo,
                    a.number,a.head,a.review_id),consent=a.authorize_private_intelligence,dojo=dojo)
    except KeyboardInterrupt:
        result={"status":"cancelled","production_approved":False}
    except Exception as exc:
        result={"status":"incomplete","reason":type(exc).__name__,"production_approved":False}
    print(json.dumps(result,indent=2))
    return 0 if result["status"] in ("private_preview_verified","both_integrations_verified") else 2


if __name__=="__main__":
    raise SystemExit(main())
