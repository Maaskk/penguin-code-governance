"""Consolidated next acceptance after the successful real Dojo installation.

Fresh platform gate, historical intelligence log recheck, existing Dojo receipt
and runtime audit, and nonempty dependency-bundle assessment attempt. No new
imports, scope writes, scans, installs or private export. Optional separately
authorized local token acquisition permits GET-only history rechecking.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from app.trusted_pr import worker_environment
from app.workspace_recovery import private_dir
from benchmark.dojo_receipt_audit import audit
from benchmark.integration_readiness import verify_preview
from benchmark.intelligence_preview import (materialize,verify_archive,validate_candidate,
                                           child_dependencies)
from benchmark.followup_acceptance import CANDIDATE,ENGINE
from benchmark.product_cycle import persist,read_doc,release_gate,revision
from benchmark.release_rehearsal import ROOT,git,blob
from benchmark.terminal_review import snapshot

MAX_OUTPUT=2*1024*1024
WRAPPER="benchmark/intelligence_bundle_matrix.py"


def require(ok,message):
    if not ok:
        raise ValueError(message)


def synthetic_assessment(folder,python,operational,catalog,candidate):
    require(revision()==candidate,"Clean current engine required")
    require(all(r["matches"] for r in child_dependencies(python).values()),"Dependency pins differ")
    validate_candidate(CANDIDATE,ENGINE)
    stage=folder/"source"
    materialize(git(ROOT,"archive","--format=tar",CANDIDATE),stage)
    verified=verify_archive(stage,CANDIDATE)
    require(verified["files_verified"]==493,"Unexpected accepted candidate file inventory")
    wrapper=blob(ROOT,candidate,WRAPPER)
    # A new explicitly versioned wrapper alongside the immutable candidate; no
    # original archive file is overwritten or replaced.
    with (stage/WRAPPER).open("xb") as f:
        f.write(wrapper)
    output=folder/"matrix"
    output.mkdir(mode=0o700)
    cmd=[str(Path(python).absolute()),"-m","benchmark.intelligence_bundle_matrix",
         "--operational",str(Path(operational).absolute()),"--catalog",str(Path(catalog).absolute()),
         "--output",str(output),"--authorize-synthetic-assessment"]
    with worker_environment():
        p=subprocess.run(cmd,cwd=stage,env=dict(os.environ,PYTHONPATH=str(stage),
                         PYTHONDONTWRITEBYTECODE="1"),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL,timeout=1200,check=False)
    require(0<len(p.stdout)<=MAX_OUTPUT,"Assessment result exceeds budget")
    result=json.loads(p.stdout)
    metadata={"status":"incomplete","candidate_commit":CANDIDATE,"archive":verified,
              "wrapper_sha256":hashlib.sha256(wrapper).hexdigest(),"exit_code":p.returncode}
    if p.returncode or result.get("status") not in ("verified_nonempty_assessment","no_assessable_exact_links"):
        reason=result.get("reason")
        metadata["reason"]=reason if reason in ("ValueError","KeyError","TypeError","OSError",
                       "FileNotFoundError","OperationalError","ImportError","ModuleNotFoundError") else "ChildIncomplete"
        return metadata
    require(result==read_doc(output/"receipt.json") and result["schema"]=="appsec.intelligence-bundle-matrix.v1"
            and result["production_approved"] is False and result["original_bundles_unchanged"] is True
            and all(result[k]==0 for k in ("model_requests","scanner_invocations","external_writes","automatic_decisions")),
            "Matrix receipt differs")
    metadata.update(status=result["status"],assessment_count=result["assessment_count"],
                    catalog_checked=result["catalog_checked"],
                    durable_stage_bindings_verified=result["durable_stage_bindings_verified"],
                    assessment_status_counts=result["assessment_status_counts"],
                    comparison=result["comparison"],receipt_directory=str(output),
                    revisions={role:{k:r[k] for k in ("components","native_observations","candidate_links",
                                          "candidate_components","deferred_components")}
                               for role,r in result["revisions"].items()})
    return metadata


def run(folder,candidate,followup,dojo_directory,dojo_project,operational,catalog,python,*,
        authorize_token=False,review_args=None,gate_check=release_gate,preview_check=verify_preview,
        dojo_check=audit,matrix_check=synthetic_assessment,review_check=snapshot):
    folder=private_dir(folder)
    result={"schema":"appsec.post-integration.v1","status":"incomplete","engine_commit":candidate,
            "output":str(folder),"production_approved":False,"browser_required":False,
            "new_imports":0,"new_scope_writes":0,"model_requests":0,"private_report_exports":0}
    def check(name,fn):
        print("CHECK "+name,flush=True,file=sys.stderr)
        try:
            value=fn()
        except Exception as exc:
            value={"status":"incomplete","reason":type(exc).__name__}
        persist(folder,name,value)
        result[name]=value
        return value
    gate=check("gate",lambda:gate_check(folder,candidate))
    preview=check("preview",lambda:preview_check(followup))
    if review_args is not None:
        def review():
            doc=review_check(*review_args)
            ordinary=doc["reports"]["ordinary"]
            return {"status":doc["status"],"workspace_review_id":doc["workspace_review_id"],
                    "session_human_events":doc["session_human_events"],
                    "ordinary_scanner_cases":ordinary["workspace_scanner_cases"],
                    "current_decision_counts":ordinary["current_decision_counts"],
                    "triage_queue":ordinary["triage_queue"],"source_unchanged":doc["source_unchanged"],
                    "session_unchanged":doc["session_unchanged"]}
        check("review",review)
    dojo=check("dojo",lambda:dojo_check(dojo_directory,dojo_project,Path(operational)/"job",runtime=True,
                                        authorize_token=authorize_token))
    if preview["status"]=="verified_historical_preview":
        matrix_folder=folder/"intelligence"
        matrix_folder.mkdir(mode=0o700)
        matrix=check("intelligence",lambda:matrix_check(matrix_folder,python,operational,catalog,candidate))
    else:
        matrix=result["intelligence"]={"status":"blocked"}
    result["platform_gate_verified"]=gate["status"]=="verified"
    result["live_dojo_receipt_verified"]=dojo["status"]=="verified"
    result["positive_dependency_assessment_verified"]=matrix["status"]=="verified_nonempty_assessment"
    review_ok=review_args is None or result["review"]["status"]=="verified_read_only"
    if review_ok and all(result[k] for k in ("platform_gate_verified","live_dojo_receipt_verified","positive_dependency_assessment_verified")):
        result["status"]="verified"
    elif result["platform_gate_verified"] and result["live_dojo_receipt_verified"] and review_ok:
        result["status"]="intelligence_pending"
    result["limitations"]=["intelligence_preview_not_active_engine","local_evidence_not_attestation",
                           "no_production_cutover","no_current_finding_state_claim"]
    if not dojo.get("authenticated_live_history_rechecked"):
        result["limitations"].append("no_new_authenticated_live_history_read")
    persist(folder,"receipt",result)
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("followup","dojo-directory","operational","catalog","python"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--dojo-project",required=True)
    p.add_argument("--authorize-synthetic-assessment",action="store_true",required=True)
    p.add_argument("--authorize-local-admin-token",action="store_true")
    for name in ("review-job","review-database","review-session"):
        p.add_argument("--"+name,type=Path)
    p.add_argument("--review-repo")
    p.add_argument("--review-number",type=int)
    p.add_argument("--review-head")
    p.add_argument("--review-id")
    p.add_argument("--authorize-private-review",action="store_true")
    a=p.parse_args()
    os.umask(0o077)
    try:
        review_args=(a.review_job,a.review_database,a.review_session,a.review_repo,a.review_number,
                     a.review_head,a.review_id)
        require((all(x is not None for x in review_args) and a.authorize_private_review)
                or (all(x is None for x in review_args) and not a.authorize_private_review),
                "Complete private review scope and explicit authorization required")
        with worker_environment():
            state=private_dir(a.followup.absolute().parent)
            candidate=revision()
            folder=Path(tempfile.mkdtemp(prefix="post-integration-",dir=state))
            print("Evidence: "+str(folder),flush=True,file=sys.stderr)
            result=run(folder,candidate,a.followup,a.dojo_directory,a.dojo_project,a.operational,a.catalog,a.python,
                       authorize_token=a.authorize_local_admin_token,
                       review_args=review_args if a.authorize_private_review else None)
    except KeyboardInterrupt:
        result={"status":"cancelled","production_approved":False}
    except Exception as exc:
        result={"status":"incomplete","reason":type(exc).__name__,"production_approved":False}
    print(json.dumps(result,indent=2))
    return 0 if result["status"]=="verified" else 2


if __name__=="__main__":
    raise SystemExit(main())
