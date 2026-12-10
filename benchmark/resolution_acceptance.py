"""Consolidated continuation from accepted d9e28f9, no installation or new imports.

Verify exact historical release evidence, current offline regression gate,
unchanged deployment payload, and separately tested R2 alias experiment.
No current finding-state claim, private export, automatic decision or merge.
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

from app.release_evidence import verify
from app.trusted_pr import worker_environment
from app.workspace_recovery import private_dir
from benchmark.followup_acceptance import CANDIDATE,ENGINE
from benchmark.integration_readiness import verify_preview
from benchmark.intelligence_preview import materialize,verify_archive,validate_candidate,child_dependencies
from benchmark.operational_checkpoint import runtime_evidence
from benchmark.product_cycle import persist,read_doc,release_gate,revision
from benchmark.release_rehearsal import ROOT,git,blob
from benchmark.intelligence_resolution import historical_matrix
from benchmark.terminal_review import snapshot

HISTORICAL="d9e28f9ee937774852aba548cc4c0e27547e9cda"
WRAPPERS=("benchmark/intelligence_bundle_matrix.py","benchmark/intelligence_resolution.py",
          "benchmark/resolution_engine_vectors.py")


def require(ok,message):
    if not ok:
        raise ValueError(message)


def historical_gate(folder):
    from benchmark.product_pr import SUITES
    folder=private_dir(folder)
    matrix,receipt=historical_matrix(folder)
    suites=tuple(s for s in SUITES if s!="test_intelligence_resolution")
    require(len(suites)==49,"Unexpected historical suite inventory")
    sealed=verify(folder/"gate",HISTORICAL,suites)
    require(sealed["tests_passed"]==295 and sealed["suites_passed"]==49
            and sealed["release_rehearsal"]=="verified_packaged_python_rollback_rehearsal"
            and sealed["collaboration_recovery"]=="verified_synthetic_human_workflow",
            "Historical acceptance differs")
    outer=read_doc(folder/"receipt.json")
    dojo=outer["dojo"]
    require(dojo==read_doc(folder/"dojo.json") and dojo["status"]=="verified"
            and dojo["authenticated_live_history_rechecked"] is True
            and dojo["authenticated_history"]["records"]==6
            and dojo["authenticated_history"]["remote_reads"]==30
            and dojo["new_imports"]==dojo["new_scope_writes"]==0,
            "Historical Dojo receipt differs")
    return {"status":"verified_historical_post_integration","tests":295,"suites":49,
            "historical_dojo_history_records":6,"new_dojo_requests":0,
            "historical_matrix_assessments":receipt["assessment_count"],
            "historical_matrix_status_counts":receipt["assessment_status_counts"],
            "new_runtime_execution":False,"production_approved":False}


def experiment(folder,python,operational,catalog,historical,candidate):
    require(revision()==candidate,"Clean current engine required")
    require(all(r["matches"] for r in child_dependencies(python).values()),"Pinned interpreter required")
    validate_candidate(CANDIDATE,ENGINE)
    stage=folder/"source"
    materialize(git(ROOT,"archive","--format=tar",CANDIDATE),stage)
    archive=verify_archive(stage,CANDIDATE)
    require(archive["files_verified"]==493,"Candidate archive identity differs")
    hashes={}
    for path in WRAPPERS:
        # The existing accepted matrix source remains identical; all new
        # wrapper bytes come from the clean current platform commit.
        data=blob(ROOT,HISTORICAL if path==WRAPPERS[0] else candidate,path)
        destination=stage/("tests/test_resolution_engine.py" if path==WRAPPERS[2] else path)
        with destination.open("xb") as f:
            f.write(data)
        hashes[path]=hashlib.sha256(data).hexdigest()
    output=folder/"resolution"
    output.mkdir(mode=0o700)
    interpreter=str(Path(python).absolute())
    result={"status":"incomplete","candidate_commit":CANDIDATE,"archive":archive,
            "wrapper_hashes":hashes,"production_approved":False}
    with worker_environment():
        env=dict(os.environ,PYTHONPATH=str(stage),PYTHONDONTWRITEBYTECODE="1")
        log=folder/"resolution-engine-tests.log"
        with log.open("xb") as f:
            code=subprocess.run([interpreter,"-m","unittest","discover","-s","tests",
                                 "-p","test_resolution_engine.py","-v"],cwd=stage,env=env,
                                stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT,
                                timeout=180,check=False).returncode
        raw=log.read_bytes()
        require(0<len(raw)<=1024*1024,"Test log exceeds budget")
        text=raw.decode("utf-8",errors="replace")
        passed=code==0 and re.findall(r"^Ran (\d+) tests? in ",text,re.M)==["4"] and text.rstrip().endswith("\nOK")
        result["engine_tests"]={"tests":4 if passed else None,"passed":passed,"exit_code":code,
                                "sha256":hashlib.sha256(raw).hexdigest(),"log":str(log)}
        if not passed:
            result["phase"]="isolated_engine_tests"
            return result
        cmd=[interpreter,"-m","benchmark.intelligence_resolution",
             "--operational",str(Path(operational).absolute()),"--catalog",str(Path(catalog).absolute()),
             "--historical",str(Path(historical).absolute()),"--output",str(output),
             "--authorize-synthetic-assessment"]
        p=subprocess.run(cmd,cwd=stage,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL,timeout=1200,check=False)
    require(0<len(p.stdout)<=2*1024*1024,"Unexpected experiment output")
    doc=json.loads(p.stdout)
    if p.returncode or doc.get("status")!="verified_resolution_experiment":
        result.update(phase="resolution_experiment",exit_code=p.returncode,
                      reason=doc.get("reason") if doc.get("reason") in
                      ("ValueError","KeyError","TypeError","OSError","FileNotFoundError","OperationalError",
                       "ImportError","ModuleNotFoundError") else "ChildIncomplete")
        return result
    require(doc==read_doc(output/"receipt.json") and doc["schema"]=="appsec.intelligence-resolution.v1"
            and doc["historical_assessments_replayed"]==2 and doc["original_evidence_unchanged"] is True
            and doc["catalog_checked"] is True and doc["production_approved"] is False
            and all(doc[k]==0 for k in ("automatic_decisions","model_requests","scanner_invocations","external_writes")),
            "Resolution receipt differs")
    result.update(status="verified_resolution_experiment",phase="completed",receipt_directory=str(output),
                  historical_assessments_replayed=doc["historical_assessments_replayed"],
                  scanner_advisory_assessments=doc["scanner_advisory_assessments"],
                  evidence_status_counts=doc["evidence_status_counts"],
                  original_reason_counts=doc["original_reason_counts"],enriched_reason_counts=doc["enriched_reason_counts"],
                  revisions={role:{"advisories":len(rows),
                      "exact_records":sum(r["exact_records"] for r in rows),
                      "accepted_alias_records":sum(r["selection"]["accepted_alias_records"] for r in rows),
                      "evidence_status_counts":{k:sum(r["summary"]["evidence_status"]==k for r in rows)
                          for k in sorted({r["summary"]["evidence_status"] for r in rows})}}
                      for role,rows in doc["revisions"].items()})
    return result


def run(folder,candidate,historical,followup,operational,catalog,python,runtime_args,*,
        review_args=None,history_check=historical_gate,gate_check=release_gate,preview_check=verify_preview,
        runtime_check=runtime_evidence,experiment_check=experiment,review_check=snapshot):
    folder=private_dir(folder)
    result={"schema":"appsec.resolution-acceptance.v1","status":"incomplete","engine_commit":candidate,
            "output":str(folder),"production_approved":False,"browser_required":False,
            "new_imports":0,"new_dojo_requests":0,"model_requests":0,"private_report_exports":0}
    def check(name,fn):
        print("CHECK "+name,file=sys.stderr,flush=True)
        try:
            value=fn()
        except Exception as exc:
            value={"status":"incomplete","reason":type(exc).__name__}
        persist(folder,name,value)
        result[name]=value
        return value
    history=check("historical",lambda:history_check(historical))
    gate=check("gate",lambda:gate_check(folder,candidate))
    preview=check("preview",lambda:preview_check(followup))
    runtime=check("runtime",lambda:runtime_check(*runtime_args,candidate))
    if review_args is not None:
        def review():
            doc=review_check(*review_args)
            ordinary=doc["reports"]["ordinary"]
            return {"status":doc["status"],"session_human_events":doc["session_human_events"],
                    "current_decision_counts":ordinary["current_decision_counts"],
                    "routing_diagnostics":ordinary["routing_diagnostics"],
                    "source_unchanged":doc["source_unchanged"],"session_unchanged":doc["session_unchanged"]}
        check("review",review)
    if history["status"]=="verified_historical_post_integration" and preview["status"]=="verified_historical_preview":
        stage=folder/"intelligence"
        stage.mkdir(mode=0o700)
        intel=check("intelligence",lambda:experiment_check(stage,python,operational,catalog,historical,candidate))
    else:
        intel=result["intelligence"]={"status":"blocked"}
    review_ok=review_args is None or result["review"]["status"]=="verified_read_only"
    if review_ok and gate["status"]=="verified" and runtime["status"]=="verified_unchanged_deployment_payload" and intel["status"]=="verified_resolution_experiment":
        result["status"]="verified_experiment"
    result["limitations"]=["historical_dojo_receipt_not_current_finding_state",
                           "historical_runtime_reuse","intelligence_preview_not_active_engine",
                           "no_complete_feed_acceptance","no_production_cutover"]
    persist(folder,"receipt",result)
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("historical","followup","operational","catalog","python","runtime-gate","runtime-receipt"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--image-id",required=True)
    p.add_argument("--authorize-synthetic-assessment",action="store_true",required=True)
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
                "Complete private review scope and consent required")
        with worker_environment():
            state=private_dir(a.historical.absolute().parent)
            folder=Path(tempfile.mkdtemp(prefix="resolution-acceptance-",dir=state))
            print("Evidence: "+str(folder),file=sys.stderr,flush=True)
            result=run(folder,revision(),a.historical,a.followup,a.operational,a.catalog,a.python,
                       (a.runtime_gate,a.runtime_receipt,a.image_id),
                       review_args=review_args if a.authorize_private_review else None)
    except KeyboardInterrupt:
        result={"status":"cancelled","production_approved":False}
    except Exception as exc:
        result={"status":"incomplete","reason":type(exc).__name__,"production_approved":False}
    print(json.dumps(result,indent=2))
    return 0 if result["status"]=="verified_experiment" else 2


if __name__=="__main__":
    raise SystemExit(main())
