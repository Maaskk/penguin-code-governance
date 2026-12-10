"""Accept current opt-in R3 worker against fixtures and sealed scanner bundles.

No scanner invocation, model, DefectDojo request, workspace publication, or
new catalog acquisition. Archived operational inputs are synthetic, not the
private PR; an unknown assessment is not a failed test or a clean result.
"""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from app.trusted_pr import worker_environment
from app.workspace_recovery import private_dir
from benchmark.intelligence_preview import child_dependencies,materialize,verify_archive
from benchmark.next_acceptance import SUITES,failure
from benchmark.product_cycle import persist,read_doc,revision
from benchmark.release_rehearsal import ROOT,git


def require(ok,message):
    if not ok:
        raise ValueError(message)


def replay(folder,operational,catalog):
    from benchmark.intelligence_bundle_matrix import accepted_reports
    from app.product_runtime import run,hashfile,runtime_hash
    from app.product_receipt import build,validate
    from app.product_intelligence_runtime import POLICY
    folder=private_dir(folder)
    operational=private_dir(operational)
    reports,pipeline=accepted_reports(operational)
    physical=reports["introduced"][1]["catalog_sha256"]
    require(hashfile(catalog)==physical,"Sealed catalog bytes differ")
    roles={}
    for role,(report,old,_) in reports.items():
        path=operational/"job"/("review_"+role)
        result=run(path/"ordinary/bundle.zip",catalog,folder/(role+".sqlite"),
                   report["repo"],report["commit"],secret_bundle=path/"restricted/bundle.zip",
                   intelligence=True)
        require(result["status"]=="review_ready" and result["model_requests"]==0
                and result["fresh_scanner_runs"]==0 and result["contract"]["catalog_sha256"]==physical
                and result["contract"]["snapshot"]==old["snapshot"]
                and result["contract"]["runtime_sha256"]==runtime_hash(intelligence=True),
                "R3 worker did not complete")
        out=result["outputs"]
        evidence=out["A3_investigate"]["dependency_intelligence"]
        queue=out["A4_review"]["queue"]
        require(out["A4_review"]["automatic_decisions"]==0 and all(row["decision"] is None for row in queue)
                and {row["case"]:row["dependency_intelligence"] for row in queue if "dependency_intelligence" in row}==evidence
                and all(x["review_required"] is True and x["applicability"]=="not_assessed" for x in evidence.values()),
                "A4 dependency evidence differs")
        new=build(result)
        validate(new,report)
        v2=build(result,intelligence=True)
        validate(v2,report)
        persist(folder,role+"-intelligence",v2)
        require(new["receipt"]["report_binding"]==old["report_binding"],"Original report binding changed")
        completed=[x for x in evidence.values() if x["status"]=="verified_assessment"]
        require(completed and all(x["policy"]==POLICY and x["as_of"] is None for x in completed),
                "No nonempty exact R3 assessments")
        roles[role]={"selected_cases":len(queue),"dependency_cases":len(evidence),
                     "verified_assessments":len(completed),
                     "assessment_status_counts":dict(Counter(x["aggregate"] for x in completed)),
                     "tool_status_counts":dict(Counter(x["status"] for x in evidence.values())),
                     "exact_catalog_records":sum(x["catalog_records"] for x in completed),
                     "reason_counts":dict(sum((Counter(x["reason_counts"]) for x in completed),Counter())),
                     "a4_evidence_matched":True,"product_receipt_v1_valid":True,"product_receipt_v2_valid":True,
                     "automatic_decisions":0}
    require(accepted_reports(operational)==(reports,pipeline) and hashfile(catalog)==physical,
            "Historical scanner or catalog evidence changed")
    result={"schema":"appsec.r3-worker-replay.v1","status":"verified_archived_worker_replay",
            "roles":roles,"original_evidence_unchanged":True,"scanner_invocations":0,
            "model_requests":0,"external_writes":0,"automatic_decisions":0,
            "production_approved":False,"limitations":["synthetic_archived_scanner_artifacts",
            "exact_advisory_ids_only","no_workspace_r3_publication","no_exploitability_verdict"]}
    persist(folder,"receipt",result)
    return result


def accept(folder,python,operational,catalog):
    candidate=revision()
    result={"schema":"appsec.r3-worker-acceptance.v1","engine_commit":candidate,
            "status":"incomplete","output":str(folder),"production_approved":False}
    python=Path(python).absolute()
    require(all(x["matches"] for x in child_dependencies(python).values()),"R3 pins differ")
    stage=folder/"source"
    materialize(git(ROOT,"archive","--format=tar",candidate),stage)
    result["archive"]=verify_archive(stage,candidate)
    temp=folder/"tmp";temp.mkdir(mode=0o700)
    rows=[]
    with worker_environment():
        env=dict(os.environ,PYTHONPATH=str(stage),TMPDIR=str(temp),PYTHONDONTWRITEBYTECODE="1")
        for suite in (*SUITES,"test_admitted_intelligence","test_product_r3_runtime"):
            print("R3 WORKER "+suite,file=sys.stderr,flush=True)
            log=folder/(suite+".log")
            with log.open("xb") as stream:
                try:
                    rc=subprocess.run([str(python),"-m","unittest","discover","-s","tests",
                                       "-p",suite+".py","-v"],cwd=stage,env=env,stdout=stream,
                                       stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL,
                                       timeout=240,check=False).returncode
                except subprocess.TimeoutExpired:
                    rc=124
            require(log.stat().st_size<=4*1024*1024,"Test log exceeds budget")
            body=log.read_text(errors="replace")
            counts=re.findall(r"Ran (\d+) tests? in",body)
            tests=int(counts[-1]) if counts else 0
            rows.append({"suite":suite,"tests":tests,"passed":rc==0 and tests>0 and
                         body.rstrip().endswith("\nOK"),"exit_code":rc})
        result["tests_total"]=sum(x["tests"] for x in rows)
        result["suites_passed"]=sum(x["passed"] for x in rows)
        result["suites_total"]=len(rows)
        result["suites"]=rows
        result["failed_suites"]=[x["suite"] for x in rows if not x["passed"]]
        if result["tests_total"]!=146 or result["failed_suites"]:
            result["replay"]={"status":"blocked"}
            return result
        output=folder/"replay";output.mkdir(mode=0o700)
        log=folder/"replay.log"
        with log.open("xb") as stream:
            rc=subprocess.run([str(python),"-m","benchmark.r3_worker_acceptance",
                               "--replay-output",str(output),"--operational",str(Path(operational).absolute()),
                               "--catalog",str(Path(catalog).absolute()),"--authorize-r3-worker"],
                              cwd=stage,env=env,stdout=stream,stderr=subprocess.STDOUT,
                              stdin=subprocess.DEVNULL,timeout=1800,check=False).returncode
        if rc:
            result["replay"]={"status":"incomplete","exit_code":rc,"log":str(log)}
            return result
        value=read_doc(output/"receipt.json")
        require(value["status"]=="verified_archived_worker_replay" and value["production_approved"] is False
                and value["original_evidence_unchanged"] is True
                and all(value[k]==0 for k in ("scanner_invocations","model_requests","external_writes","automatic_decisions")),
                "R3 replay receipt differs")
        result["replay"]=value
    require(revision()==candidate,"Current engine changed during acceptance")
    result["status"]="verified_r3_worker"
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--python",type=Path)
    p.add_argument("--operational",type=Path,required=True)
    p.add_argument("--catalog",type=Path,required=True)
    p.add_argument("--replay-output",type=Path)
    p.add_argument("--authorize-r3-worker",action="store_true",required=True)
    a=p.parse_args()
    os.umask(0o077)
    if a.replay_output:
        try:
            with worker_environment():
                result=replay(a.replay_output,a.operational,a.catalog)
        except Exception as exc:
            result=failure(exc)
        print(json.dumps(result,indent=2))
        return 0 if result["status"]=="verified_archived_worker_replay" else 2
    require(a.python is not None,"Separate pinned interpreter required")
    folder=Path(tempfile.mkdtemp(prefix="r3-worker-acceptance-",
                                 dir=private_dir(Path.home()/".penguin-experiments")))
    print("Evidence: "+str(folder),file=sys.stderr,flush=True)
    try:
        result=accept(folder,a.python,a.operational,a.catalog)
    except Exception as exc:
        result=failure(exc)|{"output":str(folder),"production_approved":False}
    persist(folder,"receipt",result)
    print(json.dumps(result,indent=2))
    return 0 if result["status"]=="verified_r3_worker" else 2


if __name__=="__main__":
    raise SystemExit(main())
