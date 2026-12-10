"""Build one current workspace image and verify accepted synthetic R3 receipts.

The worker acceptance is an immutable historical input. Only archived synthetic
ordinary reports and bounded receipts enter the isolated container. No private
PR data, new scans, model calls, DefectDojo import or production cutover.
"""
import argparse
import json
import os
from pathlib import Path
import sys
import tempfile

from app.trusted_pr import worker_environment
from app.workspace_recovery import private_dir,private_file,file_identity
from app.product_receipt import validate
from benchmark.intelligence_preview import verify_archive
from benchmark.intelligence_bundle_matrix import accepted_reports
from benchmark.r3_worker_acceptance import baseline
from benchmark.product_cycle import read_doc,persist,release_gate,revision
from benchmark.semantic_acceptance import current_runtime
from benchmark.container_smoke import smoke
from benchmark.next_acceptance import failure

ACCEPTED="d671824c8026a0d0b8ef3bca5f181f7facffc7cb"


def require(ok,message):
    if not ok:
        raise ValueError(message)


def accepted_fixtures(operational,exact,recovered):
    old,files=baseline(exact,operational)
    recovered=private_dir(recovered)
    receipt=read_doc(recovered/"receipt.json")
    require(receipt["schema"]=="appsec.r3-worker-acceptance.v1"
            and receipt["engine_commit"]==ACCEPTED
            and receipt["status"]=="verified_r3_worker_workspace"
            and receipt["tests_total"]==152 and receipt["suites_passed"]==18
            and receipt["failed_suites"]==[] and receipt["production_approved"] is False
            and receipt["archive"]==verify_archive(recovered/"source",ACCEPTED)
            and receipt["replay"]==read_doc(recovered/"replay/receipt.json")
            and receipt["workspace"]==read_doc(recovered/"workspace/receipt.json"),
            "Expected accepted R3 recovery checkpoint")
    for name in ("receipt.json","replay/receipt.json","workspace/receipt.json"):
        path=private_file(recovered/name)
        files[path]=file_identity(path)
    reports,pipeline=accepted_reports(operational)
    fixtures={}
    require(receipt["replay"]["original_evidence_unchanged"] is True
            and all(receipt["replay"][k]==0 for k in ("model_requests","scanner_invocations","external_writes","automatic_decisions")),
            "Historical worker boundary differs")
    for role,(report,original,sha) in reports.items():
        path=private_file(recovered/"replay"/(role+"-intelligence.json"))
        envelope=read_doc(path)
        files[path]=file_identity(path)
        body,_=validate(envelope,report)
        previous=old[role]
        require(all(body[k]==original[k] for k in ("repo","commit","report_binding","bundle_sha256","catalog_sha256","snapshot")),
                "R3 receipt binding differs")
        latest={row["id"]:row["dependency_intelligence"] for row in body["cases"] if "dependency_intelligence" in row}
        prior={row["id"]:row["dependency_intelligence"] for row in previous["receipt"]["cases"] if "dependency_intelligence" in row}
        require(set(latest)==set(prior) and len(latest)==10 and
                all(x["status"]=="verified_assessment" and x["aggregate"]=="affected_range_match"
                    and x["review_required"] is True and x["applicability"]=="not_assessed"
                    and x["selection"]["exact_records"]==2
                    and x["selection"]["withdrawal_recovery"]["archive_unavailable"]==0
                    for x in latest.values()),"Accepted range evidence differs")
        require(sum(x["selection"]["withdrawal_recovery"]["verified_absent"] for x in latest.values())==20
                and sum(x["selection"]["source_status_counts"].get("affected_range_match",0) for x in latest.values())==18
                and sum(x["selection"]["source_status_counts"].get("unknown",0) for x in latest.values())==22
                and receipt["workspace"]["roles"][role]["historical_v2_preserved"] is True,
                "Historical source evidence differs")
        fixtures[role]={"report":report,"envelopes":[{"sha256":sha,"receipt":original},previous,envelope]}
    return fixtures,files,(reports,pipeline)


def execute(folder,operational,exact,recovered,*,consent=False,gate_dir=None):
    require(consent is True,"Explicit disposable build/download consent required")
    folder=private_dir(folder)
    candidate=revision()
    result={"schema":"appsec.r3-runtime-acceptance.v1","status":"incomplete",
            "engine_commit":candidate,"accepted_worker_commit":ACCEPTED,
            "output":str(folder),"production_approved":False,"service_cutover_performed":False,
            "new_scans":0,"model_requests":0,"external_writes":0,"new_dojo_requests":0}
    def check(name,fn):
        print("CHECK "+name,file=sys.stderr,flush=True)
        result["phase"]=name
        value=fn()
        persist(folder,name,value)
        result[name]=value
        return value
    try:
        print("CHECK historical R3 worker receipts",file=sys.stderr,flush=True)
        result["phase"]="accepted_worker"
        fixtures,files,history=accepted_fixtures(operational,exact,recovered)
        # The tested worker and deployed payload must be identical to the
        # accepted revision; only acceptance harness/docs may have changed.
        from benchmark.release_rehearsal import git,ROOT
        changed=set(git(ROOT,"diff","--name-only",ACCEPTED,candidate).decode().splitlines())
        allowed={"benchmark/container_smoke.py","benchmark/r3_runtime_acceptance.py",
                 "tests/test_container_smoke.py","docs/architecture/r3-runtime-acceptance.md"}
        require(changed<=allowed,"Worker or deployment changed; new intelligence acceptance required")
        result["historical_worker"]={"status":"verified","tests":152,"suites":18,"cases":20,
                                     "matched_source_evaluations":36,"unknown_source_evaluations":44}
        gate=check("gate",lambda:release_gate(folder,candidate,reuse=gate_dir))
        require(gate["status"]=="verified" and gate["verified_tests"]==329
                and gate["verified_suites"]==50,"Current full regression gate required")
        runtime=folder/"runtime";runtime.mkdir(mode=0o700)
        gate_path=Path(gate["gate_directory"])
        built=check("runtime",lambda:current_runtime(runtime,gate_path,candidate,consent=True))
        require(built["status"]=="verified_current_runtime","Current Docker smoke incomplete")
        image=built["image_id"]
        source=gate_path/"collaboration-recovery/restored.sqlite"
        identities={path:file_identity(path) for path in files}
        require(identities==files,"Historical evidence changed before container")
        for role,fixture in fixtures.items():
            value=check("r3_"+role,lambda:smoke(image,source,candidate,consent=True,r3_fixture=fixture))
            require(value["status"]=="verified" and value["r3_receipt_http"] is True
                    and value["r3_cases"]==10,"R3 actual HTTP probe incomplete")
        require(all(file_identity(path)==identity for path,identity in files.items())
                and accepted_reports(operational)==history and revision()==candidate,
                "Historical evidence or candidate changed")
        result.update(status="verified_r3_actual_http",phase="completed",image_id=image,
                      cases_verified=20,receipt_generations_per_revision=3,
                      historical_evidence_unchanged=True)
    except Exception as exc:
        result["failure"]=failure(exc)
    result["limitations"]=["synthetic_archived_scanner_artifacts_only",
                           "workspace_http_not_browser_rendering",
                           "worker_not_packaged_in_report_server",
                           "dependency_resolution_not_fully_locked",
                           "no_exploitability_or_production_verdict"]
    persist(folder,"receipt",result)
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("operational","exact-baseline","recovered"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--gate",type=Path,help="Reuse full current release gate only")
    p.add_argument("--authorize-disposable-build",action="store_true",required=True)
    p.add_argument("--allow-build-downloads",action="store_true",required=True)
    a=p.parse_args()
    os.umask(0o077)
    folder=Path(tempfile.mkdtemp(prefix="r3-runtime-acceptance-",
                                dir=private_dir(Path.home()/".penguin-experiments")))
    print("Evidence: "+str(folder),file=sys.stderr,flush=True)
    try:
        with worker_environment():
            result=execute(folder,a.operational,a.exact_baseline,a.recovered,
                           consent=a.authorize_disposable_build and a.allow_build_downloads,gate_dir=a.gate)
    except Exception as exc:
        result=failure(exc)|{"output":str(folder),"production_approved":False}
        persist(folder,"receipt",result)
    print(json.dumps(result,indent=2))
    return 0 if result["status"]=="verified_r3_actual_http" else 2


if __name__=="__main__":
    raise SystemExit(main())
