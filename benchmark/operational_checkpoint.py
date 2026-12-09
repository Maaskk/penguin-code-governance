"""Join prior successful runtime evidence and real PR collaboration rehearsal.

The runtime receipt is trusted local evidence, not signed attestation. Exact
Dockerfile and payload equality allow reuse only for unchanged deployment code.
No new Docker build/run, external calls, scanners or genuine review decisions.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re

from app.workspace_recovery import private_file
from benchmark.runtime_acceptance import ACCEPTED, accepted_input
from benchmark.release_rehearsal import ROOT, blob, copy_sources
from benchmark.container_smoke import expected_payload, IMAGE
from benchmark.real_pr_review import drill


def require(ok,message):
    if not ok:
        raise ValueError(message)


def runtime_evidence(gate,receipt_path,image,candidate,*,root=ROOT):
    require(isinstance(image,str) and IMAGE.fullmatch(image)
            and isinstance(candidate,str) and re.fullmatch(r"[0-9a-f]{40}",candidate),
            "Exact image and candidate identities required")
    _,_,source_hash=accepted_input(gate)
    path=private_file(receipt_path,64*1024)
    raw=path.read_bytes()
    require(len(raw)<=64*1024,"Runtime receipt exceeds budget")
    receipt=json.loads(raw)
    require(receipt["schema"]=="appsec.runtime-acceptance.v1"
            and receipt["status"]=="verified" and receipt["phase"]=="completed"
            and receipt["engine_commit"]==ACCEPTED and receipt["accepted_tests"]==212
            and receipt["accepted_suites"]==39 and receipt["source_sha256"]==source_hash
            and receipt["image_id"]==image and receipt["production_approved"] is False
            and receipt["service_cutover_performed"] is False and receipt["model_requests"]==0,
            "Accepted runtime receipt differs")
    smoke=receipt["smoke"]
    require(smoke["schema"]=="appsec.container-smoke.v1" and smoke["status"]=="verified"
            and smoke["engine_commit"]==ACCEPTED and smoke["image_id"]==image
            and smoke["events_before"]==8 and smoke["events_after"]==9
            and all(smoke[k] is True for k in ("actual_http","source_unchanged","cross_scope_denied",
                                             "viewer_write_denied","stale_edit_rejected"))
            and smoke["production_approved"] is False and smoke["downloads"]==smoke["external_writes"]==0,
            "Actual HTTP smoke evidence differs")
    old_dockerfile=blob(root,ACCEPTED,"deploy/Dockerfile")
    require(old_dockerfile==blob(root,candidate,"deploy/Dockerfile"),
            "Candidate Dockerfile changed; new runtime acceptance required")
    old=expected_payload(ACCEPTED,root)
    require(old==expected_payload(candidate,root) and smoke["files_verified"]==len(old),
            "Candidate deployment payload changed; new runtime acceptance required")
    if receipt["build_performed"] is True:
        context=receipt["context"]
        size=len(old_dockerfile)+sum(len(blob(root,ACCEPTED,p))
                                    for p in copy_sources(old_dockerfile.decode("utf-8")))
        require(context=={"files":len(old)+1,"bytes":size,
                          "dockerfile_sha256":hashlib.sha256(old_dockerfile).hexdigest()},
                "Build context receipt differs")
    else:
        require(receipt["build_performed"] is False,"Invalid build receipt flag")
    require(path.read_bytes()==raw,"Runtime receipt changed during verification")
    return {"status":"verified_unchanged_deployment_payload","runtime_engine_commit":ACCEPTED,
            "candidate_commit":candidate,"image_id":image,"files_verified":len(old),
            "runtime_receipt_sha256":hashlib.sha256(raw).hexdigest(),
            "actual_http_previously_verified":True,"new_container_runs":0,
            "image_availability_checked":False,"production_approved":False,
            "limitations":["local_receipt_not_attestation","dependency_resolution_not_fully_locked",
                           "not_new_candidate_runtime_execution","no_service_cutover"]}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--accepted-gate",type=Path,required=True)
    p.add_argument("--runtime-receipt",type=Path,required=True)
    p.add_argument("--image-id",required=True)
    p.add_argument("--candidate",required=True)
    p.add_argument("--job",type=Path,required=True)
    p.add_argument("--database",type=Path,required=True)
    p.add_argument("--repo",required=True)
    p.add_argument("--number",type=int,required=True)
    p.add_argument("--head",required=True)
    p.add_argument("--review-id",required=True)
    p.add_argument("--authorize-disposable-review",action="store_true",required=True)
    a=p.parse_args()
    os.umask(0o077)
    result={"schema":"appsec.operational-checkpoint.v1","status":"incomplete",
            "phase":"runtime_evidence","production_approved":False}
    try:
        result["runtime"]=runtime_evidence(a.accepted_gate,a.runtime_receipt,a.image_id,a.candidate)
        result["phase"]="real_pr_review"
        result["review"]=drill(a.job,a.database,a.repo,a.number,a.head,a.review_id,
                               consent=a.authorize_disposable_review)
        require(result["review"]["status"]=="verified","Review rehearsal incomplete")
        result["phase"]="completed"
        result["status"]="verified"
        result["limitations"]=["not_production_approval","live_defectdojo_pending",
                               "no_genuine_human_triage","hamza_intelligence_integration_pending"]
    except Exception as exc:
        result["reason"]=type(exc).__name__
    print(json.dumps(result,indent=2))
    return 0 if result["status"]=="verified" else 2


if __name__=="__main__":
    raise SystemExit(main())
