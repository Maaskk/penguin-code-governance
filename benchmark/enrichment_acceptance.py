"""Accept the new private copy against the previously verified semantic runtime.

No new image build, scan, model request, DefectDojo operation or service cutover.
The new copy remains separate from the human-review session and original job.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile

from app.release_evidence import verify
from app.workspace_recovery import private_dir,private_file,file_identity
from app.trusted_pr import worker_environment
from benchmark.container_smoke import expected_payload,IMAGE
from benchmark.release_rehearsal import ROOT,blob,copy_sources
from benchmark.product_cycle import persist,read_doc,release_gate,revision
from benchmark.enriched_review import enrich

ACCEPTED="681fbd997d152e562c4272b0893e3bd6233b082a"


def require(ok,message):
    if not ok:
        raise ValueError(message)


def accepted_semantics(folder,candidate,*,root=ROOT):
    from benchmark.product_pr import SUITES
    folder=private_dir(folder)
    doc=read_doc(folder/"receipt.json")
    require(doc["schema"]=="appsec.semantic-acceptance.v1" and doc["status"]=="verified"
            and doc["engine_commit"]==ACCEPTED and doc["production_approved"] is False,
            "Expected accepted semantic checkpoint")
    sealed=verify(folder/"gate",ACCEPTED,SUITES)
    require(sealed["tests_passed"]==318 and sealed["suites_passed"]==50,
            "Historical suite inventory differs")
    replay=doc["semantic_replay"]
    require(replay==read_doc(folder/"semantic_replay.json")
            and replay["status"]=="verified_read_only_replay"
            and replay["current_counts"]=={"syntactic_observation":6}
            and replay["newly_observed_cases"]==5 and len(replay["cases"])==6
            and replay["original_evidence_unchanged"] is True and replay["session_unchanged"] is True
            and all(r["selected_blob_verified"] and r["verified_citations"]==1 for r in replay["cases"]),
            "Historical semantic replay differs")
    runtime=doc["runtime"]
    path=private_file(folder/"runtime/receipt.json",64*1024)
    identity=file_identity(path)
    require(runtime==read_doc(path) and runtime==read_doc(folder/"runtime.json")
            and runtime["schema"]=="appsec.current-runtime-acceptance.v1"
            and runtime["status"]=="verified_current_runtime" and runtime["phase"]=="completed"
            and runtime["engine_commit"]==ACCEPTED and runtime["accepted_tests"]==318
            and runtime["accepted_suites"]==50 and runtime["build_performed"] is True
            and runtime["service_cutover_performed"] is False and runtime["production_approved"] is False
            and IMAGE.fullmatch(runtime["image_id"]),"Historical runtime differs")
    smoke=runtime["smoke"]
    require(smoke["status"]=="verified" and smoke["engine_commit"]==ACCEPTED
            and smoke["image_id"]==runtime["image_id"] and smoke["semantic_cases"]==4
            and smoke["events_before"]==8 and smoke["events_after"]==9
            and smoke["synthetic_receipt_sha256"]==runtime["fixture_receipt_sha256"]
            and all(smoke[k] is True for k in ("actual_http","semantic_receipt_http","semantic_receipt_idempotent",
                 "historical_receipts_readable","semantic_publisher_denied","semantic_cross_scope_denied",
                 "source_unchanged","cross_scope_denied","viewer_write_denied","stale_edit_rejected"))
            and smoke["production_approved"] is False and smoke["downloads"]==smoke["external_writes"]==0,
            "Historical actual HTTP evidence differs")
    dockerfile=blob(root,ACCEPTED,"deploy/Dockerfile")
    payload=expected_payload(ACCEPTED,root)
    require(dockerfile==blob(root,candidate,"deploy/Dockerfile")
            and payload==expected_payload(candidate,root) and len(payload)==smoke["files_verified"]==23,
            "Deployment payload changed; fresh runtime acceptance required")
    size=len(dockerfile)+sum(len(blob(root,ACCEPTED,p)) for p in copy_sources(dockerfile.decode("utf-8")))
    require(runtime["context"]=={"files":24,"bytes":size,"dockerfile_sha256":hashlib.sha256(dockerfile).hexdigest()}
            and file_identity(path)==identity,"Build context receipt differs")
    return {"status":"verified_unchanged_deployment_payload","historical_engine_commit":ACCEPTED,
            "candidate_commit":candidate,"historical_tests":318,"historical_suites":50,
            "image_id":runtime["image_id"],"files_verified":23,"runtime_receipt_sha256":identity["sha256"],
            "actual_http_previously_verified":True,"new_container_runs":0,"image_availability_checked":False,
            "workspace_review_id":replay["workspace_review_id"],"head":replay["head"],
            "original_receipt_sha256":replay["original_receipt_sha256"],
            "production_approved":False}


def run(folder,candidate,accepted,args,*,historical_check=accepted_semantics,gate_check=release_gate,enrich_check=enrich):
    folder=private_dir(folder)
    result={"schema":"appsec.enrichment-acceptance.v1","status":"incomplete","engine_commit":candidate,
            "output":str(folder),"production_approved":False,"browser_required":False,
            "new_imports":0,"new_dojo_requests":0,"new_container_runs":0,"model_requests":0,"private_report_exports":0}
    def check(name,fn):
        print("CHECK "+name,file=sys.stderr,flush=True)
        try:
            doc=fn()
        except Exception as exc:
            from benchmark.next_acceptance import failure
            doc=failure(exc)
        persist(folder,name,doc)
        result[name]=doc
        return doc
    prior=check("historical",lambda:historical_check(accepted,candidate))
    gate=check("gate",lambda:gate_check(folder,candidate))
    if prior["status"]=="verified_unchanged_deployment_payload" and gate["status"]=="verified":
        def publish():
            require(prior["workspace_review_id"]==args[-1] and prior["head"]==args[-2],
                    "Requested PR differs from accepted semantic replay")
            copy=folder/"enriched"
            copy.mkdir(mode=0o700)
            doc=enrich_check(copy,*args,consent=True)
            require(doc["status"]=="verified_local_copy"
                    and doc["original_receipt_sha256"]==prior["original_receipt_sha256"]
                    and doc["matched_replay_cases"]==doc["semantic_observations"]==6
                    and doc["historical_receipts_preserved"]==2 and doc["new_receipts"]==1
                    and all(doc[k] is True for k in ("source_unchanged","session_unchanged","catalog_unchanged"))
                    and all(doc[k]==0 for k in ("scanner_invocations","model_requests","external_writes","automatic_decisions")),
                    "Enriched local copy differs")
            return doc
        review=check("review",publish)
    else:
        review=result["review"]={"status":"blocked"}
    if review["status"]=="verified_local_copy":
        result["status"]="verified"
    if gate.get("status")!="verified" and gate.get("gate_directory"):
        from benchmark.product_pr import SUITES
        result["failed_suite_logs"]=[str(Path(gate["gate_directory"])/(s+".log"))
                                     for s in gate.get("failed_suites",[]) if s in SUITES]
    result["limitations"]=["trusted_local_evidence_not_attestation","no_new_runtime_execution",
                           "new_copy_not_active_session","r2_not_active_engine","no_production_cutover"]
    persist(folder,"receipt",result)
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("accepted-semantic","job","database","session"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--repo",required=True)
    p.add_argument("--number",type=int,required=True)
    p.add_argument("--head",required=True)
    p.add_argument("--review-id",required=True)
    p.add_argument("--authorize-local-copy-publication",action="store_true",required=True)
    a=p.parse_args()
    os.umask(0o077)
    try:
        with worker_environment():
            folder=Path(tempfile.mkdtemp(prefix="enrichment-acceptance-",dir=private_dir(a.session.absolute().parent)))
            print("Evidence: "+str(folder),file=sys.stderr,flush=True)
            doc=run(folder,revision(),a.accepted_semantic,
                    (a.job,a.database,a.session,a.repo,a.number,a.head,a.review_id))
    except KeyboardInterrupt:
        doc={"status":"cancelled","production_approved":False}
    except Exception as exc:
        doc={"status":"incomplete","reason":type(exc).__name__,"production_approved":False}
    print(json.dumps(doc,indent=2))
    return 0 if doc["status"]=="verified" else 2


if __name__=="__main__":
    raise SystemExit(main())
