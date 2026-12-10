"""Current semantic worker acceptance, source replay and optional new image.

Preserve earlier release and live Dojo evidence. New runtime uses only exact
tracked deployment blobs and the synthetic checkpoint. No production cutover,
new scanner run, new import, private export or reviewer decision.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from app.release_evidence import verify
from app.trusted_pr import worker_environment
from app.workspace_recovery import private_dir,file_identity,private_file
from benchmark.runtime_acceptance import build_context,build_command,docker_prefix
from benchmark.container_smoke import smoke,synthetic_database,IMAGE
from benchmark.product_cycle import persist,read_doc,release_gate,revision
from benchmark.resolution_acceptance import historical_gate
from benchmark.integration_readiness import verify_preview
from benchmark.semantic_replay import replay
from benchmark.semantic_fixture import fixture as semantic_fixture

HISTORICAL="fc0b28d24a113c26699926bbecbf645d782fcf47"


def require(ok,message):
    if not ok:
        raise ValueError(message)


def accepted_resolution(folder):
    from benchmark.product_pr import SUITES
    folder=private_dir(folder)
    doc=read_doc(folder/"receipt.json")
    require(doc["schema"]=="appsec.resolution-acceptance.v1"
            and doc["status"]=="verified_experiment" and doc["engine_commit"]==HISTORICAL
            and doc["production_approved"] is False,"Expected accepted resolution experiment")
    sealed=verify(folder/"gate",HISTORICAL,SUITES)
    require(sealed["tests_passed"]==304 and sealed["suites_passed"]==50,
            "Historical gate inventory differs")
    intel=doc["intelligence"]
    require(intel==read_doc(folder/"intelligence.json")
            and intel["status"]=="verified_resolution_experiment"
            and intel["engine_tests"]["tests"]==4 and intel["engine_tests"]["passed"] is True
            and intel["historical_assessments_replayed"]==2 and intel["scanner_advisory_assessments"]==20
            and intel["evidence_status_counts"]=={"affected_range_evidence_with_unknowns":20},
            "Accepted intelligence resolution differs")
    return {"status":"verified_historical_resolution","tests":304,"suites":50,
            "separate_intelligence_tests":4,"advisory_assessments":20,
            "affected_range_evidence_with_unknowns":20,"production_approved":False}


def current_runtime(folder,gate,candidate,*,consent=False,context=build_context,
                    docker=docker_prefix,probe=smoke,runner=subprocess.run):
    require(consent is True,"Explicit disposable build/download consent required")
    from benchmark.product_pr import SUITES
    require(revision()==candidate,"Clean current engine required")
    folder=private_dir(folder)
    gate=private_dir(gate)
    sealed=verify(gate,candidate,SUITES)
    require(sealed["release_rehearsal"]=="verified_packaged_python_rollback_rehearsal"
            and sealed["collaboration_recovery"]=="verified_synthetic_human_workflow",
            "Full current release gate required")
    source=private_file(gate/"collaboration-recovery/restored.sqlite",16*1024*1024)
    synthetic_database(source)
    original=file_identity(source)
    result={"schema":"appsec.current-runtime-acceptance.v1","status":"incomplete",
            "phase":"build_context","engine_commit":candidate,"accepted_tests":sealed["tests_passed"],
            "accepted_suites":sealed["suites_passed"],"production_approved":False,
            "service_cutover_performed":False,"build_performed":False,"model_requests":0}
    try:
        result["phase"]="synthetic_worker_fixture"
        fixture_dir=folder/"semantic-fixture"
        fixture_dir.mkdir(mode=0o700)
        fixture=semantic_fixture(fixture_dir,"synthetic/operational-fixture")
        result["fixture_receipt_sha256"]=fixture["envelope"]["sha256"]
        result["phase"]="build_context"
        result["context"]=context(folder/"context",commit=candidate)
        prefix=docker()
        iid=folder/"image.iid"
        result["phase"]="docker_build"
        env={k:v for k,v in os.environ.items() if k in ("PATH","HOME","TMPDIR","LANG","LC_ALL")}
        env["DOCKER_BUILDKIT"]="1"
        with (folder/"build.log").open("xb") as log:
            runner(build_command(prefix,folder/"context",iid,commit=candidate),env=env,
                   stdout=log,stderr=subprocess.STDOUT,check=True,timeout=900)
        image=iid.read_text().strip()
        require(IMAGE.fullmatch(image),"Full built image identity required")
        result.update(build_performed=True,image_id=image,phase="container_smoke")
        result["smoke"]=probe(image,source,candidate,consent=True,endpoint=prefix[-1],fixture=fixture)
        require(file_identity(source)==original,"Synthetic source changed")
        if result["smoke"]["status"]=="verified":
            result.update(status="verified_current_runtime",phase="completed")
        else:
            result["reason"]="RuntimeProbeIncomplete"
    except Exception as exc:
        result["reason"]=type(exc).__name__
    result["limitations"]=["synthetic_scanner_fixture_and_historical_workspace_only",
                           "dependency_resolution_not_fully_locked","no_production_cutover"]
    persist(folder,"receipt",result)
    return result


def run(folder,candidate,resolution,post,followup,review_args,*,build=False,
        historical_check=accepted_resolution,post_check=historical_gate,
        preview_check=verify_preview,gate_check=release_gate,replay_check=replay,
        runtime_check=current_runtime):
    folder=private_dir(folder)
    result={"schema":"appsec.semantic-acceptance.v1","status":"incomplete","engine_commit":candidate,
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
    accepted=check("resolution",lambda:historical_check(resolution))
    post_doc=check("post_integration",lambda:post_check(post))
    preview=check("preview",lambda:preview_check(followup))
    gate=check("gate",lambda:gate_check(folder,candidate))
    review=check("semantic_replay",lambda:replay_check(*review_args,consent=True))
    if build and gate["status"]=="verified":
        runtime=folder/"runtime"
        runtime.mkdir(mode=0o700)
        checked=check("runtime",lambda:runtime_check(runtime,Path(gate["gate_directory"]),candidate,consent=True))
    else:
        checked=result["runtime"]={"status":"blocked" if build else "not_requested"}
    ok=accepted["status"]=="verified_historical_resolution" and post_doc["status"]=="verified_historical_post_integration" and preview["status"]=="verified_historical_preview" and gate["status"]=="verified" and review["status"]=="verified_read_only_replay"
    if ok:
        result["status"]="verified" if checked["status"]=="verified_current_runtime" else (
            "runtime_pending" if build else "semantic_replay_verified_runtime_not_requested")
    if gate["status"]!="verified" and gate.get("gate_directory"):
        result["failed_suite_logs"]=[str(Path(gate["gate_directory"])/(name+".log"))
                                     for name in gate.get("failed_suites",[]) if name in __import__("benchmark.product_pr",fromlist=["SUITES"]).SUITES]
    result["limitations"]=["old_server_may_reject_new_observation_vocabulary",
                           "no_new_format_publication","no_production_cutover",
                           "historical_dojo_evidence_not_new_live_read","r2_preview_not_active_engine"]
    persist(folder,"receipt",result)
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("resolution","post-integration","followup","job","database","session"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--repo",required=True)
    p.add_argument("--number",type=int,required=True)
    p.add_argument("--head",required=True)
    p.add_argument("--review-id",required=True)
    p.add_argument("--authorize-source-replay",action="store_true",required=True)
    p.add_argument("--build-current-runtime",action="store_true")
    p.add_argument("--allow-build-downloads",action="store_true")
    a=p.parse_args()
    os.umask(0o077)
    try:
        require(a.build_current_runtime==a.allow_build_downloads,"Build and download consent must be paired")
        with worker_environment():
            state=private_dir(a.resolution.absolute().parent)
            folder=Path(tempfile.mkdtemp(prefix="semantic-acceptance-",dir=state))
            print("Evidence: "+str(folder),file=sys.stderr,flush=True)
            r=run(folder,revision(),a.resolution,a.post_integration,a.followup,
                  (a.job,a.database,a.session,a.repo,a.number,a.head,a.review_id),
                  build=a.build_current_runtime)
    except KeyboardInterrupt:
        r={"status":"cancelled","production_approved":False}
    except Exception as exc:
        r={"status":"incomplete","reason":type(exc).__name__,"production_approved":False}
    print(json.dumps(r,indent=2))
    return 0 if r["status"] in ("verified","semantic_replay_verified_runtime_not_requested") else 2


if __name__=="__main__":
    raise SystemExit(main())
