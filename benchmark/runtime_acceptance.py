"""Build the already accepted Penguin revision from exact tracked blobs, then smoke it.

Default is a local evidence check only. Building requires explicit consent for
possible registry, apt and pip downloads. Never deploys or touches existing
services, volumes or tags. Build inputs exclude the working tree and credentials.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from app.release_evidence import verify
from app.workspace_recovery import private_dir, file_identity
from app.dojo_preflight import local_socket, run_command
from benchmark.release_rehearsal import blob, copy_sources, MAX_TOTAL, ROOT
from benchmark.container_smoke import smoke, synthetic_database, IMAGE

ACCEPTED="a2c8528bb168e6011018857c7e0c36a6aedd166a"
SUITES=tuple("test_"+s for s in (
    "container_smoke","pr_readiness","compact_summary","release_rehearsal",
    "dojo_config_guard","dojo_preflight","workspace_recovery","trusted_pr",
    "release_evidence","dojo_http","dojo_pilot","pr_secret_scope","pr_remote",
    "pull_request","ci_status","product_dojo","operational_pipeline",
    "product_investigation","sql_read_flow","product_review_api","integration_api",
    "workspace_api","dependency_correlation","provider_gateway","product_runtime",
    "durable_workflow","dependency_inventory","product_scanners","catalog_api",
    "audit","source_evidence","bundle","review","gitleaks_scan","vulnerability_metadata",
    "defectdojo_adapter","defectdojo_scope","defectdojo_reconcile","accounts"))


def require(ok,message):
    if not ok:
        raise ValueError(message)


def accepted_input(gate):
    gate=private_dir(gate)
    receipt=verify(gate,ACCEPTED,SUITES)
    require(receipt["tests_passed"]==212 and receipt["suites_passed"]==39
            and receipt["release_rehearsal"]=="verified_packaged_python_rollback_rehearsal"
            and receipt["collaboration_recovery"]=="verified_synthetic_human_workflow",
            "Expected accepted checkpoint missing")
    source=gate/"collaboration-recovery/restored.sqlite"
    # This is a trusted local synthetic checkpoint, not independent provenance.
    raw=synthetic_database(source)
    return gate,source,hashlib.sha256(raw).hexdigest()


def build_context(destination,root=ROOT,*,commit=ACCEPTED):
    destination=Path(destination)
    destination.mkdir(mode=0o700)
    require(isinstance(commit,str) and re.fullmatch(r"[0-9a-f]{40}",commit),"Exact build revision required")
    dockerfile=blob(root,commit,"deploy/Dockerfile")
    paths=copy_sources(dockerfile.decode("utf-8"))
    files={"deploy/Dockerfile":dockerfile}
    for path in paths:
        files[path]=blob(root,commit,path)
    require(sum(map(len,files.values()))<=MAX_TOTAL,"Build context exceeds budget")
    for name,data in files.items():
        p=destination/name
        p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        with p.open("xb") as f:
            f.write(data)
        # Docker COPY preserves file modes. The enclosing private directories
        # protect these exact tracked blobs on the host; packaged code must
        # be readable by the declared nonroot service user inside the image.
        p.chmod(0o644)
    return {"files":len(files),"bytes":sum(map(len,files.values())),
            "dockerfile_sha256":hashlib.sha256(dockerfile).hexdigest()}


def docker_prefix():
    name=run_command(["docker","context","show"])
    require(re.fullmatch(r"[A-Za-z0-9_.-]{1,100}",name),"Invalid Docker context")
    endpoint=local_socket(run_command(["docker","context","inspect",name,"--format",
                                      "{{.Endpoints.docker.Host}}"]))
    return ["docker","--host",endpoint]


def build_command(prefix,context,iid,*,commit=ACCEPTED):
    require(isinstance(commit,str) and re.fullmatch(r"[0-9a-f]{40}",commit),"Exact build revision required")
    return prefix+["build","--pull=false","--iidfile",str(iid),
                  "--label","org.opencontainers.image.revision="+commit,
                  "--file",str(context/"deploy/Dockerfile"),str(context)]


def execute(gate,*,build=False,allow_downloads=False,image=None):
    require(not (build and image) and build==allow_downloads,
            "Select an existing image or explicitly authorize build downloads")
    require(image is None or isinstance(image,str) and IMAGE.fullmatch(image),
            "Full existing image ID required")
    gate,source,source_hash=accepted_input(gate)
    result={"schema":"appsec.runtime-acceptance.v1","engine_commit":ACCEPTED,
            "accepted_tests":212,"accepted_suites":39,"source_sha256":source_hash,
            "status":"accepted_evidence_verified","production_approved":False,
            "service_cutover_performed":False,"model_requests":0}
    if not build and image is None:
        return result
    # Rehearsal outputs are separate; never overwrite accepted evidence.
    out=Path(tempfile.mkdtemp(prefix="penguin-runtime-",dir=gate.parent))
    result.update(status="incomplete",output=str(out),phase="local_docker",
                  build_downloads_allowed=build,build_performed=False)
    def save():
        temp=out/"receipt.tmp"
        temp.write_text(json.dumps(result,indent=2)+"\n")
        temp.replace(out/"receipt.json")
    save()
    try:
        prefix=docker_prefix()
        if build:
            result["phase"]="build_context"
            context=out/"context"
            result["context"]=build_context(context)
            result["phase"]="docker_build"
            save()
            iid=out/"image.iid"
            env={k:v for k,v in os.environ.items() if k in ("PATH","HOME","TMPDIR","LANG","LC_ALL")}
            env["DOCKER_BUILDKIT"]="1"
            # Only exact trusted Git blobs in the context. Base image and package
            # downloads may occur; no host credentials intentionally forwarded.
            with (out/"build.log").open("xb") as log:
                subprocess.run(build_command(prefix,context,iid),env=env,
                               stdout=log,stderr=subprocess.STDOUT,check=True,timeout=900)
            image=iid.read_text().strip()
            require(IMAGE.fullmatch(image),"Build did not return a full image ID")
            result["build_performed"]=True
        result["image_id"]=image
        result["phase"]="container_smoke"
        save()
        require(file_identity(source)["sha256"]==source_hash,"Synthetic source changed")
        result["smoke"]=smoke(image,source,ACCEPTED,consent=True,endpoint=prefix[-1])
        if result["smoke"]["status"]!="verified":
            result["reason"]="RuntimeProbeIncomplete"
            save()
            return result
        require(file_identity(source)["sha256"]==source_hash,"Synthetic source changed")
        result["status"]="verified"
        result["phase"]="completed"
        result["limitations"]=["trusted_local_evidence","dependency_resolution_not_fully_locked",
                               "no_production_cutover","no_live_defectdojo_acceptance"]
    except Exception as exc:
        result["reason"]=type(exc).__name__
    save()
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--accepted-gate",type=Path,required=True)
    modes=p.add_mutually_exclusive_group()
    modes.add_argument("--build-and-smoke",action="store_true")
    modes.add_argument("--existing-image-id")
    p.add_argument("--allow-build-downloads",action="store_true")
    a=p.parse_args()
    os.umask(0o077)
    try:
        r=execute(a.accepted_gate,build=a.build_and_smoke,
                  allow_downloads=a.allow_build_downloads,image=a.existing_image_id)
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as exc:
        r={"status":"incomplete","reason":type(exc).__name__,"production_approved":False}
    print(json.dumps(r,indent=2))
    return 0 if r["status"] in ("verified","accepted_evidence_verified") else 2


if __name__=="__main__":
    raise SystemExit(main())
