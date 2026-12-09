"""Read-only diagnostic of an existing disposable DefectDojo attempt.

Never display configuration, credentials, raw HTTP or Docker logs. Existing
receipts are local consistency evidence only. No pulls, start, stop, cleanup,
scope creation, token issuance or import retry.
"""
import argparse
import json
from pathlib import Path
import re

from app.dojo_config_guard import PROJECT
from app.dojo_install import bound_plan,local_prefix,inventory,runtime_binding,pinned_images
from app.dojo_pilot_config import validate_generated
from app.dojo_release_prepare import render,verify_rendered
from app.dojo_config_guard import SERVICES,MAX_CONFIG
from app.workspace_recovery import private_dir,private_file

SAFE=re.compile(r"[A-Za-z0-9_]{1,80}")
MAX_RECEIPT=2*1024*1024


def require(ok,message):
    if not ok:
        raise ValueError(message)


def document(path):
    path=private_file(path,MAX_RECEIPT)
    require(path.stat().st_nlink==1,"Independent receipt required")
    data=path.read_bytes()
    require(len(data)<=MAX_RECEIPT,"Receipt exceeds budget")
    doc=json.loads(data)
    require(isinstance(doc,dict),"Expected receipt object")
    return doc


def fields(doc,keys):
    # Deliberately project known metadata only; arbitrary error text, payload,
    # image environment, raw response and credentials are never returned.
    output={}
    for key in keys:
        value=doc.get(key)
        if isinstance(value,str) and SAFE.fullmatch(value):
            output[key]=value
        elif type(value) in (int,bool):
            output[key]=value
    return output


def configuration_diagnosis(directory,project,*,render_config=render):
    """Render only the exact generated template, never an arbitrary Compose file."""
    result={"status":"incomplete","phase":"source_validation"}
    try:
        path=private_file(directory/"compose.json",MAX_CONFIG)
        require(path.stat().st_nlink==1,"Independent source config required")
        source=read_config(path)
        validate_generated(source,directory,project)
        result["source_template_verified"]=True
        result["phase"]="compose_render"
        raw=render_config(directory,project)
        result["phase"]="effective_validation"
        effective=json.loads(raw)
        result["effective_services_present"]=len(set(effective.get("services",{}))&SERVICES)
        # Only service names from the fixed template and field names; no values.
        differences=[]
        for name in sorted(SERVICES):
            expected=source["services"][name]
            actual=effective.get("services",{}).get(name,{})
            for key in ("image","environment","entrypoint"):
                if actual.get(key)!=expected.get(key):
                    differences.append({"service":name,"field":key})
            if actual.get("command"):
                differences.append({"service":name,"field":"command"})
        result["service_field_differences"]=differences
        verify_rendered(directory,project,raw)
        result.update(status="configuration_verified",phase="completed")
    except Exception as exc:
        result["reason"]=type(exc).__name__
    return result


def read_config(path):
    raw=path.read_bytes()
    require(0<len(raw)<=MAX_CONFIG,"Bounded source config required")
    return json.loads(raw)


def diagnose(cycle,directory,project,*,runtime=False,read=document,bind=bound_plan,
             prefix=local_prefix,states=inventory,images=pinned_images,binding=runtime_binding,
             config_check=configuration_diagnosis):
    require(isinstance(project,str) and PROJECT.fullmatch(project),"Exact disposable project required")
    cycle=private_dir(cycle)
    outer=read(cycle/"receipt.json")
    require(outer["schema"]=="appsec.product-cycle.v1" and outer["production_approved"] is False,
            "Expected product cycle receipt")
    stage=read(cycle/"dojo_live.json")
    require(stage.get("production_approved") is False,"Expected non-production stage")
    directory=Path(directory).absolute()
    parent=private_dir(directory.parent)
    directory=parent/directory.name
    result={"schema":"appsec.dojo-diagnosis.v1","status":"diagnosed_read_only",
            "project":project,"prior_stage":fields(stage,("status","phase","reason")),
            "directory_present":directory.exists(),"production_approved":False,
            "container_mutations":0,"image_downloads":0,"api_requests":0,
            "automatic_retry_authorized":False}
    if not directory.exists():
        require(not directory.is_symlink(),"Unexpected pilot symlink")
        result["next_action"]="inspect_preparation_failure_no_existing_directory"
        return result
    directory=private_dir(directory)
    for name,path in (("generated",directory/"plan.json"),
                      ("release",directory/"release-plan.json"),
                      ("installation",directory/"installation/receipt.json"),
                      ("lifecycle",directory/"synthetic-lifecycle/receipt.json")):
        if path.exists() or path.is_symlink():
            doc=read(path)
            require(doc.get("project")==project and doc.get("production_approved") is False,
                    "Existing receipt belongs to another project")
            result[name]=fields(doc,("status","phase","reason","manual_inspection_required",
                                     "scope_writes_attempted","scope_reads_attempted",
                                     "docker_rootfs_available_bytes_estimate",
                                     "token_issuance_attempted","private_repository_exports"))
            if name=="lifecycle" and isinstance(doc.get("lifecycle"),dict):
                inner=doc["lifecycle"]
                result["import_summary"]=fields(inner,("status","reason","remote_writes_attempted",
                                                        "remote_reads_attempted"))
    result["files_present"]={name:(directory/name).is_file() for name in
            ("compose.json","effective.json","release-plan.json")}
    result["attempt_directories_present"]={name:(directory/name).exists() for name in
            ("installation","synthetic-lifecycle")}
    if "release" not in result:
        result["next_action"]="inspect_preparation_before_any_install"
    elif "installation" not in result:
        result["next_action"]="inspect_prepared_plan_and_project_inventory"
    elif result["installation"].get("status")!="local_pilot_running":
        result["next_action"]="inspect_failed_install_no_automatic_retry"
    elif "lifecycle" not in result:
        result["next_action"]="inspect_authentication_or_pre_lifecycle_failure"
    elif result["lifecycle"].get("status")!="synthetic_lifecycle_verified":
        result["next_action"]="inspect_lifecycle_outbox_no_automatic_retry"
    else:
        result["next_action"]="verified_historical_lifecycle_no_retry"
    if runtime and result["files_present"]["compose.json"]:
        result["configuration"]=config_check(directory,project)
    if runtime and "release" in result:
        try:
            folder,plan,digest,source,effective,shape=bind(directory,project)
            docker=prefix()
            actual,ready=states(docker,folder,project,source)
            result["runtime"]={"services":actual,"expected_service_states":ready}
            if ready:
                result["runtime"]["container_identities_verified"]=bool(
                    binding(docker,folder,project,source,images(docker,source)))
        except Exception as exc:
            result["runtime"]={"status":"incomplete","reason":type(exc).__name__}
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--cycle",type=Path,required=True)
    p.add_argument("--directory",type=Path,required=True)
    p.add_argument("--project",required=True)
    p.add_argument("--check-local-runtime",action="store_true")
    a=p.parse_args()
    try:
        r=diagnose(a.cycle,a.directory,a.project,runtime=a.check_local_runtime)
    except Exception as exc:
        r={"status":"incomplete","reason":type(exc).__name__,"production_approved":False}
    print(json.dumps(r,indent=2))
    return 0 if r["status"]=="diagnosed_read_only" else 2


if __name__=="__main__":
    raise SystemExit(main())
