"""Explicit, dedicated local DefectDojo pilot installation.

A prepared, exact configuration and new local project are required. Installation
may pull the four pinned images and create only this project's resources.
No private scan export, arbitrary Compose file, production cutover, deletion,
or automatic retry of an interrupted install. Local operator owns the daemon.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request
import uuid

from .dojo_config_guard import VERSION,UPSTREAM,PROJECT,DIGEST,SERVICES,VOLUMES,MAX_CONFIG,require
from .dojo_pilot_config import validate_generated
from .dojo_release_prepare import TAGS,local_prefix,render,verify_rendered
from .dojo_preflight import evaluate,run_command,GIB
from .workspace_recovery import private_dir,private_file

# Previously accepted actual nonroot HTTP image, selected only for an isolated
# storage estimate. No pull or arbitrary diagnostic image.
STORAGE_IMAGE="sha256:4fe099f649b79aa077692b4317d45ca5aa94e58dcd16873c74c9deaadcefc915"
STORAGE_BUDGET=20*GIB
MAX_PLAN=128*1024


def safe_env():
    return {k:v for k,v in os.environ.items() if k in ("PATH","HOME","TMPDIR","LANG","LC_ALL")}


def read_json(path,limit):
    p=private_file(path,limit)
    require(p.stat().st_nlink==1,"Private independent file required")
    raw=p.read_bytes()
    require(0<len(raw)<=limit,"Input exceeds budget")
    return json.loads(raw),hashlib.sha256(raw).hexdigest()


def bound_plan(directory,project):
    directory=private_dir(directory)
    require(isinstance(project,str) and PROJECT.fullmatch(project),"Dedicated project required")
    plan,plan_digest=read_json(directory/"release-plan.json",MAX_PLAN)
    require(plan["schema"]=="appsec.dojo-release-prepare.v1"
            and plan["status"]=="configuration_rendered_verified"
            and plan["project"]==project and Path(plan["directory"]).resolve()==directory
            and plan["planned_version"]==VERSION and plan["reviewed_upstream_commit"]==UPSTREAM
            and plan["installation_authorized"] is False and plan["production_approved"] is False
            and plan["image_layers_pulled"]==plan["container_mutations"]==0,
            "Expected prepared release plan")
    source,source_digest=read_json(directory/"compose.json",MAX_CONFIG)
    require(source_digest==plan["source_config_sha256"],"Source configuration changed")
    source_shape=validate_generated(source,directory,project)
    effective,effective_digest=read_json(directory/"effective.json",MAX_CONFIG)
    require(effective_digest==plan["effective_config_sha256"],"Effective configuration changed")
    effective_shape=verify_rendered(directory,project,(directory/"effective.json").read_bytes())
    require(effective_shape==plan["effective_shape"],"Effective shape changed")
    require(set(plan["images"])==set(TAGS),"Unexpected image metadata")
    for kind,tag in TAGS.items():
        row=plan["images"][kind]
        prefix=f"docker.io/defectdojo/defectdojo-{kind}:{tag}@"
        image=row["image"]
        require(row["tag"]==tag and row["platform"]=="linux/amd64"
                and image.startswith(prefix) and DIGEST.fullmatch(image[len(prefix):])
                and type(row["compressed_bytes"]) is int and 0<row["compressed_bytes"]<2**40
                and source["services"]["uwsgi" if kind=="django" else "nginx"]["image"]==image,
                "Image release metadata differs")
    return directory,plan,plan_digest,source,effective,source_shape


def compose(prefix,directory,project):
    return prefix+["compose","--env-file",os.devnull,"--project-directory",str(directory),
                   "--project-name",project,"--file",str(directory/"compose.json")]


def resources(prefix,directory,*,run=run_command):
    raw=run(prefix+["info","--format","{{.NCPU}} {{.MemTotal}} {{.Architecture}}"]).split()
    require(len(raw)==3,"Invalid Docker resource response")
    cpu,memory,arch=raw
    info=evaluate(int(cpu),int(memory),shutil.disk_usage(directory).free,arch,
                  run(prefix+["compose","version","--short"]))
    require(info["architecture"] in ("amd64","x86_64"),"AMD64 local Docker required")
    return info


def assert_fresh(prefix,project,*,run=run_command):
    label="label=com.docker.compose.project="+project
    for args in (["ps","--all","--filter",label,"--format","{{.ID}}"],
                 ["volume","ls","--filter",label,"--format","{{.Name}}"],
                 ["network","ls","--filter",label,"--format","{{.Name}}"]):
        require(not run(prefix+args),"Existing project resources; never reuse them for a fresh pilot")
    for name in sorted(project+"_"+v for v in VOLUMES):
        require(not run(prefix+["volume","ls","--filter","name="+name,"--format","{{.Name}}"]),
                "Dedicated volume name already in use")
    require(not run(prefix+["network","ls","--filter","name="+project+"_default","--format","{{.Name}}"]),
            "Dedicated network name already in use")


def assert_ports(ports):
    sockets=[]
    try:
        for p in ports:
            s=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
            sockets.append(s)
            s.bind(("127.0.0.1",p))
    finally:
        for s in sockets:
            s.close()


def storage_probe(prefix,*,run=run_command):
    require(run(prefix+["image","inspect","--format","{{.Id}}",STORAGE_IMAGE])==STORAGE_IMAGE,
            "Accepted local storage-probe image unavailable")
    name="penguin-dojo-storage-"+uuid.uuid4().hex
    code="import os; s=os.statvfs('/'); print(s.f_bavail*s.f_frsize)"
    try:
        raw=run(prefix+["run","--rm","--name",name,"--pull=never","--network","none",
                       "--read-only","--user","65534:65534","--cap-drop","ALL",
                       "--security-opt","no-new-privileges","--pids-limit","16",
                       "--memory","64m","--entrypoint","python",STORAGE_IMAGE,"-I","-B","-c",code])
        require(re.fullmatch(r"[0-9]{1,19}",raw),"Invalid storage estimate")
        amount=int(raw)
        require(0<=amount<2**60,"Invalid storage estimate")
        return amount
    finally:
        # The only removable resource is this generated diagnostic name.
        subprocess.run(prefix+["rm","-f",name],env=safe_env(),stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL,timeout=15,check=False)


def pinned_images(prefix,source,*,run=run_command):
    images=sorted({row["image"] for row in source["services"].values()})
    require(len(images)==4,"Expected four distinct pinned images")
    result={}
    for image in images:
        expected=image.rsplit("@",1)[1]
        raw=run(prefix+["image","inspect","--format",
                        "{{json .Id}} {{json .Os}} {{json .Architecture}} {{json .RepoDigests}}",image])
        decoder=json.JSONDecoder()
        values=[]
        for _ in range(4):
            value,end=decoder.raw_decode(raw.lstrip())
            values.append(value)
            raw=raw.lstrip()[end:]
        ident,os_name,arch,digests=values
        require(not raw.strip() and DIGEST.fullmatch(ident) and os_name=="linux" and arch=="amd64"
                and isinstance(digests,list) and any(isinstance(d,str) and d.endswith("@"+expected)
                                                     for d in digests),"Local pinned image identity differs")
        result[image]=ident
    return result


def decode_sequence(raw,count):
    decoder=json.JSONDecoder()
    result=[]
    for _ in range(count):
        raw=raw.lstrip()
        value,end=decoder.raw_decode(raw)
        result.append(value)
        raw=raw[end:]
    require(not raw.strip(),"Unexpected Docker inspect data")
    return result


def runtime_binding(prefix,directory,project,source,image_ids,*,run=run_command):
    """Bind actual service IDs, image IDs, project labels and host ports."""
    result={}
    for service in sorted(SERVICES):
        ident=run(compose(prefix,directory,project)+["ps","--all","--quiet",service])
        require(re.fullmatch(r"[0-9a-f]{12,64}",ident),"Expected one dedicated service container")
        raw=run(prefix+["inspect","--type","container","--format",
            "{{json .Id}} {{json .Image}} {{json .Config.Labels}} {{json .HostConfig.PortBindings}} {{json .HostConfig.Privileged}} {{json .HostConfig.NetworkMode}}",ident])
        cid,image,labels,ports,privileged,network=decode_sequence(raw,6)
        require(re.fullmatch(r"[0-9a-f]{64}",cid) and cid.startswith(ident)
                and image==image_ids[source["services"][service]["image"]]
                and labels.get("com.docker.compose.project")==project
                and labels.get("com.docker.compose.service")==service
                and privileged is False and network==project+"_default",
                "Runtime service identity differs")
        expected={str(p["target"])+"/tcp":[{"HostIp":"127.0.0.1","HostPort":str(p["published"])}]
                  for p in source["services"][service].get("ports",[])}
        require((ports or {})==expected,"Runtime host port binding differs")
        result[service]={"container_id":cid,"image_id":image}
    require(len({v["container_id"] for v in result.values()})==7,"Duplicate container identities")
    return result


def parse_ps(raw,project):
    require(isinstance(raw,str) and 0<len(raw)<=16384,"Missing service inventory")
    if raw.lstrip().startswith("["):
        rows=json.loads(raw)
    else:
        rows=[json.loads(line) for line in raw.splitlines() if line.strip()]
    require(isinstance(rows,list) and len(rows)==len(SERVICES),"Unexpected service inventory")
    result={}
    for row in rows:
        name=row["Service"]
        state=row["State"]
        require(row["Project"]==project and name in SERVICES and name not in result,
                "Unexpected project service")
        require(isinstance(state,str) and type(row["ExitCode"]) is int,"Invalid service state")
        result[name]={"state":state,"exit_code":row["ExitCode"]}
    require(set(result)==SERVICES,"Missing pilot service")
    return result


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None


def http_check(port):
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    url=f"http://127.0.0.1:{port}/api/v2/products/?limit=1"
    try:
        with opener.open(urllib.request.Request(url,headers={"Accept":"application/json"}),timeout=5) as response:
            return response.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except (OSError,urllib.error.URLError):
        return None


def inventory(prefix,directory,project,source,*,run=run_command):
    states=parse_ps(run(compose(prefix,directory,project)+["ps","--all","--format","json"]),project)
    ready=all(row=={"state":"exited","exit_code":0} if name=="initializer"
              else row["state"]=="running" for name,row in states.items())
    return states,ready


def running_ready(prefix,directory,project,source,*,run=run_command,probe=http_check,attempts=30):
    ports={p["target"]:int(p["published"]) for p in source["services"]["nginx"]["ports"]}
    for index in range(attempts):
        states,ready=inventory(prefix,directory,project,source,run=run)
        if ready:
            status=probe(ports[8080])
            if status in (401,403):
                return {"services":states,"unauthenticated_api_status":status,
                        "http_url":f"http://127.0.0.1:{ports[8080]}",
                        "initializer_completed":True}
        if index+1<attempts:
            time.sleep(2)
    raise ValueError("Dedicated services or authenticated API boundary not ready")


def run_step(command,log,timeout):
    fd=os.open(log,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    with os.fdopen(fd,"wb") as f:
        subprocess.run(command,env=safe_env(),stdin=subprocess.DEVNULL,stdout=f,stderr=f,
                       timeout=timeout,check=True)


def install(directory,project,*,consent=False,allow_downloads=False,
            run=run_command,step=run_step,measure=storage_probe,probe=http_check):
    require(consent is True and allow_downloads is True,
            "Explicit disposable installation and pinned image-download consent required")
    directory,plan,plan_digest,source,effective,shape=bound_plan(directory,project)
    prefix=local_prefix()
    result={"schema":"appsec.dojo-install.v1","status":"incomplete","phase":"resource_preflight",
            "project":project,"release_plan_sha256":plan_digest,"production_approved":False,
            "image_downloads_authorized":True,"private_report_exports":0,
            "automatic_retry_authorized":False}
    # New installation directory is an exclusive reservation. A failed install
    # is inspected manually, never silently retried, reset or pruned.
    attempt=directory/"installation"
    attempt.mkdir(mode=0o700)
    def save():
        tmp=attempt/"receipt.tmp"
        tmp.write_text(json.dumps(result,indent=2)+"\n")
        tmp.chmod(0o600)
        tmp.replace(attempt/"receipt.json")
    try:
        result["resource_preflight"]=resources(prefix,directory,run=run)
        require(result["resource_preflight"]["status"]=="planning_budget_met","Local planning budgets unmet")
        result["phase"]="configuration_recheck"
        fresh=render(directory,project,prefix=prefix)
        require(json.loads(fresh)==effective,"Effective configuration changed since preparation")
        verify_rendered(directory,project,fresh)
        result["phase"]="fresh_project"
        assert_fresh(prefix,project,run=run)
        assert_ports([p["published"] for p in shape["loopback_ports"]])
        result["phase"]="docker_storage"
        estimate=measure(prefix)
        result["docker_rootfs_available_bytes_estimate"]=estimate
        require(estimate>=STORAGE_BUDGET,"Docker root filesystem planning budget unmet")
        result["phase"]="pull_pinned_images"
        save()
        command=compose(prefix,directory,project)
        step(command+["pull","--policy","missing"],attempt/"pull.log",900)
        result["pinned_image_ids"]=pinned_images(prefix,source,run=run)
        result["phase"]="pre_start_recheck"
        require(bound_plan(directory,project)[2]==plan_digest,"Prepared plan changed")
        require(json.loads(render(directory,project,prefix=prefix))==effective,
                "Effective configuration changed before start")
        assert_fresh(prefix,project,run=run)
        assert_ports([p["published"] for p in shape["loopback_ports"]])
        result["phase"]="start_dedicated_project"
        save()
        step(command+["up","--detach","--no-build","--pull","never"],attempt/"up.log",1200)
        result["phase"]="http_readiness"
        result["runtime"]=running_ready(prefix,directory,project,source,run=run,probe=probe)
        result["runtime_binding"]=runtime_binding(prefix,directory,project,source,
                                                  result["pinned_image_ids"],run=run)
        result["phase"]="completed"
        result["status"]="local_pilot_running"
        result["limitations"]=["storage_estimate_not_volume_guarantee","registry_identity_not_signed_provenance",
                               "no_egress_isolation_claim","no_live_parser_acceptance","no_production_approval"]
    except Exception as exc:
        result["reason"]=type(exc).__name__
        result["manual_inspection_required"]=True
    finally:
        save()
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--directory",type=Path,required=True)
    p.add_argument("--project",required=True)
    p.add_argument("--authorize-disposable-install",action="store_true",required=True)
    p.add_argument("--allow-image-downloads",action="store_true",required=True)
    a=p.parse_args()
    os.umask(0o077)
    try:
        r=install(a.directory,a.project,consent=a.authorize_disposable_install,
                  allow_downloads=a.allow_image_downloads)
    except Exception as exc:
        r={"status":"incomplete","reason":type(exc).__name__,"production_approved":False}
    print(json.dumps(r,indent=2))
    return 0 if r["status"]=="local_pilot_running" else 2


if __name__=="__main__":
    raise SystemExit(main())
