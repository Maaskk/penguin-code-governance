"""Resolve public release image metadata and render a private pilot plan.

No image pulls, builds, starts, credentials from the operator, or remote writes.
Docker Hub tag metadata is a registry assertion, not signed source provenance.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import urllib.request
from datetime import datetime,timezone

from .dojo_config_guard import VERSION,UPSTREAM,DIGEST,MAX_CONFIG,audit,require
from .dojo_pilot_config import create,validate_generated
from .dojo_preflight import inspect,local_socket,run_command
from .workspace_recovery import private_dir,private_file
from .dojo_registry import metadata as distribution_metadata,RegistryTransportError

TAGS={"django":VERSION+"-debian","nginx":VERSION+"-alpine"}
MAX_METADATA=256*1024


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        raise ValueError("Registry redirect denied")


def metadata(kind,tag):
    require(kind in TAGS and tag==TAGS[kind],"Exact release tag required")
    url=f"https://hub.docker.com/v2/repositories/defectdojo/defectdojo-{kind}/tags/{tag}"
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    request=urllib.request.Request(url,headers={"Accept":"application/json","User-Agent":"Penguin-release-metadata/1"})
    with opener.open(request,timeout=15) as r:
        require(r.status==200,"Registry metadata unavailable")
        raw=r.read(MAX_METADATA+1)
    require(0<len(raw)<=MAX_METADATA,"Registry metadata exceeds budget")
    return json.loads(raw)


def resolve(kind,doc):
    require(kind in TAGS and isinstance(doc,dict) and doc.get("name")==TAGS[kind],
            "Unexpected registry tag")
    images=doc["images"]
    require(isinstance(images,list) and 1<=len(images)<=32,"Invalid platform inventory")
    matches=[i for i in images if isinstance(i,dict) and i.get("os")=="linux"
             and i.get("architecture")=="amd64" and i.get("variant") in (None,"")]
    require(len(matches)==1,"Expected one Linux AMD64 image")
    row=matches[0]
    checksum=row["digest"]
    require(isinstance(checksum,str) and DIGEST.fullmatch(checksum),"Invalid platform digest")
    size=row["size"]
    require(type(size) is int and 0<size<2**40,"Invalid compressed image size")
    return {"tag":TAGS[kind],"platform":"linux/amd64","compressed_bytes":size,
            "image":f"docker.io/defectdojo/defectdojo-{kind}:{TAGS[kind]}@{checksum}"}


def local_prefix():
    name=run_command(["docker","context","show"])
    require(re.fullmatch(r"[A-Za-z0-9_.-]{1,100}",name),"Invalid Docker context")
    endpoint=local_socket(run_command(["docker","context","inspect",name,"--format","{{.Endpoints.docker.Host}}"]))
    return ["docker","--host",endpoint]


def render(directory,project,*,prefix=None):
    path=private_file(directory/"compose.json",MAX_CONFIG)
    env={k:v for k,v in os.environ.items() if k in ("PATH","HOME","TMPDIR","LANG","LC_ALL")}
    cmd=(local_prefix() if prefix is None else prefix)+["compose","--env-file",os.devnull,"--project-directory",str(directory),
                       "--project-name",project,"--file",str(path),"config","--format","json"]
    p=subprocess.run(cmd,env=env,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=30,check=True)
    require(0<len(p.stdout)<=MAX_CONFIG,"Effective Compose exceeds budget")
    return p.stdout


def verify_rendered(directory,project,raw):
    directory=private_dir(directory)
    source=private_file(directory/"compose.json",MAX_CONFIG)
    expected=json.loads(source.read_bytes())
    validate_generated(expected,directory,project)
    actual=json.loads(raw)
    report=audit(actual,directory,project)
    for name,service in expected["services"].items():
        row=actual["services"][name]
        require(row.get("image")==service["image"]
                and row.get("environment",{})==service.get("environment",{})
                and row.get("entrypoint")==service.get("entrypoint")
                and not row.get("command"),"Effective service settings differ")
    settings=directory/"docker/extra_settings"
    require(not settings.is_symlink() and not any(settings.iterdir()),"Expected empty additional settings")
    return report


class PreparationError(ValueError):
    """Safe phase and exception class; never persist exception messages."""
    def __init__(self,phase,exc):
        self.phase=phase
        self.reason=type(exc).__name__
        super().__init__("Pilot preparation incomplete")


def preparation_step(phase,call):
    try:
        return call()
    except RegistryTransportError:
        raise
    except Exception as exc:
        raise PreparationError(phase,exc) from None


def prepare(directory,project,*,consent=False,read=metadata,render_config=render,preflight=inspect,
            transport="hub"):
    require(transport in ("hub","distribution"),"Unsupported registry metadata transport")
    require(consent is True,"Explicit public registry metadata consent required")
    directory=Path(directory).absolute()
    directory=private_dir(directory.parent)/directory.name
    require(not directory.exists() and not directory.is_symlink(),"New pilot directory required")
    resources=preflight(directory.parent)
    require(resources.get("architecture") in ("amd64","x86_64"),"AMD64 local Docker required")
    reader=distribution_metadata if transport=="distribution" else read
    images={}
    for kind,tag in TAGS.items():
        images[kind]=preparation_step("metadata_"+kind,lambda:resolve(kind,reader(kind,tag)))
    generated=preparation_step("generate_config",lambda:create(directory,project,images["django"]["image"],images["nginx"]["image"]))
    raw=preparation_step("compose_render",lambda:render_config(directory,project))
    effective=preparation_step("effective_validation",lambda:verify_rendered(directory,project,raw))
    fd=os.open(directory/"effective.json",os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(raw)
    result={"schema":"appsec.dojo-release-prepare.v1","status":"configuration_rendered_verified",
            "directory":str(directory),"project":project,"planned_version":VERSION,
            "reviewed_upstream_commit":UPSTREAM,"registry_checked_at":datetime.now(timezone.utc).isoformat(),
            "images":images,"source_config_sha256":generated["config_sha256"],
            "effective_config_sha256":hashlib.sha256(raw).hexdigest(),"effective_shape":effective,
            "resource_preflight":resources,"image_layers_pulled":0,"container_mutations":0,
            "external_metadata_requests":6 if transport=="distribution" else 2,
            "metadata_transport":transport,"production_approved":False,
            "installation_authorized":False,"limitations":["registry_metadata_not_signed_provenance",
                "no_image_pull_or_runtime_verification","docker_storage_free_not_measured",
                "operator_review_required","no_live_parser_acceptance"]}
    fd=os.open(directory/"release-plan.json",os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    with os.fdopen(fd,"w") as f:
        json.dump(result,f,indent=2)
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--directory",type=Path,required=True)
    p.add_argument("--project",required=True)
    p.add_argument("--authorize-registry-metadata",action="store_true",required=True)
    p.add_argument("--metadata-transport",choices=("hub","distribution"),default="hub")
    a=p.parse_args()
    os.umask(0o077)
    try:
        r=prepare(a.directory,a.project,consent=a.authorize_registry_metadata,transport=a.metadata_transport)
    except Exception as exc:
        r={"status":"incomplete","reason":type(exc).__name__,"production_approved":False}
        if isinstance(exc,RegistryTransportError):
            r.update(registry_phase=exc.phase,transport_category=exc.category,curl_exit_code=exc.curl_exit_code)
        elif isinstance(exc,PreparationError):
            r.update(preparation_phase=exc.phase,underlying_reason=exc.reason)
    print(json.dumps(r,indent=2))
    return 0 if r["status"]=="configuration_rendered_verified" else 2


if __name__=="__main__":
    raise SystemExit(main())
