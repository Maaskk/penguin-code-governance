"""Prepare reviewed public CLI images and an offline PyPI advisory database.

Explicit download consent only; no source scan, private data transfer,
deployment, or mutable tag used at execution. Record registry assertions
and local identities, not signed provenance.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time
import urllib.request
import zipfile

from .ecosystem import RELEASES,validate
from .operational_scan import environment,image_id,hashfile
from .dojo_release_prepare import local_prefix

LIMIT=512*1024*1024
URL="https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        raise ValueError("Unexpected database redirect")

def require(ok,message):
    if not ok:
        raise ValueError(message)

def inspect_digest(repo,tag):
    raw=subprocess.check_output(["docker","image","inspect","--format","{{json .RepoDigests}}",repo+":"+tag],
                                env=environment(),stderr=subprocess.DEVNULL,timeout=20)
    refs=json.loads(raw)
    require(isinstance(refs,list) and len(refs)<=32,"Invalid registry digest inventory")
    accepted=set()
    for ref in refs:
        value=ref.removeprefix("docker.io/").removeprefix("index.docker.io/")
        if re.fullmatch(re.escape(repo)+r"@sha256:[a-f0-9]{64}",value):
            accepted.add(value)
    require(len(accepted)==1,"Expected one exact image digest")
    pinned=accepted.pop()
    require(image_id(pinned)==image_id(repo+":"+tag),"Image identity differs")
    return pinned

def verify_database(path):
    require(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<=LIMIT,
            "Invalid local database")
    with zipfile.ZipFile(path) as z:
        names=z.infolist()
        require(0<len(names)<=200000 and any(n.filename.endswith(".json") for n in names),
                "Invalid OSV archive contents")
    return {"sha256":hashfile(path),"bytes":path.stat().st_size}

def database(path):
    path.parent.mkdir(mode=0o700,parents=True)
    partial=path.with_suffix(".partial")
    require(not partial.exists() and not path.exists(),"New database path required")
    # System curl uses the OS trust store on macOS; never disable TLS.
    # Only public fixed URL; no redirect, no credentials, no source file upload.
    try:
        cmd=["curl","-q","--fail","--silent","--show-error","--proto","=https",
             "--connect-timeout","20","--max-time","600","--max-filesize",str(LIMIT),
             "--output",str(partial),URL]
        subprocess.run(cmd,env=environment(),stdout=subprocess.DEVNULL,timeout=620,check=True)
        result=verify_database(partial)
        partial.chmod(0o600)
        partial.rename(path)
        return result
    finally:
        partial.unlink(missing_ok=True)

def prepare(root,allow_downloads=False,osv_cache=None):
    root.mkdir(mode=0o700)
    local_prefix() # refuse non-local Docker context
    records={};images={}
    for tool,(repo,tag,license_id) in RELEASES.items():
        row={"repository":repo,"tag":tag,"license":license_id}
        try:
            try:
                pinned=inspect_digest(repo,tag)
            except (ValueError,OSError,subprocess.SubprocessError):
                require(allow_downloads,"Explicit image download consent required")
                require(shutil.disk_usage(root).free>=10*1024**3,"Host disk budget insufficient")
                with (root/(tool+"-pull.log")).open("xb") as log:
                    subprocess.run(["docker","pull",repo+":"+tag],env=environment(),
                                   stdout=log,stderr=subprocess.STDOUT,timeout=900,check=True)
                pinned=inspect_digest(repo,tag)
            images[tool]=pinned
            row.update(status="local_digest_verified",image=pinned,local_image_id=image_id(pinned))
        except (ValueError,OSError,subprocess.SubprocessError) as exc:
            row.update(status="unavailable",reason=type(exc).__name__)
        records[tool]=row
    cache_result={"status":"not_requested"}
    cache=Path(osv_cache).resolve() if osv_cache else root/"osv-cache"
    if "osv" in images:
        target=cache/"osv-scalibr/PyPI/all.zip"
        try:
            if not target.exists():
                require(allow_downloads and osv_cache is None,"Existing explicit cache or download consent required")
                require(shutil.disk_usage(root).free>=10*1024**3,"Host disk budget insufficient")
                cache_result=database(target)
            else:
                cache_result=verify_database(target)
            cache_result["status"]="available"
        except (ValueError,OSError,zipfile.BadZipFile,subprocess.SubprocessError) as exc:
            cache_result={"status":"unavailable","reason":type(exc).__name__}
            if isinstance(exc,subprocess.CalledProcessError):
                cache_result["curl_exit_code"]=exc.returncode
    config={"images":images,"osv_cache":str(cache) if cache_result["status"]=="available" else None}
    if images:
        validate(config)
        (root/"config.json").write_text(json.dumps(config,indent=2))
    result={"schema":"appsec.ecosystem-preparation.v1","tools":records,"osv_database":cache_result,
            "status":"prepared" if set(images)==set(RELEASES) and cache_result["status"]=="available" else "incomplete",
            "registry_metadata_not_signed_provenance":True,"model_requests":0}
    (root/"receipt.json").write_text(json.dumps(result,indent=2))
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--authorize-downloads",action="store_true")
    p.add_argument("--osv-cache",type=Path)
    a=p.parse_args()
    os.umask(0o077)
    result=prepare(a.output.absolute(),a.authorize_downloads,a.osv_cache)
    print(json.dumps(result,indent=2))
    return 0 if result["status"]=="prepared" else 2
if __name__=="__main__":
    raise SystemExit(main())
