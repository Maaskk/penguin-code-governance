"""CI-only disposable Dependency-Track service acceptance.

Launch a fresh 4.14.0 service, a new isolated network and a dedicated team
and project. Only the authored synthetic CycloneDX document is uploaded.
No private source, existing instance, or permanent credentials involved.
"""
import argparse
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import time
from urllib.parse import urlencode

from app.dtrack_fixture import Client, VERSION, PROJECT_NAME, uid, run, require
from app.operational_scan import environment, image_id
from app.dojo_release_prepare import local_prefix

IMAGE="dependencytrack/apiserver:4.14.0"

def request(port,method,path,payload=None,*,bearer=None,form=False,expected=(200,201)):
    h={"Content-Type":"application/x-www-form-urlencoded" if form else "application/json",
       "Accept":"text/plain" if form else "application/json"}
    if bearer is not None:
        h["Authorization"]="Bearer "+bearer
    raw=urlencode(payload).encode() if form else json.dumps(payload).encode() if payload is not None else None
    c=http.client.HTTPConnection("127.0.0.1",port,timeout=15)
    try:
        c.request(method,path,raw,h)
        reply=c.getresponse()
        data=reply.read(4*1024*1024+1)
        require(len(data)<=4*1024*1024,"Response too large")
        require(reply.status in expected,f"Unexpected HTTP {reply.status} for {path}")
        return data.decode() if form else json.loads(data) if data else None
    finally:
        c.close()

def provision(port,revision):
    # Only a freshly launched disposable instance receives the well-known
    # first-boot password. No credential material is emitted to the receipt.
    password=secrets.token_urlsafe(32)+"Aa1!"
    request(port,"POST","/api/v1/user/forceChangePassword",
            {"username":"admin","password":"admin","newPassword":password,"confirmPassword":password},form=True)
    bearer=request(port,"POST","/api/v1/user/login",{"username":"admin","password":password},form=True).strip()
    require(re.fullmatch(r"[A-Za-z0-9_.-]{32,8192}",bearer) is not None,"Invalid auth reply")
    def admin(method,path,payload=None):
        return request(port,method,path,payload,bearer=bearer)
    team=uid(admin("PUT","/api/v1/team",{"name":"appsec-rc-upload"})["uuid"])
    for perm in ("BOM_UPLOAD","VIEW_PORTFOLIO"):
        admin("POST",f"/api/v1/permission/{perm}/team/{team}")
    key=admin("PUT",f"/api/v1/team/{team}/key")["key"]
    project=uid(admin("PUT","/api/v1/project",{"name":PROJECT_NAME,"version":revision,
                    "classifier":"APPLICATION","active":True})["uuid"])
    return Client(port,key),project

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--revision",required=True)
    a=parser.parse_args()
    require(os.getenv("GITHUB_ACTIONS")=="true","This profile is limited to disposable CI runners")
    require(re.fullmatch(r"[a-f0-9]{40}",a.revision) is not None,"Pinned revision required")
    require(shutil.disk_usage("/").free>=8*1024**3,"Insufficient runner disk")
    mem=Path("/proc/meminfo").read_text()
    available=int(re.search(r"^MemAvailable:\s+(\d+)",mem,re.M).group(1))
    require(available>=5*1024**2,"Insufficient available memory for isolated service")
    os.umask(0o077)
    out=a.output.absolute();out.mkdir(mode=0o700)
    prefix=local_prefix()
    def docker(*args,timeout=60,quiet=False):
        return subprocess.run([*prefix,*args],env=environment(),timeout=timeout,check=True,
                              stdout=subprocess.DEVNULL if quiet else subprocess.PIPE,
                              stderr=subprocess.PIPE).stdout
    docker("pull",IMAGE,timeout=600,quiet=True)
    image=image_id(IMAGE)
    refs=json.loads(docker("image","inspect","--format","{{json .RepoDigests}}",IMAGE))
    require(any(re.fullmatch(r"(?:docker.io/)?dependencytrack/apiserver@sha256:[a-f0-9]{64}",x) for x in refs),
            "Registry digest missing")
    suffix=secrets.token_hex(8)
    name="appsec-dtrack-"+suffix
    network=name+"-net"
    volume=name+"-data"
    try:
        docker("network","create","--internal",network,quiet=True)
        docker("volume","create",volume,quiet=True)
        docker("run","-d","--name",name,"--pull=never","--network",network,
               "--memory=4g","--cpus=2","--pids-limit=512","--cap-drop=ALL",
               "--security-opt=no-new-privileges","-p","127.0.0.1::8080",
               "-v",volume+":/data","-e","ALPINE_DATABASE_MODE=embedded",
               "-e","ALPINE_DATABASE_URL=jdbc:h2:/data/db;DB_CLOSE_ON_EXIT=FALSE",
               "-e","EXTRA_JAVA_OPTIONS=-XX:ActiveProcessorCount=2",
               image,quiet=True)
        port=int(docker("port",name,"8080/tcp").decode().strip().rsplit(":",1)[1])
        deadline=time.monotonic()+420
        while time.monotonic()<deadline:
            p=subprocess.run([*prefix,"inspect","--format","{{.State.Health.Status}}",name],
                             env=environment(),capture_output=True,timeout=20)
            if p.returncode==0 and p.stdout.strip()==b"healthy":
                break
            if docker("inspect","--format","{{.State.Running}}",name).strip()!=b"true":
                raise ValueError("Disposable service stopped during boot")
            time.sleep(5)
        else:
            raise ValueError("Disposable service readiness exceeded deadline")
        client,project=provision(port,a.revision)
        receipt=run(client,project,a.revision,out/"bom-acceptance",True)
        require(receipt["status"]=="verified_synthetic_bom_readback","BOM lifecycle failed: "+receipt["status"])
        print(json.dumps(dict(receipt,image_id=image,registry_digests=refs,
                              service_scope="disposable_internal_network",
                              resource_limit_mib=4096,external_advisory_freshness="not_verified",
                              model_requests=0),indent=2))
    finally:
        # Remove only uniquely named resources created for this test.
        for args in (("rm","-f",name),("volume","rm",volume),("network","rm",network)):
            subprocess.run([*prefix,*args],env=environment(),stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL,timeout=60)

if __name__=="__main__":
    main()
