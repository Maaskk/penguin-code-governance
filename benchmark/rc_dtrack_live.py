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

from app.dtrack_fixture import require
from app.operational_scan import environment, image_id
from app.dojo_release_prepare import local_prefix

IMAGE="dependencytrack/apiserver:4.14.0"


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
    docker("pull","python:3.12-slim",timeout=600,quiet=True)
    client_image=image_id("python:3.12-slim")
    source=Path(__file__).resolve().parents[1]
    client_src=out/"client";client_src.mkdir(mode=0o700)
    (client_src/"app").mkdir(mode=0o700)
    for path in ("dtrack_fixture.py","workspace_recovery.py"):
        shutil.copyfile(source/"app"/path,client_src/"app"/path)
    shutil.copyfile(source/"benchmark/rc_dtrack_inside.py",client_src/"runner.py")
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
               "--security-opt=no-new-privileges",
               "-v",volume+":/data","-e","ALPINE_DATABASE_MODE=embedded",
               "-e","ALPINE_DATABASE_URL=jdbc:h2:/data/db;DB_CLOSE_ON_EXIT=FALSE",
               "-e","EXTRA_JAVA_OPTIONS=-XX:ActiveProcessorCount=2",
               image,quiet=True)
        require(json.loads(docker("inspect","--format","{{json .HostConfig.PortBindings}}",name)) in ({},None),
                "Unexpected published port")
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
        # A short-lived client shares the service network namespace, so
        # real HTTP uses literal loopback without publishing any host port.
        client_name=name+"-client"
        try:
            result=subprocess.run([*prefix,"run","--rm","--name",client_name,"--pull=never",
                "--network","container:"+name,"--cap-drop=ALL","--security-opt=no-new-privileges",
                "--user",f"{os.getuid()}:{os.getgid()}","-e","HOME=/tmp",
                "--read-only","--tmpfs","/tmp:rw,noexec,nosuid,size=32m","--memory=256m","--pids-limit=64",
                "-v",str(client_src)+":/src:ro","-w","/src",client_image,
                "python","-B","runner.py","--revision",a.revision],env=environment(),
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=300)
            if result.returncode:
                # The fixture client raises only bounded endpoint/status errors,
                # but never log response bodies, passwords or API tokens.
                print(result.stdout.decode("utf8","replace")[:8192])
                print(result.stderr.decode("utf8","replace")[-4096:])
                raise ValueError("Disposable client failed")
            receipt=json.loads(result.stdout)
            require(receipt["status"]=="verified_synthetic_bom_readback","BOM lifecycle failed")
            print(json.dumps(dict(receipt,image_id=image,registry_digests=refs,
                                  client_image_id=client_image,service_scope="disposable_internal_network",
                                  published_ports=0,resource_limit_mib=4096,
                                  external_advisory_freshness="not_verified",model_requests=0),indent=2))
        finally:
            subprocess.run([*prefix,"rm","-f",client_name],env=environment(),stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL,timeout=30)
    finally:
        # Remove only uniquely named resources created for this test.
        for args in (("rm","-f",name),("volume","rm",volume),("network","rm",network)):
            subprocess.run([*prefix,*args],env=environment(),stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL,timeout=60)

if __name__=="__main__":
    main()
