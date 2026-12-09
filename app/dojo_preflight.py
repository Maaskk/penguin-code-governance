"""Read-only readiness for a disposable local DefectDojo pilot.

No install, pull, container start, token, remote Docker endpoint or service probe.
These conservative planning budgets are not upstream minimum requirements.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

GIB=1024**3
CPU_BUDGET=2
MEMORY_BUDGET=8*GIB
DISK_BUDGET=20*GIB
LOCAL_SOCKET=re.compile(r"unix://(/[A-Za-z0-9_. /-]{1,500})")


def require(ok,message):
    if not ok:
        raise ValueError(message)


def local_socket(value):
    require(isinstance(value,str),"Docker endpoint unavailable")
    match=LOCAL_SOCKET.fullmatch(value)
    require(match is not None,"Only a local Unix Docker socket is supported")
    path=Path(match.group(1))
    require(path.is_absolute() and ".." not in path.parts and path.is_socket(),
            "Docker endpoint is not an existing local socket")
    return value


def run_command(args):
    # Docker CLI may consult its normal local config for context selection only.
    # No provider keys, Docker host overrides or credential forwarding.
    env={k:v for k,v in os.environ.items() if k in ("PATH","HOME","TMPDIR","LANG","LC_ALL")}
    r=subprocess.run(args,env=env,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                     timeout=15,check=True)
    require(len(r.stdout)<=16384,"Docker inventory output exceeds budget")
    return r.stdout.decode("utf-8").strip()


def evaluate(cpu,memory,host_free,architecture,compose):
    require(type(cpu) is int and 0<cpu<=4096 and type(memory) is int and 0<memory<2**60
            and type(host_free) is int and host_free>=0,"Invalid resource inventory")
    require(architecture in ("x86_64","amd64","aarch64","arm64"),"Unrecognized Docker architecture")
    require(isinstance(compose,str) and re.fullmatch(r"v?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?",compose),
            "Docker Compose version unavailable")
    checks={"cpu_budget":cpu>=CPU_BUDGET,"docker_memory_budget":memory>=MEMORY_BUDGET,
            "host_disk_budget":host_free>=DISK_BUDGET}
    return {"schema":"appsec.dojo-preflight.v1",
            "status":"planning_budget_met" if all(checks.values()) else "insufficient_planning_budget",
            "docker_cpus":cpu,"docker_memory_bytes":memory,"host_free_bytes":host_free,
            "architecture":architecture,"compose_version":compose,"checks":checks,
            "planning_budgets":{"cpus":CPU_BUDGET,"docker_memory_bytes":MEMORY_BUDGET,
                                "host_free_bytes":DISK_BUDGET},
            "docker_storage_free":"not_measured","instance_running":"not_checked",
            "upstream_parser_verified":False,"production_approved":False,
            "downloads":0,"container_mutations":0,"external_requests":0,
            "limitations":["host_disk_not_docker_volume_capacity","allocated_memory_not_free_memory",
                           "resource_budget_not_install_authorization","literal_local_socket_only",
                           "arm64_upstream_integration_testing_limited" if architecture in ("aarch64","arm64")
                           else "amd64_architecture_detected"]}


def inspect(directory,*,run=run_command,endpoint_check=local_socket,disk=shutil.disk_usage):
    result={"schema":"appsec.dojo-preflight.v1","status":"incomplete",
            "downloads":0,"container_mutations":0,"external_requests":0,"production_approved":False}
    try:
        directory=Path(directory).resolve(strict=True)
        require(directory.is_dir(),"Existing experiment directory required")
        # Inspect a named local context without talking to its daemon first.
        name=run(["docker","context","show"])
        require(re.fullmatch(r"[A-Za-z0-9_.-]{1,100}",name),"Invalid Docker context")
        endpoint=endpoint_check(run(["docker","context","inspect",name,"--format",
                                    "{{.Endpoints.docker.Host}}"]))
        prefix=["docker","--host",endpoint]
        raw=run(prefix+["info","--format","{{.NCPU}} {{.MemTotal}} {{.Architecture}}"])
        parts=raw.split()
        require(len(parts)==3,"Invalid Docker resource response")
        cpu,memory,arch=parts
        compose=run(prefix+["compose","version","--short"])
        return evaluate(int(cpu),int(memory),disk(directory).free,arch,compose)
    except (OSError,ValueError,TypeError,UnicodeError,subprocess.SubprocessError) as exc:
        result["reason"]=type(exc).__name__
        return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--directory",type=Path,required=True)
    a=p.parse_args()
    r=inspect(a.directory)
    print(json.dumps(r,indent=2))
    return 0 if r["status"]=="planning_budget_met" else 2


if __name__=="__main__":
    raise SystemExit(main())
