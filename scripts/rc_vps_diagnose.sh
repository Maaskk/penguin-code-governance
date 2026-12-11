#!/usr/bin/env bash
# Read-only diagnostic for an exact RC acceptance directory. No raw logs.
set -euo pipefail
[[ $# == 4 ]] || { echo "Usage: rc_vps_diagnose.sh user@host port /var/tmp/appsec-rc-vps.XXXXXXXX FULL_REVISION" >&2; exit 2; }
target="$1"; port="$2"; root="$3"; revision="$4"
[[ "$target" =~ ^[A-Za-z0-9_.-]+(@[A-Za-z0-9_.-]+)?$ && "$target" != -* ]]
[[ "$port" =~ ^[0-9]{1,5}$ && "$((10#$port))" -ge 1 && "$((10#$port))" -le 65535 ]]
[[ "$root" =~ ^/var/tmp/appsec-rc-vps\.[A-Za-z0-9]{8}$ && "$revision" =~ ^[a-f0-9]{40}$ ]]
ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes -o ClearAllForwardings=yes -o ConnectTimeout=10 \
    -p "$port" "$target" python3 -I -B - "$root" "$revision" <<'PY'
import json,os,re,shutil,stat,subprocess,sys
from pathlib import Path
root=Path(sys.argv[1]); rev=sys.argv[2]
s=root.lstat()
if (not re.fullmatch(r"/var/tmp/appsec-rc-vps\.[A-Za-z0-9]{8}",str(root))
    or not re.fullmatch(r"[0-9a-f]{40}",rev) or os.geteuid()!=0
    or not stat.S_ISDIR(s.st_mode) or s.st_uid!=0 or s.st_mode&0o077
    or root.resolve()!=root):
    raise SystemExit("Expected exact private root-owned directory")
def regular(p):
    try:
        s=p.lstat()
        return stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and not s.st_mode&0o077 and p.resolve()==p
    except OSError:
        return False
def run(args, source=None):
    try:
        if source is None:
            p=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=15)
        else:
            with source.open("rb") as f:
                p=subprocess.run(args,stdin=f,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=15)
        return p.returncode,p.stdout.decode("utf8","replace").strip()
    except (OSError,subprocess.TimeoutExpired):
        return None,""
def log(p):
    if not regular(p): return {"present":False}
    with p.open("rb") as f:
        f.seek(max(0,p.stat().st_size-262144))
        raw=f.read(262144).lower()
    categories={"disk_full":b"no space left on device","permission_denied":b"permission denied",
        "venv_unavailable":b"ensurepip is not available","missing_distribution":b"no matching distribution found",
        "dependency_conflict":b"resolutionimpossible","dns_error":b"temporary failure in name resolution",
        "network_error":b"could not fetch url","docker_daemon":b"cannot connect to the docker daemon",
        "docker_build_failure":b"failed to solve","out_of_memory":b"out of memory",
        "timeout":b"timed out","module_missing":b"modulenotfounderror",
        "subprocess_failure":b"calledprocesserror","value_error":b"valueerror","traceback":b"traceback (most recent call last)"}
    return {"present":True,"bytes":p.stat().st_size,"categories":[k for k,v in categories.items() if v in raw]}
def receipt(p):
    if not regular(p) or p.stat().st_size>65536: return None
    try:
        d=json.loads(p.read_bytes()); value=d.get("status")
        return value if value in ("verified_container_restart","verified_isolated_vps_restart","incomplete") else "unrecognized"
    except (ValueError,OSError,AttributeError): return "invalid"
a=root/"source.tar"
archive_ok=regular(a) and run(["git","get-tar-commit-id"],a)==(0,rev)
mem=None
try:
    mem=next(int(l.split()[1])//1024 for l in Path("/proc/meminfo").read_text().splitlines() if l.startswith("MemAvailable:"))
except (OSError,ValueError,StopIteration): pass
c,ctx=run(["docker","context","show"]); endpoint=None
if c==0 and re.fullmatch(r"[A-Za-z0-9_.-]{1,100}",ctx):
    c,ep=run(["docker","context","inspect",ctx,"--format","{{.Endpoints.docker.Host}}"])
    if c==0 and ep.startswith("unix:///"):
        try:
            if stat.S_ISSOCK(Path(ep[7:]).stat().st_mode): endpoint=ep
        except OSError: pass
docker_disk=None
if endpoint:
    c,p=run(["docker","--host",endpoint,"info","--format","{{.DockerRootDir}}"])
    if c==0 and p.startswith("/"):
        try: docker_disk=shutil.disk_usage(p).free//1048576
        except OSError: pass
before,after=root/"before.txt",root/"after.txt"
same=None
if regular(before) and regular(after) and max(before.stat().st_size,after.stat().st_size)<=65536:
    same=before.read_bytes()==after.read_bytes()
venv=log(root/"venv.log"); install=log(root/"install.log"); smoke=log(root/"smoke.log")
runner=log(root/"runner.log")
failure_phase=None
failure=root/"failure.json"
if regular(failure) and failure.stat().st_size<=4096:
    try:
        data=json.loads(failure.read_bytes())
        allowed={"arguments","remote_directory","dependencies","docker_socket","capacity","archive_integrity",
                 "before_snapshot","extract_archive","create_venv","install_dependencies","deployment_smoke",
                 "after_snapshot","final_receipt"}
        if data.get("schema")=="appsec.rc-vps-failure.v1" and data.get("status")=="incomplete" and data.get("phase") in allowed:
            failure_phase=data["phase"]
    except (ValueError,OSError,AttributeError,TypeError):
        pass
startup_causes=[]
deployment_dir=root/"deployment"
if deployment_dir.is_dir() and not deployment_dir.is_symlink():
    allowed_causes={"container_oom","container_exited","authenticated_request_rejected",
                    "application_http_500","host_loopback_unreachable","state_permissions","readiness_unresolved"}
    for path in sorted(deployment_dir.glob("startup-*.json"))[:3]:
        if regular(path) and path.stat().st_size<=8192:
            try:
                result=json.loads(path.read_bytes())
                cause=result.get("cause")
                if result.get("schema")=="appsec.rc-startup-diagnostics.v1" and cause in allowed_causes:
                    startup_causes.append(cause)
            except (ValueError,OSError,AttributeError,TypeError):
                pass
deployment=receipt(deployment_dir/"receipt.json"); final=receipt(root/"receipt.json")
phase=("completion_receipt_present" if final=="verified_isolated_vps_restart" else
       "postflight_or_final_receipt" if deployment=="verified_container_restart" else
       "deployment_smoke" if smoke["present"] else "dependency_installation" if install["present"] else
       "venv_or_pre_install" if (root/"venv").exists() else "extract_or_venv" if (root/"source").exists() else
       "snapshot_or_source_preparation" if regular(before) else "preflight_or_before_snapshot")
print(json.dumps({"schema":"appsec.rc-vps-read-only-diagnosis.v1","phase_inferred_from_files":phase,
    "archive_present_and_private":regular(a),"archive_revision_matches":archive_ok,
    "recorded_failure_phase":failure_phase,"startup_failure_categories":startup_causes,"required_tools_available":all(shutil.which(x) for x in ("git","tar","docker","curl","python3")),
    "python_venv_available":run([sys.executable,"-I","-B","-c","import ensurepip, venv"])[0]==0,"python_version":".".join(map(str,sys.version_info[:3])),
    "available_ram_mib_now":mem,"workspace_free_mib_now":shutil.disk_usage(root).free//1048576,
    "local_docker_socket":bool(endpoint),"docker_free_mib_now":docker_disk,
    "before_snapshot_present":regular(before),"after_snapshot_present":regular(after),"snapshots_identical":same,
    "runner_log":runner,"venv_log":venv,"install_log":install,"smoke_log":smoke,"deployment_receipt_status":deployment,"final_receipt_status":final,
    "mutations_performed":0,"production_approved":False,
    "limitations":["phase_inferred_not_exact_exit_line","current_resources_not_historical","no_raw_log_printed"]},indent=2))
PY
