"""Bounded local scanner worker over immutable Git objects.

Ordinary reports are PRIVATE, not cleared for external publication. The
operator supplies a trusted local checkout, exact revision and secret scope.
No checkout filters, builds of target code, package installation or network
inside scanning containers. Selected secret paths are always excluded.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import subprocess
import tempfile
import time
import uuid
import unicodedata
import zipfile

from .source_evidence import GitEvidence,OID
from .java_pipeline import IMAGE as PMD
from .secret_pair import IMAGE as GITLEAKS
from .gitleaks_scan import run_scan
from .secret_restrictions import validate_secret_sarif
from .dependency_inventory import FILES,project,read_local,validate_inventory
from .review import compare,write_report,read_scan
from .verify_bundle import verify,MAX_RAW
from .product_runtime import hashfile
from .durable_workflow import encode,digest

ROOT=Path(__file__).resolve().parent
SEMGREP="semgrep/semgrep@sha256:6b9720fe4840fd9469f9189ce61a8cfa5ff6200c786e7ef5a822c3ec58f880c8"
TRIVY="aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"
TOOLS=("semgrep","bandit","pmd","trivy","trivy-iac")
CONTROL={".git",".gitignore",".gitattributes",".gitmodules",".semgrepignore",
         ".semgrep.yml",".semgrep.yaml",".bandit",".trivyignore",".trivyignore.yaml",
         ".trivyignore.yml","trivy.yaml","trivy.yml",".trivy.yaml",".trivy.yml",
         ".gitleaksignore",".gitleaks.toml","gitleaks.toml"}
MAX_FILES=1000
MAX_FILE=2*1024*1024
MAX_TOTAL=64*1024*1024


def require(ok,message):
    if not ok:
        raise ValueError(message)


def environment():
    return {k:v for k,v in os.environ.items() if k in
            ("PATH","HOME","TMPDIR","LANG","LC_ALL","LC_CTYPE","SYSTEMROOT")}


def tree(checkout,commit):
    source=GitEvidence(checkout,commit)
    raw=source._git("ls-tree","-r","-l","-z",commit)
    entries=raw.split(b"\0")[:-1]
    require(len(entries)<=10000,"Tree exceeds entry budget")
    rows={}
    folded=set()
    prefixes={}
    for entry in entries:
        header,name=entry.split(b"\t",1)
        mode,kind,oid,size=header.decode("ascii").split()
        path=name.decode("utf-8")
        folded_path=unicodedata.normalize("NFC",path).casefold()
        require(len(path)<=1024 and path and not any(ord(c)<32 or ord(c)==127 for c in path)
                and not any(c in path for c in ("\\",":","%","?","#"))
                and not any(p in ("",".","..") for p in path.split("/"))
                and folded_path not in folded,"Unsafe or ambiguous tree path")
        folded.add(folded_path)
        pieces=path.split("/")
        for i in range(1,len(pieces)+1):
            prefix="/".join(pieces[:i])
            previous=prefixes.setdefault(unicodedata.normalize("NFC",prefix).casefold(),prefix)
            require(previous==prefix,"Case-folded directory collision")
        require(OID.fullmatch(oid) is not None,"Invalid object identity")
        regular=mode in ("100644","100755") and kind=="blob" and size.isdecimal()
        rows[path]={"oid":oid,"size":int(size) if regular else None,"regular":regular}
    return source,rows


def selected_tree(rows,restricted):
    selected={}
    omitted={}
    total=0
    for path,r in sorted(rows.items()):
        if path in restricted:
            omitted[path]="explicit_secret_scope_excluded"
        elif any(p.casefold() in CONTROL or p.casefold().startswith(".gitleaks") for p in path.split("/")):
            omitted[path]="scanner_control_file"
        elif not r["regular"]:
            omitted[path]="nonregular_entry"
        elif r["size"]>MAX_FILE:
            omitted[path]="file_size_limit"
        else:
            selected[path]=r
            total+=r["size"]
    require(len(selected)<=MAX_FILES and total<=MAX_TOTAL,"Snapshot exceeds scan budget")
    return selected,omitted


def materialize(source,selected,dest):
    dest.mkdir(mode=0o755)
    dest.chmod(0o755)
    manifest={}
    for path,row in selected.items():
        raw=source._git("cat-file","blob",row["oid"])
        require(len(raw)==row["size"],"Git blob size mismatch")
        f=dest/path
        f.parent.mkdir(parents=True,exist_ok=True)
        for p in f.parents:
            p.chmod(0o755)
            if p==dest:
                break
        f.write_bytes(raw)
        f.chmod(0o444)
        manifest[path]=hashlib.sha256(raw).hexdigest()
    return manifest


def image_id(name):
    raw=subprocess.check_output(["docker","image","inspect","--format","{{.Id}}",name],
                                env=environment(),stderr=subprocess.DEVNULL,timeout=20).decode().strip()
    require(re.fullmatch(r"sha256:[0-9a-f]{64}",raw) is not None,"Invalid Docker image identity")
    return raw


def db_files(cache):
    cache=Path(cache)
    files={}
    for name in ("db/trivy.db","db/metadata.json"):
        f=cache/name
        require(f.is_file() and not f.is_symlink() and not f.parent.is_symlink()
                and 0<f.stat().st_size<=2*1024**3,"Cached Trivy database missing or invalid")
        files[name]=hashfile(f)
    return files


def policy_binding(bandit,cache,synthetic=False):
    require(re.fullmatch(r"sha256:[0-9a-f]{64}",bandit) is not None,"Bandit image ID required")
    images={"semgrep":SEMGREP,"bandit":bandit,"pmd":PMD,"trivy":TRIVY,"gitleaks":GITLEAKS}
    return {"images":{k:{"ref":v,"id":image_id(v)} for k,v in images.items()},
            "rules":{n:hashfile(ROOT/n) for n in ("rules.yml","pmd-product.xml","Dockerfile.scanners",
                     "operational_scan.py","gitleaks_scan.py","secret_pair.py","review.py","dependency_inventory.py",
                     "sarif_levels.py","vulnerability_metadata.py")},
            "trivy_database":db_files(cache),"synthetic_secret_rule":synthetic}


def bounded_process(command,dest,*,limit=MAX_RAW,timeout=300,check=None,cwd=None,home=None):
    """Drain stdout with a real byte/time ceiling, no target stderr persisted.

    Unix worker (macOS/Linux). No shell, no inherited API credentials.
    """
    require(type(limit) is int and 0<limit<=MAX_RAW and timeout>0,"Invalid process budget")
    count=0
    deadline=time.monotonic()+timeout
    env=environment()
    if home is not None:
        env["HOME"]=str(home)
    with dest.open("xb") as output, subprocess.Popen(command,stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,env=env,cwd=cwd) as process:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout,selectors.EVENT_READ)
                while True:
                    if check is not None:
                        check()
                    left=deadline-time.monotonic()
                    if left<=0:
                        raise subprocess.TimeoutExpired(command,timeout)
                    if not selector.select(min(left,0.25) if check is not None else left):
                        if check is not None:
                            continue
                        raise subprocess.TimeoutExpired(command,timeout)
                    chunk=os.read(process.stdout.fileno(),min(65536,limit-count+1))
                    if not chunk:
                        break
                    count+=len(chunk)
                    require(count<=limit,"Scanner output exceeds byte budget")
                    output.write(chunk)
            if check is None:
                return process.wait(timeout=max(0.001,deadline-time.monotonic()))
            while process.poll() is None:
                check()
                if time.monotonic()>=deadline:
                    raise subprocess.TimeoutExpired(command,timeout)
                time.sleep(0.05)
            check()
            return process.returncode
        except BaseException:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=15)
            raise


def capture(dest,image,args,mounts,*,entrypoint=None,check=None,container_env=None):
    job="penguin-operational-"+uuid.uuid4().hex
    cmd=["docker","run","--name",job,"--rm","--pull=never","--network","none",
         "--cpus=2","--memory=2g","--pids-limit=256","--cap-drop=ALL","--security-opt=no-new-privileges"]
    for src,target,mode in mounts:
        require(":" not in str(src),"Unsupported mount path")
        cmd+=["-v",f"{src}:{target}:{mode}"]
    if container_env is not None:
        require(container_env=={"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY":"/osv"},"Unsupported scanner environment")
        cmd+=["-e","OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/osv"]
    if entrypoint:
        cmd+=["--entrypoint",entrypoint]
    cmd+=[image,*args]
    # Ordinary output stays private. Bound the stream before it reaches disk.
    abnormal=True
    try:
        try:
            code=bounded_process(cmd,dest,**({"check":check} if check is not None else {}))
            abnormal=code!=0
        except subprocess.TimeoutExpired:
            code=124
    finally:
        if abnormal:
            subprocess.run(["docker","rm","-f",job],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                           env=environment(),timeout=20,check=False)
    dest.with_suffix(".exitcode").write_text(str(code if 0<=code<=255 else 1)+"\n")
    return code


def scan_revision(checkout,commit,secret_paths,out,policy,cache,*,synthetic=False,allow_absent=False,check=None):
    def checkpoint():
        if check is not None:
            check()
    def run_capture(*args,**kwargs):
        checkpoint()
        return capture(*args,**kwargs,**({"check":check} if check is not None else {}))
    checkpoint()
    out=Path(out)
    out.mkdir(mode=0o700)
    source,rows=tree(checkout,commit)
    require(secret_paths and (allow_absent or set(secret_paths)<=set(rows)),"Explicit secret scope required on every revision")
    present=sorted(set(secret_paths)&set(rows))
    if present:
        secret=run_scan(checkout,commit,present,GITLEAKS,out/"secret",synthetic=synthetic)
        checkpoint()
        require(secret["status"]=="selected_scope_scanned","Restricted scanner did not complete")
        doc=json.loads((out/"secret/gitleaks.sarif").read_bytes())
        doc["runs"][0]["invocations"][0]["toolExecutionNotifications"]=[
            {"level":"warning","message":{"text":"Selected tracked files only; repository-wide coverage not established."}}]
        validate_secret_sarif(doc)
        (out/"secret.sarif").write_bytes(encode(doc))
        (out/"secret.exitcode").write_text("0\n")
    else:
        # New/deleted secret-scope files: no invocation and no fabricated SARIF.
        # The paired report will explicitly retain a missing-artifact diagnostic.
        secret={"status":"selected_scope_absent","observations":0,"scanner_runs":0}
    selected,omitted=selected_tree(rows,set(secret_paths))
    require(bool(selected),"Empty ordinary scan scope")
    calls=0
    images={k:v["id"] for k,v in policy["images"].items()}
    with tempfile.TemporaryDirectory(prefix="penguin-operational-source-") as tmp:
        root=Path(tmp)
        src=root/"src"
        manifest=materialize(source,selected,src)
        mounts=[(src,"/src","ro")]
        rules=root/"rules.yml";rules.write_bytes((ROOT/"rules.yml").read_bytes());rules.chmod(0o444)
        pmd=root/"pmd.xml";pmd.write_bytes((ROOT/"pmd-product.xml").read_bytes());pmd.chmod(0o444)
        require(hashfile(rules)==policy["rules"]["rules.yml"] and hashfile(pmd)==policy["rules"]["pmd-product.xml"],
                "Policy changed")
        run_capture(out/"semgrep.sarif",images["semgrep"],
                ["semgrep","scan","--metrics=off","--disable-version-check","--no-git-ignore","--strict","--config","/policy.yml","--sarif","/src"],
                mounts+[(rules,"/policy.yml","ro")]);calls+=1
        run_capture(out/"bandit.sarif",images["bandit"],["-r","/src","--ini","/dev/null","--exit-zero","-f","sarif"],
                mounts,entrypoint="bandit");calls+=1
        if any(p.endswith(".java") for p in selected):
            run_capture(out/"pmd.sarif",images["pmd"],["check","-d","/src","-R","/policy.xml","-f","sarif",
                    "--no-progress","--no-cache","--no-fail-on-violation"],mounts+[(pmd,"/policy.xml","ro")]);calls+=1
        else:
            (out/"pmd.sarif").write_bytes(encode({"version":"2.1.0","runs":[{"tool":{"driver":{"name":"PMD"}},
                "invocations":[{"executionSuccessful":True,"toolExecutionNotifications":[{"level":"note",
                "message":{"text":"No selected Java source; scanner not invoked."}}]}],"results":[]}]}))
            (out/"pmd.exitcode").write_text("0\n")
        local_cache=root/"cache";(local_cache/"db").mkdir(parents=True)
        for name,checksum in policy["trivy_database"].items():
            shutil.copyfile(Path(cache)/name,local_cache/name)
            require(hashfile(local_cache/name)==checksum,"Trivy cache changed")
        trivy_mounts=mounts+[(local_cache,"/cache","rw")]
        prefix=["--cache-dir","/cache","fs","--disable-telemetry","--offline-scan",
                "--skip-db-update","--skip-java-db-update","--skip-check-update","--ignorefile","/dev/null"]
        code=run_capture(out/"trivy.native.json",images["trivy"],prefix+["--scanners","vuln","--format","json","/src"],trivy_mounts);calls+=1
        if code==0:
            # Only the native artifact is mounted read-only for conversion.
            run_capture(out/"trivy.sarif",images["trivy"],["convert","--format","sarif","/input.json"],
                    [(out/"trivy.native.json","/input.json","ro")]);calls+=1
        run_capture(out/"trivy-iac.sarif",images["trivy"],prefix+["--scanners","misconfig","--format","sarif","/src"],trivy_mounts);calls+=1
        run_capture(out/"dependencies.cdx.json",images["trivy"],prefix+["--format","cyclonedx","/src"],trivy_mounts);calls+=1
        require(db_files(local_cache)==policy["trivy_database"],"Trivy database changed during scan")
        require(all(hashfile(src/p)==v for p,v in manifest.items()),"Snapshot changed during scan")
    checkpoint()
    require(policy_binding(images["bandit"],cache,synthetic)==policy,"Policy, images or database changed")
    # Private manifest: never persist hashes of selected secret files.
    receipt={"schema":"appsec.operational-scan.v1","commit":commit,"policy":digest(encode(policy)),
             "selected":manifest,"omitted":omitted,"secret_scope":sorted(secret_paths),
             "secret_status":secret["status"],"secret_observations":secret["observations"],
             "secret_present_count":len(present),
             "scanner_invocations":calls+secret["scanner_runs"],
             "coverage":{t:read_scan(out/(t+".sarif"))[1] for t in TOOLS},
             "artifacts":{f.name:hashfile(f) for f in out.iterdir() if f.is_file()}}
    (out/"scan.json").write_bytes(encode(receipt))
    return receipt


def checked_scan(folder,receipt):
    require(not (folder/"scan.json").is_symlink() and json.loads((folder/"scan.json").read_bytes())==receipt,"Scan receipt changed")
    require({f.name for f in folder.iterdir() if f.is_file()}==set(receipt["artifacts"])|{"scan.json"},
            "Unexpected scan artifact set")
    for name,checksum in receipt["artifacts"].items():
        require(Path(name).name==name and (folder/name).is_file() and
                not (folder/name).is_symlink() and hashfile(folder/name)==checksum,"Scan artifact changed")
    return receipt


def bundle_pair(before,after,out,repository,base_receipt,head_receipt,*,secret=False):
    checked_scan(before,base_receipt);checked_scan(after,head_receipt)
    require(base_receipt["policy"]==head_receipt["policy"],"Comparison policy mismatch")
    out.mkdir(mode=0o700)
    evidence=out/"evidence";evidence.mkdir(mode=0o700)
    tools=("gitleaks",) if secret else TOOLS
    for side,folder in (("base",before),("head",after)):
        for tool in tools:
            name="secret" if secret else tool
            for ext in ("sarif","exitcode"):
                f=folder/(name+"."+ext)
                if f.exists():
                    shutil.copyfile(f,evidence/(side+"-"+tool+"."+ext))
    if not secret:
        for name in FILES.values():
            source_name="trivy.native.json" if name=="head-trivy.native.json" else name
            for f,d in ((after/source_name,evidence/name),(after/Path(source_name).with_suffix(".exitcode"),(evidence/name).with_suffix(".exitcode"))):
                if f.exists():
                    shutil.copyfile(f,d)
    coverage={}
    statuses,rows=compare(evidence,tools,coverage)
    report={"repo":repository,"commit":head_receipt["commit"],
            "title":"Restricted selected secret review" if secret else "Local operational scan",
            "tools":statuses,"findings":rows,"coverage":coverage}
    if not secret:
        report["dependency_inventory"]=validate_inventory(project(read_local(evidence)))
    write_report(report,out)
    bundle=out/"bundle.zip"
    with zipfile.ZipFile(bundle,"x",zipfile.ZIP_DEFLATED) as z:
        z.write(out/"report.json","report.json")
        for p in sorted(evidence.iterdir()):
            z.write(p,"evidence/"+p.name)
        require(verify(z,report).startswith("verified:"),"Bundle verification failed")
    return {"bundle_sha256":hashfile(bundle),"report":report}
