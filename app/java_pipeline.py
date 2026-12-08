"""PMD product scanner: immutable tracked Java files, no build or execution."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import tempfile
import uuid
from .benchmark_preflight import check_images
from .source_evidence import GitEvidence

IMAGE="pmdcode/pmd@sha256:bafb2fb0fd8754e4fd197aea46265ad623fd4fb2341aa788144f64edfbe3d30e"
POLICY=Path(__file__).with_name("pmd-product.xml")
MAX_FILES=500
MAX_FILE=256*1024
MAX_TOTAL=32*1024*1024


def require(ok,message):
    if not ok:
        raise ValueError(message)


def entries(source):
    rows=[]
    total=0
    raw=source._git("ls-tree","-r","-l","-z",source.commit)
    for entry in raw.split(b"\0"):
        if not entry:
            continue
        header,name=entry.split(b"\t",1)
        if not name.endswith(b".java"):
            continue
        path=name.decode("utf-8")
        mode,kind,oid,size=header.decode("ascii").split()
        require(mode in ("100644","100755") and kind=="blob" and size.isdecimal(),
                "Unsupported Java tree entry")
        require(len(path)<=1024 and not PurePosixPath(path).is_absolute() and
                "\\" not in path and not any(p in ("",".","..",".git") for p in path.split("/")) and
                not any(ord(c)<32 or ord(c)==127 for c in path),"Unsafe Java path")
        size=int(size)
        total+=size
        require(len(rows)<MAX_FILES and size<=MAX_FILE and total<=MAX_TOTAL,"Java scope exceeds limits")
        rows.append((path,oid,size))
    return rows


def scan(checkout,commit,folder,side):
    require(side in ("base","head"),"Unknown comparison side")
    folder=Path(folder)
    folder.mkdir(parents=True,exist_ok=True)
    sarif=folder/(side+"-pmd.sarif")
    codefile=sarif.with_suffix(".exitcode")
    receipt=folder/(side+"-pmd.scope.json")
    require(not any(p.exists() or p.is_symlink() for p in (sarif,codefile,receipt)),"New artifact paths required")
    result={"schema":"appsec.pmd-scope.v1","commit":commit,"image":IMAGE,
            "policy_sha256":hashlib.sha256(POLICY.read_bytes()).hexdigest(),
            "status":"blocked","scanner_runs":0}
    try:
        source=GitEvidence(checkout,commit)
        rows=entries(source)
        result["selected_files"]=len(rows)
        if not rows:
            # Empty tracked Java scope, not a scanner invocation.
            doc={"version":"2.1.0","runs":[{"tool":{"driver":{"name":"PMD"}},
                 "invocations":[{"executionSuccessful":True,"toolExecutionNotifications":[
                 {"level":"note","message":{"text":"No tracked Java files in this revision; scanner not invoked."}}]}],
                 "results":[]}]}
            sarif.write_text(json.dumps(doc))
            codefile.write_text("0\n")
            result["status"]="no_java_files"
        elif check_images({"pmd":IMAGE})["status"]!="ready":
            result["reason"]="pinned_image_unavailable"
        else:
            with tempfile.TemporaryDirectory(prefix="penguin-pmd-") as tmp:
                root=Path(tmp)
                src=root/"source"
                src.mkdir(mode=0o755)
                src.chmod(0o755)
                for name,oid,size in rows:
                    data=source._git("cat-file","blob",oid)
                    require(len(data)==size and b"\0" not in data,"Invalid Java blob")
                    data.decode("utf-8")
                    dest=src/name
                    dest.parent.mkdir(parents=True,exist_ok=True)
                    for parent in dest.parents:
                        if parent==src:
                            break
                        parent.chmod(0o755)
                    dest.write_bytes(data)
                    dest.chmod(0o444)
                policy=root/"policy.xml"
                policy.write_bytes(POLICY.read_bytes())
                policy.chmod(0o444)
                job="penguin-pmd-"+uuid.uuid4().hex
                command=["docker","run","--name",job,"--rm","--pull=never","--network","none",
                    "--cpus=1","--memory=1100m","--pids-limit=160","--cap-drop=ALL",
                    "--security-opt=no-new-privileges","-e","JAVA_OPTS=-Xmx700m",
                    "-v",f"{src}:/src:ro","-v",f"{policy}:/policy.xml:ro",IMAGE,
                    "check","-d","/src","-R","/policy.xml","-f","sarif","--no-progress","--no-cache","--no-fail-on-violation"]
                result["scanner_runs"]=1
                with sarif.open("wb") as out:
                    try:
                        rc=subprocess.run(command,stdout=out,stderr=subprocess.DEVNULL,timeout=240).returncode
                    except subprocess.TimeoutExpired:
                        subprocess.run(["docker","rm","-f",job],stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL,timeout=15,check=False)
                        rc=124
                codefile.write_text(str(rc)+"\n")
                from .review import read_scan
                _,coverage=read_scan(sarif)
                result["status"]="scanned" if not coverage["issues"] else "incomplete"
                result["issues"]=coverage["issues"]
        if sarif.is_file():
            result["sarif_sha256"]=hashlib.sha256(sarif.read_bytes()).hexdigest()
    except (OSError,ValueError,UnicodeError,subprocess.SubprocessError) as e:
        result.update(status="blocked",reason=type(e).__name__)
        # A partially constructed output cannot be considered a successful scan.
        if sarif.is_file():
            codefile.write_text("1\n")
    receipt.write_text(json.dumps(result,indent=2)+"\n")
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--checkout",type=Path,required=True)
    p.add_argument("--commit",required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--side",choices=("base","head"),required=True)
    a=p.parse_args()
    result=scan(a.checkout,a.commit,a.output,a.side)
    print(json.dumps(result,indent=2))
    return 0 if result["status"] in ("scanned","no_java_files") else 2


if __name__=="__main__":
    raise SystemExit(main())
