"""Bounded Gitleaks directory scan and deliberately metadata-only SARIF.

Trusted pinned local image, explicit tracked text files, no history or target
execution. Raw scanner output is temporary and may contain sensitive data.
This is not the existing PR gate and never asserts repository-wide coverage.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import uuid

from .benchmark_preflight import check_images
from .source_evidence import GitEvidence
from .sqli_audit import read_bound

IMAGE_PATTERN=r"(?:ghcr\.io/gitleaks/gitleaks|zricethezav/gitleaks|gitleaks/gitleaks)@sha256:[0-9a-f]{64}"
MAX_REPORT=8*1024*1024
MAX_FILES=100
MAX_TOTAL=8*1024*1024
RULE="secret-candidate"
CONFIG='[extend]\nuseDefault = true\n'
FIXTURE_CONFIG=CONFIG+'''
[[rules]]
id = "penguin-synthetic-marker"
description = "Synthetic acceptance marker"
regex = 'PENGUIN_TEST_TOKEN_([A-Z0-9]{24})'
secretGroup = 1
'''


def require(ok):
    if not ok:
        raise ValueError("Invalid secret scan contract")


def image_ref(image):
    require(isinstance(image,str) and re.fullmatch(IMAGE_PATTERN,image) is not None)
    return image


def stage(source,paths,folder):
    require(1<=len(paths)<=MAX_FILES and len(set(paths))==len(paths))
    manifest={}
    total=0
    for name in sorted(paths):
        require(isinstance(name,str) and not any(p in (".git",".gitleaksignore",".gitleaks.toml") for p in name.split("/")))
        anchor=source.lookup(name,1,1)
        raw=source._git("cat-file","blob",anchor["blob"])
        require(hashlib.sha256(raw).hexdigest()==anchor["sha256"])
        total+=len(raw)
        require(total<=MAX_TOTAL and b"\0" not in raw and b"\r" not in raw.replace(b"\r\n",b""))
        # Reuse the source evidence line convention (LF), not splitlines().
        lines=raw.decode("utf-8").split("\n")
        if lines[-1]=="":
            lines.pop()
        dest=folder/name
        dest.parent.mkdir(parents=True,exist_ok=True,mode=0o755)
        dest.write_bytes(raw)
        dest.chmod(0o444)
        manifest[name]={"sha256":anchor["sha256"],"lines":len(lines)}
    return manifest


def normalize(doc,manifest,exit_code):
    require(isinstance(doc,list) and len(doc)<=10000 and type(exit_code) is int)
    require((exit_code==0 and not doc) or (exit_code==42 and bool(doc)))
    rows=[]
    for record in doc:
        require(isinstance(record,dict))
        path=record.get("File")
        require(isinstance(path,str))
        if path.startswith("/src/"):
            path=path[len("/src/"):]
        elif path.startswith("./"):
            path=path[2:]
        require(path in manifest)
        start,end=record.get("StartLine"),record.get("EndLine")
        require(type(start) is int and type(end) is int and 1<=start<=end<=manifest[path]["lines"])
        # Never retain scanner-provided rule descriptions, match text, secrets,
        # entropy, fingerprints, commit metadata, or arbitrary properties.
        rows.append({"ruleId":RULE,"level":"warning",
                     "message":{"text":"Potential secret exposure; restricted manual review required."},
                     "locations":[{"physicalLocation":{"artifactLocation":{"uri":path},
                                    "region":{"startLine":start,"endLine":end}}}]})
    return {"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks","rules":[
                {"id":RULE,"defaultConfiguration":{"level":"warning"}}]}},
            "invocations":[{"executionSuccessful":True}],"results":rows}]}


def run_scan(checkout,commit,paths,image,output,*,synthetic=False):
    image=image_ref(image)
    preflight=check_images({"gitleaks":image})
    if preflight["status"]!="ready":
        return {"schema":"appsec.secret-scan.v1","status":"blocked","preflight":preflight,
                "review_required":True,"scanner_runs":0}
    require(not output.exists())
    source=GitEvidence(checkout,commit)
    config=FIXTURE_CONFIG if synthetic else CONFIG
    # Raw report and source never enter the durable output folder.
    with tempfile.TemporaryDirectory(prefix="penguin-secret-") as tmp:
        root=Path(tmp)
        src=root/"source"
        src.mkdir(mode=0o755)
        src.chmod(0o755)
        manifest=stage(source,paths,src)
        policy=root/"policy.toml"
        policy.write_text(config,encoding="utf-8")
        policy.chmod(0o444)
        ignore=root/"empty.ignore"
        ignore.touch()
        ignore.chmod(0o444)
        reports=root/"report"
        reports.mkdir(mode=0o700)
        job="penguin-secret-"+uuid.uuid4().hex
        command=["docker","run","--name",job,"--rm","--pull=never","--network","none",
                 "--read-only","--tmpfs","/tmp:rw,noexec,nosuid,size=64m","--memory=512m",
                 "--cpus=1","--pids-limit=128","--cap-drop=ALL","--security-opt=no-new-privileges",
                 "-v",f"{src}:/src:ro","-v",f"{policy}:/policy.toml:ro",
                 "-v",f"{ignore}:/empty.ignore:ro","-v",f"{reports}:/out",
                 image,"dir","/src","--config=/policy.toml","--gitleaks-ignore-path=/empty.ignore",
                 "--ignore-gitleaks-allow","--redact=100","--no-banner","--no-color",
                 "--report-format=json","--report-path=/out/raw.json","--exit-code=42","--timeout=90"]
        code=None
        try:
            code=subprocess.run(command,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=120).returncode
        except subprocess.TimeoutExpired:
            subprocess.run(["docker","rm","-f",job],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                           timeout=15,check=False)
            return {"schema":"appsec.secret-scan.v1","status":"incomplete","reason":"scanner_timeout",
                    "scanner_runs":1,"review_required":True}
        try:
            require(code in (0,42))
            doc=json.loads(read_bound(reports/"raw.json",MAX_REPORT))
            sarif=normalize(doc,manifest,code)
            for name,row in manifest.items():
                read_bound(src/name,256*1024,row["sha256"])
        except (OSError,ValueError,TypeError,KeyError,RecursionError):
            return {"schema":"appsec.secret-scan.v1","status":"incomplete","reason":"scanner_or_report_invalid",
                    "exit_code":code,"scanner_runs":1,"review_required":True}
        # Do not store source content digests in the outward-facing result:
        # short/predictable source files can make those guessable.
        safe=json.dumps(sarif,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
        output.mkdir(mode=0o700,parents=False,exist_ok=False)
        (output/"gitleaks.sarif").write_bytes(safe)
        result={"schema":"appsec.secret-scan.v1","status":"selected_scope_scanned",
                "commit":commit,"image":image,"policy_sha256":hashlib.sha256(config.encode()).hexdigest(),
                "selected_files":len(manifest),"observations":len(sarif["runs"][0]["results"]),
                "sarif_sha256":hashlib.sha256(safe).hexdigest(),"scanner_runs":1,"review_required":True,
                "limitations":["directory_scan_not_git_history","selected_text_files_only",
                    "scanner_rules_may_skip_content","no_secret_value_or_validity_claim",
                    "raw_report_temporary_not_retained","not_automatic_pr_gate"]}
        (output/"summary.json").write_text(json.dumps(result,indent=2)+"\n")
        return result


def smoke(image,output):
    # Synthetic content only. No real service credential is created or checked.
    with tempfile.TemporaryDirectory(prefix="penguin-gitleaks-fixture-") as tmp:
        root=Path(tmp)
        (root/"positive.txt").write_text("PENGUIN_TEST_TOKEN_"+"A1"*12+"\n")
        (root/"negative.txt").write_text("ordinary fixture text\n")
        def git(*args):
            return subprocess.check_output(["git","-C",str(root),*args],stderr=subprocess.DEVNULL,
                                           timeout=15).decode().strip()
        git("init","-q")
        git("add","positive.txt","negative.txt")
        git("-c","user.name=Fixture","-c","user.email=fixture@example.invalid",
            "-c","commit.gpgsign=false","commit","-qm","synthetic acceptance")
        result=run_scan(root,git("rev-parse","HEAD"),["positive.txt","negative.txt"],image,output,synthetic=True)
        if result["status"]=="selected_scope_scanned":
            sarif=json.loads((output/"gitleaks.sarif").read_bytes())
            paths={r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in sarif["runs"][0]["results"]}
            require(paths=={"positive.txt"})
            result["synthetic_positive_detected"]=True
            result["synthetic_negative_unflagged"]=True
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--image",required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--smoke",action="store_true")
    p.add_argument("--checkout",type=Path)
    p.add_argument("--commit")
    p.add_argument("--path",action="append",default=[])
    a=p.parse_args()
    os.umask(0o077)
    if a.smoke:
        require(a.checkout is None and a.commit is None and not a.path)
        result=smoke(a.image,a.output)
    else:
        require(os.getenv("APPSEC_SECRET_LOCAL_SCAN_CONSENT")=="yes")
        require(a.checkout is not None and a.commit is not None and a.path)
        result=run_scan(a.checkout,a.commit,a.path,a.image,a.output)
    print(json.dumps(result,indent=2))
    return 0 if result["status"]=="selected_scope_scanned" else 2


if __name__=="__main__":
    raise SystemExit(main())
