"""Buildless offline CodeQL analysis of the admitted public Java cohort and its local packages."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import time

from .codeql_review_import import diagnostics, normalize_rows
from .operational_scan import environment
from .review import read_scan, MAX_SARIF_BYTES


def contextual_sources(source, scope):
    listing = source._git("ls-tree","-r","--name-only","-z",source.commit,"--","src/main/java")
    candidates = [p.decode() for p in listing.split(b"\0") if p.endswith(b".java")]
    prefix = "src/main/java/"
    packages = {}
    for path in candidates:
        pkg = path[len(prefix):].rsplit("/",1)[0].replace("/",".")
        packages.setdefault(pkg,[]).append(path)
    # Include referenced project packages, but never expand a cohort into all its siblings.
    seen_packages = {p[len(prefix):].rsplit("/",1)[0].replace("/",".") for p in scope}
    pending = list(scope)
    files = {}
    total = 0
    while pending:
        path = pending.pop()
        if path in files:
            continue
        cite = source.lookup(path,1,1)
        raw = source._git("cat-file","blob",cite["blob"])
        total += len(raw)
        if len(files)>=96 or total>8*1024*1024 or hashlib.sha256(raw).hexdigest()!=cite["sha256"]:
            raise ValueError("CodeQL context exceeds budget or differs from Git")
        files[path] = (raw,cite["sha256"])
        names = re.findall(rb'\b(?:[A-Za-z_$][\w$]*\.)+[A-Za-z_$*][\w$]*',raw)
        for name in names:
            parts = name.decode("ascii").split(".")
            while len(parts)>1:
                parts.pop()
                pkg = ".".join(parts)
                if pkg in packages:
                    if pkg not in seen_packages:
                        seen_packages.add(pkg)
                        pending.extend(packages[pkg])
                    break
    return files


def command(cli,args,check):
    deadline = time.monotonic()+420
    with subprocess.Popen([cli,*args],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL,start_new_session=True,env=environment()) as proc:
        try:
            while proc.poll() is None:
                check()
                if time.monotonic()>=deadline:
                    raise TimeoutError("CodeQL stage timeout")
                time.sleep(.5)
            if proc.returncode:
                raise ValueError("CodeQL command failed")
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid,signal.SIGKILL)
                proc.wait()


def scan(source, scope, folder, check):
    from .audit_execution import PUBLIC
    if source.commit!=PUBLIC[1]:
        raise ValueError("CodeQL public commit required")
    folder=folder.resolve()
    folder.mkdir(mode=0o700)
    artifact=folder/"codeql.sarif"
    src=folder/"source"
    manifest={}
    notices=[]
    excluded=0
    normalized=[]
    version=None
    issue=None
    try:
        cli=os.environ.get("RC_CODEQL_BIN","")
        if not cli or not Path(cli).is_absolute():
            raise ValueError("Operator CodeQL binary required")
        memory=next(int(x.split()[1]) for x in Path("/proc/meminfo").read_text().splitlines() if x.startswith("MemAvailable:"))
        if memory<3072*1024 or shutil.disk_usage(folder).free<15*1024**3:
            raise ValueError("Insufficient CodeQL resources")
        version=json.loads(subprocess.check_output([cli,"version","--format=json"],env=environment(),
                                                   stderr=subprocess.DEVNULL,timeout=15))["version"]
        if version!="2.27.6":
            raise ValueError("Unverified CodeQL version")
        files=contextual_sources(source,scope)
        for path,(raw,sha) in files.items():
            target=src/path
            target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(raw)
            manifest[path]=sha
        database=str(folder/"database")
        opts=["--threads=1","--ram=2048"]
        command(cli,["database","create",database,"--language=java","--build-mode=none",
                     "--source-root="+str(src),*opts],check)
        command(cli,["database","analyze",database,"codeql/java-queries","--format=sarifv2.1.0",
                     "--output="+str(artifact),*opts],check)
        if artifact.stat().st_size>MAX_SARIF_BYTES:
            raise ValueError("SARIF size limit")
        rows,receipt=read_scan(artifact)
        normalized,excluded=normalize_rows(rows,src,set(scope))
        for row in normalized:
            row["source_citation_id"]=source.lookup(row["file"],row["line"],row["line"])["id"]
        notices=diagnostics(json.loads(artifact.read_bytes()))
    except (ValueError,OSError,KeyError,subprocess.SubprocessError) as exc:
        _,receipt=read_scan(artifact)
        issue=str(exc) if type(exc) is ValueError and str(exc) in (
            "Operator CodeQL binary required","Insufficient CodeQL resources","Unverified CodeQL version",
            "CodeQL command failed","SARIF size limit") else "CodeQL evidence unavailable"
        receipt["issues"]=sorted(set(receipt["issues"])|{"codeql_incomplete"})
        normalized=[]
    return normalized,receipt,notices,dict(origin="worker_execution",version=version,issue=issue,
        context_manifest=manifest,excluded_context_observations=excluded,commands=["database create --build-mode=none",
        "database analyze codeql/java-queries"],threads=1,ram_mb=2048,artifact=receipt,diagnostics=notices)
