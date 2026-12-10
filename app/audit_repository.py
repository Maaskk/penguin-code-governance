"""Run ordinary SAST adapters on an operator-enrolled base/head pair.

Recovered Codex work with strict registry admission. Never execute target code.
Only selected tracked Java/Python files are scanned; not repository-wide coverage.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

from .operational_scan import ROOT, SEMGREP, PMD, capture, image_id
from .source_evidence import GitEvidence, OID
from .review import compare, read_scan

LIMIT = 256 * 1024

def _unique(pairs):
    result = {}
    for key,value in pairs:
        if key in result:
            raise ValueError("Duplicate registry field")
        result[key]=value
    return result

def _entry(item):
    if not isinstance(item,dict) or set(item)!={"repo","checkout","head","base","paths","bandit_image"}:
        raise ValueError("Unexpected registry fields")
    if (not isinstance(item["repo"],str) or not re.fullmatch(r"[\w.-]+/[\w.-]+",item["repo"])
            or not isinstance(item["checkout"],str) or not Path(item["checkout"]).is_absolute()
            or any(not isinstance(item[k],str) or not OID.fullmatch(item[k]) for k in ("base","head"))):
        raise ValueError("Pinned local Git objects required")
    paths=item["paths"]
    if (not isinstance(paths,list) or not 1<=len(paths)<=64
            or any(not isinstance(p,str) or len(p)>512 or not re.fullmatch(r"[A-Za-z0-9_./-]+\.(java|py)",p)
                   or any(c in ("",".","..") or c.startswith(".") for c in p.split("/")) for p in paths)
            or len(set(paths))!=len(paths) or len({p.casefold() for p in paths})!=len(paths)):
        raise ValueError("Invalid source allowlist")
    image=item["bandit_image"]
    if image is not None and (not isinstance(image,str) or not re.fullmatch(r"sha256:[a-f0-9]{64}",image)):
        raise ValueError("Unpinned Bandit adapter")
    return item

def enrollment(registry, report):
    if not registry:
        raise ValueError("Worker enrollment unavailable")
    # Bind validation to the same opened inode; never follow registry symlinks.
    fd=os.open(registry,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        meta=os.fstat(stream.fileno())
        if (not stat.S_ISREG(meta.st_mode) or meta.st_nlink!=1 or meta.st_size>LIMIT
                or meta.st_uid!=os.geteuid() or meta.st_mode & 0o077):
            raise ValueError("Private operator-owned registry required")
        raw=stream.read(LIMIT+1)
    if len(raw)>LIMIT:
        raise ValueError("Registry bounds")
    entries=json.loads(raw,object_pairs_hook=_unique)
    if not isinstance(entries,list) or not 1<=len(entries)<=64:
        raise ValueError("Registry bounds")
    entries=[_entry(item) for item in entries]
    hits=[e for e in entries if (e["repo"],e["head"])==(report["repo"],report["commit"])]
    if len(hits)!=1:
        raise ValueError("Exact repository enrollment required")
    return hits[0]

def scan_pair(item,folder,check,restricted):
    _entry(item)
    paths=item["paths"]
    if set(paths)&restricted:
        raise ValueError("Restricted paths overlap ordinary scope")
    configs={"semgrep":(SEMGREP,["semgrep","scan","--metrics=off","--disable-version-check","--no-git-ignore",
             "--strict","--config","/policy.yml","--sarif","/src"],"rules.yml","/policy.yml",None)}
    if any(p.endswith(".py") for p in paths):
        configs["bandit"]=(item["bandit_image"],["-r","/src","--ini","/dev/null","--exit-zero","-f","sarif"],None,None,"bandit")
    if any(p.endswith(".java") for p in paths):
        configs["pmd"]=(PMD,["check","-d","/src","-R","/policy.xml","-f","sarif","--no-progress",
                              "--no-cache","--no-fail-on-violation"],"pmd-product.xml","/policy.xml",None)
    scans={tool:{} for tool in configs}
    manifest={}
    for side in ("base","head"):
        source=GitEvidence(item["checkout"],item[side])
        manifest[side]={}
        with tempfile.TemporaryDirectory() as tmp:
            src=Path(tmp)/"source"
            src.mkdir(mode=0o755)
            src.chmod(0o755)
            for path in paths:
                check()
                if not source._git("ls-tree","-z",source.commit,"--",path):
                    continue
                citation=source.lookup(path,1,1)
                raw=source._git("cat-file","blob",citation["blob"])
                if hashlib.sha256(raw).hexdigest()!=citation["sha256"]:
                    raise ValueError("Immutable source mismatch")
                dest=src/path
                dest.parent.mkdir(parents=True,exist_ok=True)
                parent=dest.parent
                while parent!=src:
                    parent.chmod(0o755)
                    parent=parent.parent
                dest.write_bytes(raw)
                dest.chmod(0o444)
                manifest[side][path]=citation["sha256"]
            for tool,(image,args,rule,mount,entrypoint) in configs.items():
                check()
                artifact=folder/(side+"-"+tool+".sarif")
                code=None
                failure=None
                try:
                    if not image:
                        raise ValueError("Pinned image unavailable")
                    applicable=[p for p in manifest[side] if
                                tool=="semgrep" or p.endswith(".py" if tool=="bandit" else ".java")]
                    if not applicable:
                        raise ValueError("No applicable enrolled source in revision")
                    mounts=[(src,"/src","ro")]
                    if rule:
                        mounts.append((ROOT/rule,mount,"ro"))
                    code=capture(artifact,image_id(image),args,mounts,entrypoint=entrypoint)
                except (OSError,ValueError,subprocess.SubprocessError) as err:
                    failure=type(err).__name__
                    artifact.with_suffix(".exitcode").write_text("1\n")
                rows,receipt=read_scan(artifact)
                if any(r["file"] not in manifest[side] for r in rows):
                    raise ValueError("Scanner location outside admitted scope")
                scans[tool][side]=dict(origin="worker_execution",image=image,argv=args,exit_code=code,
                    artifact=receipt,configuration_sha256=hashlib.sha256((ROOT/rule).read_bytes()).hexdigest() if rule else None,
                    adapter_error=failure)
    coverage={}
    tools,findings=compare(folder,list(configs),coverage)
    report=dict(repo=item["repo"],commit=item["head"],title="Static audit of enrolled source files",
                tools=tools,findings=findings,coverage=coverage)
    return report,dict(scanners=scans,source_manifest=manifest,base=item["base"],head=item["head"],
                       scope="operator_selected_tracked_source_files")
