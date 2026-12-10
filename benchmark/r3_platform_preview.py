"""Verify the additive R3 candidate against the current platform baseline."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from app.trusted_pr import worker_environment
from app.workspace_recovery import private_dir
from benchmark.intelligence_preview import child_dependencies,materialize,verify_archive
from benchmark.next_acceptance import SUITES,failure
from benchmark.product_cycle import persist
from benchmark.release_rehearsal import ROOT,git

BASE="4e6ef6a4ba7d1833b1f31ec47c09e987eebfb944"
CANDIDATE="8e27da07829675e7a93e84a3e7ea3385d231f540"
TESTED="6edf0c059babb3ae02a66d3c68847f92b7d746e4"
BRIDGE={"benchmark/admitted_intelligence.py","tests/test_admitted_intelligence.py",
        "docs/architecture/admitted-intelligence-r3-preview.md"}


def require(ok,message):
    if not ok:
        raise ValueError(message)


def blobs(commit):
    result={}
    raw=git(ROOT,"ls-tree","-r","-z",commit)
    for row in raw.rstrip(b"\0").split(b"\0"):
        header,name=row.split(b"\t",1)
        mode,kind,oid=header.decode().split()
        require(kind=="blob","Expected regular tracked file")
        result[name.decode()]=(mode,oid)
    return result


def identity():
    base,source,preview=map(blobs,(BASE,TESTED,CANDIDATE))
    expected={p:v for p,v in source.items() if p not in base and
              (p.startswith(("app/","scripts/","tests/")) or p=="requirements-intelligence.txt")}
    additions={p:v for p,v in preview.items() if p not in base}
    require(len(expected)==31 and set(additions)==set(expected)|BRIDGE
            and all(additions[p]==v for p,v in expected.items())
            and all(preview.get(p)==v for p,v in base.items()),
            "Candidate differs from reviewed additive inventory")
    require(git(ROOT,"rev-parse","HEAD").decode().strip()!=CANDIDATE,
            "Run from the platform checkout, not the candidate")
    return {"base":BASE,"candidate":CANDIDATE,"tested_collaborator_commit":TESTED,
            "exact_r3_added_blobs":31,"bridge_files":3,"unchanged_platform_blobs":len(base)}


def run(folder,python):
    python=Path(python).absolute()
    result={"schema":"appsec.r3-platform-preview.v1","status":"incomplete",
            "production_approved":False,"r3_merged":False,"output":str(folder)}
    result["identity"]=identity()
    require(all(x["matches"] for x in child_dependencies(python).values()),"R3 pins differ")
    stage=folder/"source"
    materialize(git(ROOT,"archive","--format=tar",CANDIDATE),stage)
    result["archive"]=verify_archive(stage,CANDIDATE)
    temp=folder/"tmp"
    temp.mkdir(mode=0o700)
    rows=[]
    with worker_environment():
        env=dict(os.environ,PYTHONPATH=str(stage),TMPDIR=str(temp),PYTHONDONTWRITEBYTECODE="1")
        for suite in (*SUITES,"test_admitted_intelligence"):
            print("R3 PLATFORM "+suite,file=sys.stderr,flush=True)
            log=folder/(suite+".log")
            with log.open("xb") as stream:
                try:
                    rc=subprocess.run([str(python),"-m","unittest","discover","-s","tests",
                                       "-p",suite+".py","-v"],cwd=stage,env=env,
                                       stdout=stream,stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL,
                                       timeout=240,check=False).returncode
                except subprocess.TimeoutExpired:
                    rc=124
            require(log.stat().st_size<=4*1024*1024,"Preview test log exceeds budget")
            body=log.read_text(errors="replace")
            counts=re.findall(r"Ran (\d+) tests? in",body)
            tests=int(counts[-1]) if counts else 0
            rows.append({"suite":suite,"tests":tests,"passed":rc==0 and tests>0 and
                         body.rstrip().endswith("\nOK"),"exit_code":rc})
    result["suites"]=rows
    result["tests_total"]=sum(x["tests"] for x in rows)
    result["suites_passed"]=sum(x["passed"] for x in rows)
    result["suites_total"]=len(rows)
    result["failed_suites"]=[x["suite"] for x in rows if not x["passed"]]
    if (sum(x["tests"] for x in rows[:-1])==136 and rows[-1]["tests"]==6
            and all(x["passed"] for x in rows)):
        result["status"]="verified_additive_r3_preview"
    result["limitations"]=["no_operational_cutover","authored_bridge_tests",
                           "no_live_dependency_assessment","no_official_feed_acceptance"]
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--python",type=Path,required=True)
    p.add_argument("--authorize-r3-preview",action="store_true",required=True)
    a=p.parse_args()
    os.umask(0o077)
    folder=Path(tempfile.mkdtemp(prefix="r3-platform-preview-",
                                 dir=private_dir(Path.home()/".penguin-experiments")))
    print("Evidence: "+str(folder),file=sys.stderr,flush=True)
    try:
        result=run(folder,a.python)
    except Exception as exc:
        result=failure(exc)|{"output":str(folder),"production_approved":False}
    persist(folder,"receipt",result)
    print(json.dumps(result,indent=2))
    return 0 if result["status"]=="verified_additive_r3_preview" else 2


if __name__=="__main__":
    raise SystemExit(main())
