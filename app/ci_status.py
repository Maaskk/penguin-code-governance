"""Narrow CI status projection and legacy manual-import metadata checks.

A PR workflow can be altered by PR code. A status artifact and internally
consistent raw bundle are not independent scanner provenance or authorization.
"""
import argparse
import json
from pathlib import Path
import re

TOOLS=("semgrep","bandit","trivy","trivy-iac","pmd")
STATES=("New","Existing","Baseline unavailable")
MAX_REPORT=7_500_000
MAX_ARCHIVE=128*1024*1024
MAX_PUBLIC_METADATA=16384
REPO=re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
SHA=re.compile(r"[0-9a-f]{40}")
ARTIFACT=re.compile(r"penguin-(complete|incomplete)-[0-9]{1,5}")


def require(ok):
    if not ok:
        raise ValueError("Invalid or stale CI metadata")


def read(path,limit=MAX_REPORT):
    path=Path(path)
    require(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<=limit)
    with path.open("rb") as f:
        raw=f.read(limit+1)
    require(len(raw)<=limit)
    return json.loads(raw,object_pairs_hook=unique)


def unique(pairs):
    result={}
    for key,value in pairs:
        require(key not in result)
        result[key]=value
    return result


def identity(repo,number,base,head):
    require(isinstance(repo,str) and len(repo)<=200 and REPO.fullmatch(repo)
            and type(number) is int and number>0
            and isinstance(base,str) and SHA.fullmatch(base)
            and isinstance(head,str) and SHA.fullmatch(head))
    return {"repo":repo,"number":number,"base":base,"head":head}


def status(report,repo,number,base,head):
    pr=identity(repo,number,base,head)
    require(report["repo"]==repo and report["commit"]==head)
    tools=report["tools"]
    require(isinstance(tools,dict) and set(tools)<=set(TOOLS) and bool(tools)
            and all(v in ("complete","incomplete") for v in tools.values()))
    findings=report["findings"]
    require(isinstance(findings,list) and len(findings)<=10000)
    counts={s:0 for s in STATES}
    for row in findings:
        require(row["state"] in counts and row["tool"] in tools)
        counts[row["state"]]+=1
    return {"schema":"appsec.ci-status.v1","pr":pr,
        "tools":{t:tools.get(t,"not_requested") for t in TOOLS},
        "observation_counts":counts,
        "coverage_claim":"reported_scanner_status_only",
        "review_required":True,"production_approved":False,
        "raw_evidence_included":False,"independently_attested":False}


def run_identity(run,workflow,repo):
    """Only first attempt of an exact same-repository completed PR run."""
    require(isinstance(repo,str) and REPO.fullmatch(repo))
    rid=run["repository"]["id"]
    require(type(rid) is int and rid>0 and run["repository"]["full_name"]==repo
            and run["head_repository"]["id"]==rid and run["head_repository"]["full_name"]==repo)
    require(type(run["id"]) is int and run["id"]>0 and type(workflow["id"]) is int
            and run["workflow_id"]==workflow["id"] and workflow["path"]==".github/workflows/scan.yml"
            and run["name"]=="Penguin scan" and run["event"]=="pull_request"
            and run["status"]=="completed" and run["conclusion"]=="success"
            and type(run["run_attempt"]) is int and run["run_attempt"]==1)
    refs=run["pull_requests"]
    require(isinstance(refs,list) and len(refs)==1)
    p=refs[0]
    require(p["base"]["repo"]["id"]==rid and p["head"]["repo"]["id"]==rid
            and p["head"]["sha"]==run["head_sha"])
    return dict(identity(repo,p["number"],p["base"]["sha"],p["head"]["sha"]),
                repository_id=rid,run_id=run["id"])


def current_pr(run_scope,current):
    require(current["number"]==run_scope["number"] and current["state"]=="open")
    for side in ("base","head"):
        p=current[side]
        require(p["repo"]["id"]==run_scope["repository_id"] and p["repo"]["full_name"]==run_scope["repo"]
                and p["sha"]==run_scope[side])
    return True


def artifact_id(doc):
    rows=doc["artifacts"]
    require(isinstance(rows,list) and len(rows)<=100 and doc["total_count"]==len(rows))
    matching=[a for a in rows if isinstance(a.get("name"),str) and ARTIFACT.fullmatch(a["name"])]
    require(len(matching)==1)
    a=matching[0]
    require(a["expired"] is False and type(a["id"]) is int and a["id"]>0
            and type(a["size_in_bytes"]) is int and 0<a["size_in_bytes"]<=MAX_ARCHIVE)
    return a["id"]


def verify_public_status(scope, artifacts, projected):
    """Check bounded operator-read metadata without granting evidence authority."""
    require(isinstance(artifacts,dict) and type(artifacts.get("total_count")) is int
            and artifacts["total_count"]==1
            and isinstance(artifacts.get("artifacts"),list) and len(artifacts["artifacts"])==1)
    artifact=artifacts["artifacts"][0]
    require(isinstance(artifact,dict) and artifact.get("name")=="penguin-status"
            and artifact.get("expired") is False and type(artifact.get("id")) is int and artifact["id"]>0
            and type(artifact.get("size_in_bytes")) is int and 0<artifact["size_in_bytes"]<=MAX_PUBLIC_METADATA)
    expected=identity(scope["repo"],scope["number"],scope["base"],scope["head"])
    flags={"schema":"appsec.ci-status.v1","pr":expected,
           "coverage_claim":"reported_scanner_status_only","review_required":True,
           "production_approved":False,"raw_evidence_included":False,"independently_attested":False}
    require(isinstance(projected,dict) and set(projected)==set(flags)|{"tools","observation_counts"})
    require(all(type(projected[k]) is type(v) and projected[k]==v for k,v in flags.items()))
    require(type(projected["pr"]["number"]) is int)
    tools=projected["tools"]
    counts=projected["observation_counts"]
    require(isinstance(tools,dict) and set(tools)==set(TOOLS)
            and all(value in ("complete","incomplete","not_requested") for value in tools.values())
            and any(value!="not_requested" for value in tools.values()))
    require(isinstance(counts,dict) and set(counts)==set(STATES)
            and all(type(value) is int and 0<=value<=10000 for value in counts.values())
            and sum(counts.values())<=10000)
    return {"artifact_id":artifact["id"],"run_id":scope["run_id"],"status":projected}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="action",required=True)
    s=sub.add_parser("status")
    s.add_argument("report",type=Path);s.add_argument("output",type=Path)
    s.add_argument("--repo",required=True);s.add_argument("--number",type=int,required=True)
    s.add_argument("--base",required=True);s.add_argument("--head",required=True)
    for name in ("run","prepare","verify-status"):
        q=sub.add_parser(name)
        q.add_argument("--run",type=Path,required=True);q.add_argument("--workflow",type=Path,required=True)
        q.add_argument("--repo",required=True)
        if name!="run":
            q.add_argument("--pr",type=Path,required=True);q.add_argument("--artifacts",type=Path,required=True)
        if name=="verify-status":
            q.add_argument("--status",type=Path,required=True)
    a=p.parse_args()
    if a.action=="status":
        result=status(read(a.report),a.repo,a.number,a.base,a.head)
        with a.output.open("x") as f:
            json.dump(result,f,sort_keys=True)
    else:
        r=run_identity(read(a.run),read(a.workflow),a.repo)
        if a.action=="run":
            print(r["number"])
        else:
            current_pr(r,read(a.pr))
            if a.action=="verify-status":
                print(json.dumps(verify_public_status(r,read(a.artifacts),read(a.status,MAX_PUBLIC_METADATA)),sort_keys=True))
            else:
                print(artifact_id(read(a.artifacts)))


if __name__=="__main__":
    main()
