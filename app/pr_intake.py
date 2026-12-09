"""Explicit GitHub REST PR identity; no network, checkout or remote credentials.

The operator obtains REST metadata independently. A local copy is not an
authenticated GitHub statement, and does not prove the PR is still current.
"""
import re
from pathlib import Path
import json
from .source_evidence import GitEvidence
from .operational_scan import tree,require

REPO=re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
SHA=re.compile(r"[0-9a-f]{40}")
MAX_METADATA=2*1024*1024


def positive(n):
    return type(n) is int and 0<n<=2**63-1


def normalize(doc,repo,number):
    require(isinstance(repo,str) and len(repo)<=200 and REPO.fullmatch(repo) and positive(number),
            "Explicit expected repository and PR required")
    require(isinstance(doc,dict) and type(doc.get("number")) is int and doc["number"]==number
            and positive(doc.get("id")) and doc.get("state")=="open" and type(doc.get("draft")) is bool,
            "Expected open pull request")
    sides=[]
    for side in ("base","head"):
        r=doc.get(side)
        require(isinstance(r,dict) and isinstance(r.get("repo"),dict)
                and r["repo"].get("full_name")==repo and positive(r["repo"].get("id"))
                and isinstance(r.get("sha"),str) and SHA.fullmatch(r["sha"]),"Same-repository exact revision required")
        sides.append(r)
    b,h=sides
    require(b["repo"]["id"]==h["repo"]["id"] and b["sha"]!=h["sha"],"Invalid PR identity")
    return {"repo":repo,"number":number,"pr_id":doc["id"],"repository_id":b["repo"]["id"],
            "base_tip":b["sha"],"head":h["sha"],"draft":doc["draft"]}


def read_metadata(path):
    path=Path(path)
    require(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<=MAX_METADATA,
            "Bounded regular PR metadata file required")
    with path.open("rb") as f:
        raw=f.read(MAX_METADATA+1)
    require(len(raw)<=MAX_METADATA,"PR metadata too large")
    return json.loads(raw)


def bind(checkout,pr,secret_paths):
    source=GitEvidence(checkout,pr["base_tip"])
    GitEvidence(checkout,pr["head"])
    roots=source._git("merge-base","--all",pr["base_tip"],pr["head"]).decode("ascii").split()
    require(len(roots)==1 and SHA.fullmatch(roots[0]) and roots[0]!=pr["head"],
            "Unique nontrivial merge base required")
    merge=roots[0]
    _,base_tree=tree(checkout,merge)
    _,head_tree=tree(checkout,pr["head"])
    require(isinstance(secret_paths,list) and 1<=len(secret_paths)<=100 and all(isinstance(p,str) for p in secret_paths)
            and len(set(secret_paths))==len(secret_paths) and set(secret_paths)<=set(base_tree)|set(head_tree),
            "Explicit selected secret paths must exist in at least one revision")
    for p in secret_paths:
        require(all(rows[p]["regular"] for rows in (base_tree,head_tree) if p in rows),
                "Selected secret path must be a regular tracked file")
    return dict(pr,merge_base=merge,comparison="merge_base_to_head",
                metadata_trust="operator_supplied_rest_snapshot")
