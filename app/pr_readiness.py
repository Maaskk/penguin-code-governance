"""Read-only readiness for explicitly selected private PR revisions.

No scan, checkout, fetch, temporary source materialization or admission.
Selected text is inspected in memory only; never print names or content.
"""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re

from .pr_remote import scope, fetch_current, currentness_receipt
from .pr_intake import bind
from .trusted_pr import worker_environment, checked_locations
from .operational_scan import tree, selected_tree, policy_binding
from .gitleaks_scan import MAX_TOTAL as SECRET_MAX_TOTAL
from .source_evidence import MAX_BYTES
from .vulnerability_catalog import Catalog
from .product_runtime import hashfile
from .dojo_preflight import local_socket, run_command
from .durable_workflow import encode, digest


def require(ok, message):
    if not ok:
        raise ValueError(message)


def local_docker():
    name=run_command(["docker","context","show"])
    require(re.fullmatch(r"[A-Za-z0-9_.-]{1,100}",name),"Invalid Docker context")
    local_socket(run_command(["docker","context","inspect",name,"--format",
                              "{{.Endpoints.docker.Host}}"]))


def side_inventory(checkout, commit, paths):
    source,rows=tree(checkout,commit)
    selected,omitted=selected_tree(rows,set(paths))
    require(bool(selected),"Empty ordinary scope")
    present=sorted(set(rows)&set(paths))
    total=0
    for name in present:
        r=rows[name]
        require(r["regular"] and 0<r["size"]<=MAX_BYTES and
                not any(p in (".git",".gitleaksignore",".gitleaks.toml") for p in name.split("/")),
                "Invalid restricted text entry")
        anchor=source.lookup(name,1,1)
        raw=source._git("cat-file","blob",anchor["blob"])
        require(len(raw)==r["size"] and hashlib.sha256(raw).hexdigest()==anchor["sha256"]
                and b"\0" not in raw and b"\r" not in raw.replace(b"\r\n",b""),
                "Restricted text cannot be staged")
        raw.decode("utf-8")
        total+=len(raw)
        require(total<=SECRET_MAX_TOTAL,"Restricted scope exceeds byte budget")
    return {"tracked_entries":len(rows),"ordinary_files":len(selected),
            "ordinary_bytes":sum(r["size"] for r in selected.values()),
            "omissions":dict(sorted(Counter(omitted.values()).items())),
            "restricted_present":len(present),"restricted_absent":len(paths)-len(present),
            "java_source_present":any(p.endswith(".java") for p in selected)}


def inspect(expected,job,checkout,paths,catalog,bandit,cache,*,token=None,
            online=False,check_assets=False,consent=False,read=fetch_current,
            inventory=side_inventory,bind_pr=bind,asset_policy=policy_binding,
            docker_check=local_docker):
    require(consent is True,"Explicit private metadata inspection required")
    expected=scope(expected)
    require(isinstance(paths,list) and 1<=len(paths)<=100
            and all(isinstance(p,str) and p for p in paths) and len(set(paths))==len(paths),
            "Explicit selected scope required")
    job,checkout,catalog,cache,_=checked_locations(job,checkout,catalog,cache,None)
    result={"schema":"appsec.pr-readiness.v1","status":"incomplete","phase":"local_inventory",
            "pr":expected,"remote_reads_attempted":0,"external_writes":0,
            "scanner_invocations":0,"model_requests":0,"job_created":False,
            "production_approved":False,"repository_secret_coverage":"not_established",
            "remote_attestation":False,"review_required":True}
    try:
        with worker_environment():
            pr=bind_pr(checkout,expected,paths)
            result["merge_base"]=pr["merge_base"]
            result["sides"]={label:inventory(checkout,pr[key],paths)
                             for label,key in (("base","merge_base"),("head","head"))}
            result["selected_scope_count"]=len(paths)
            if check_assets:
                result["phase"]="local_scanner_assets"
                docker_check()
                policy=asset_policy(bandit,cache,False)
                result["assets"]={"policy_sha256":digest(encode(policy)),
                                  "catalog_sha256":hashfile(catalog),
                                  "catalog_snapshot":Catalog(catalog).sources()["snapshot"],
                                  "local_images_checked":len(policy["images"]),
                                  "trivy_cache_files_checked":len(policy["trivy_database"])}
        if online:
            result["phase"]="remote_identity"
            result["remote_reads_attempted"]+=1
            result["currentness"]=currentness_receipt(expected,read(expected,token))
        result["phase"]="completed"
        result["status"]="readiness_verified" if online and check_assets else "partial_readiness_verified"
    except Exception as exc:
        result["reason"]=type(exc).__name__
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo",required=True)
    p.add_argument("--number",type=int,required=True)
    p.add_argument("--pr-id",type=int,required=True)
    p.add_argument("--repository-id",type=int,required=True)
    p.add_argument("--base-tip",required=True)
    p.add_argument("--head",required=True)
    p.add_argument("--draft",action="store_true")
    p.add_argument("--job",type=Path,required=True)
    p.add_argument("--checkout",type=Path,required=True)
    p.add_argument("--catalog",type=Path,required=True)
    p.add_argument("--bandit-image-id",required=True)
    p.add_argument("--trivy-cache",type=Path,required=True)
    p.add_argument("--secret-path",action="append",required=True)
    p.add_argument("--check-assets",action="store_true")
    p.add_argument("--online",action="store_true")
    p.add_argument("--authorize-private-inspection",action="store_true",required=True)
    a=p.parse_args()
    try:
        r=inspect(vars(a),a.job,a.checkout,a.secret_path,a.catalog,a.bandit_image_id,a.trivy_cache,
                  token=os.getenv("APPSEC_GITHUB_TOKEN") or None,online=a.online,
                  check_assets=a.check_assets,consent=a.authorize_private_inspection)
    except (OSError,ValueError,TypeError,KeyError) as exc:
        r={"status":"incomplete","reason":type(exc).__name__,"production_approved":False}
    print(json.dumps(r,indent=2))
    return 0 if r["status"] in ("readiness_verified","partial_readiness_verified") else 2


if __name__=="__main__":
    raise SystemExit(main())
