"""Durable local repository-to-review lifecycle.

Trusted local operator, private directory, no automatic remote publication or
hosted provider. Every stage reserved before any scanner or investigation runs.
"""
import argparse
import json
import os
import re
from pathlib import Path

from .durable_workflow import advance,encode,digest
from .operational_scan import scan_revision,checked_scan,bundle_pair,policy_binding,require,tree,environment
from .product_runtime import run as review_run,load_bundle,hashfile,private_db,runtime_hash
from .product_receipt import build,validate
from .vulnerability_catalog import Catalog
from .remediation_observations import compare
from .product_export import dry_run

STAGES=("scan_baseline","scan_introduced","scan_corrected","review_introduced",
        "review_corrected","remediation","release_dossier")
ROLES=("baseline","introduced","corrected")
ROOT=Path(__file__).resolve().parent


def new_json(path,obj):
    with path.open("xb") as f:
        f.write(encode(obj)+b"\n")
    return hashfile(path)


def verified_json(path,checksum):
    require(path.is_file() and not path.is_symlink() and hashfile(path)==checksum,"Stored artifact changed")
    return json.loads(path.read_bytes())


def code_binding():
    return digest(encode({"runtime":runtime_hash(),**{n:hashfile(ROOT/n) for n in
                          ("operational_pipeline.py","operational_scan.py","remediation_observations.py","product_export.py")}}))


def review_pair(root,name,prior,current,repository,catalog,checkout,scans):
    parent=root/name
    parent.mkdir(mode=0o700)
    entries={}
    for secret in (True,False):
        label="restricted" if secret else "ordinary"
        out=parent/label
        before,after=scans[prior],scans[current]
        paired=bundle_pair(root/prior,root/current,out,repository,before,after,secret=secret)
        bundle=out/"bundle.zip"
        args=(bundle,catalog,out/"runtime.sqlite",repository,after["commit"])
        options={} if secret else {"checkout":checkout,"secret_bundle":parent/"restricted/bundle.zip"}
        result=review_run(*args,**options)
        require(result["status"]=="review_ready" and result["model_requests"]==0,"Product runtime did not complete")
        envelope=build(result)
        validate(envelope,paired["report"])
        a2=result["outputs"]["A2_correlate"]
        a3=result["outputs"]["A3_investigate"]
        a4=result["outputs"]["A4_review"]
        entries[label]={"bundle_sha256":paired["bundle_sha256"],
            "result_sha256":new_json(out/"runtime.json",result),
            "receipt_sha256":new_json(out/"receipt.json",envelope),
            "receipt_digest":envelope["sha256"],
            "tools":paired["report"]["tools"],"observations":len(paired["report"]["findings"]),
            "cases":a2["total_cases"],"deferred_cases":a2["deferred_cases"],"catalog_queries":a3["actual_queries"],
            "catalog_hits":sum(x["total"]>0 for x in a3["lookups"]),
            "semantic_observations":sum(x["semantic"]["status"]=="syntactic_observation" for x in a3["investigations"]),
            "automatic_decisions":a4["automatic_decisions"],"completed":result["completed"]}
    return entries


def checked_review(root,name,entries,repository,commit):
    reports={}
    for label,data in entries.items():
        out=root/name/label
        require(hashfile(out/"bundle.zip")==data["bundle_sha256"],"Review bundle changed")
        report=load_bundle(out/"bundle.zip",repository,commit)
        result=verified_json(out/"runtime.json",data["result_sha256"])
        envelope=verified_json(out/"receipt.json",data["receipt_sha256"])
        require(envelope==build(result) and envelope["sha256"]==data["receipt_digest"],"Review receipt changed")
        validate(envelope,report)
        reports[label]=(report,envelope)
    return reports


def run(root,checkout,repository,revisions,secret_paths,catalog,bandit,cache,*,synthetic=False):
    root=Path(root).absolute()
    checkout=Path(checkout).resolve()
    catalog=Path(catalog).absolute()
    cache=Path(cache).resolve()
    require(root.is_dir() and not root.is_symlink() and not root.stat().st_mode&0o077,"Private job directory required")
    require(set(revisions)==set(ROLES) and len(set(revisions.values()))==3,"Three distinct exact revisions required")
    require(isinstance(repository,str) and len(repository)<=200 and
            re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",repository),"Repository name required")
    require(isinstance(secret_paths,list) and 1<=len(secret_paths)<=100 and
            len(set(secret_paths))==len(secret_paths),"Explicit secret scope required")
    # Do not infer ancestry from dates or branch names.
    for role in ROLES:
        source,rows=tree(checkout,revisions[role])
        require(set(secret_paths)<=set(rows),"Secret scope not present in all revisions")
    for older,newer in zip(ROLES,ROLES[1:]):
        parents=source._git("rev-list","--parents","-n","1",revisions[newer]).decode().split()
        require(parents==[revisions[newer],revisions[older]],"Expected direct single-parent revision chain")
    policy=policy_binding(bandit,cache,synthetic)
    catalog_sha=hashfile(catalog)
    snapshot=Catalog(catalog).sources()["snapshot"]
    contract={"schema":"appsec.operational-contract.v1","repository":repository,"checkout":str(checkout),
              "revisions":revisions,"secret_paths":sorted(secret_paths),"catalog":str(catalog),
              "catalog_sha256":catalog_sha,"snapshot":snapshot,"policy":policy,"cache":str(cache),
              "worker_sha256":code_binding(),"synthetic":synthetic}
    db=private_db(root/"pipeline.sqlite")
    executed=[]

    def verify_prior(outputs):
        scans={role:checked_scan(root/role,outputs["scan_"+role]) for role in ROLES if "scan_"+role in outputs}
        reviews={}
        for role in ("introduced","corrected"):
            stage="review_"+role
            if stage in outputs:
                reviews[role]=checked_review(root,stage,outputs[stage],repository,revisions[role])
        if "remediation" in outputs:
            verified_json(root/"remediation.json",outputs["remediation"]["sha256"])
        if "release_dossier" in outputs:
            verified_json(root/"release.json",outputs["release_dossier"]["sha256"])
            plan_sha=outputs["release_dossier"].get("export_plan_sha256")
            if plan_sha:
                verified_json(root/"dojo-dry-run/plan.json",plan_sha)
            for row in outputs["release_dossier"]["export_files"]:
                require(hashfile(root/"dojo-dry-run"/row["file"])==row["sha256"],"Export artifact changed")
        return scans,reviews

    def execute(stage,previous):
        executed.append(stage)
        try:
            scans,reviews=verify_prior(previous)
            if stage.startswith("scan_"):
                role=stage.removeprefix("scan_")
                return scan_revision(checkout,revisions[role],secret_paths,root/role,policy,cache,synthetic=synthetic)
            if stage.startswith("review_"):
                role=stage.removeprefix("review_")
                prior="baseline" if role=="introduced" else "introduced"
                return review_pair(root,stage,prior,role,repository,catalog,checkout,scans)
            if stage=="remediation":
                old,new=reviews["introduced"],reviews["corrected"]
                comparisons={k:compare(old[k][0],new[k][0],scans["introduced"],scans["corrected"])
                             for k in ("ordinary","restricted")}
                # These counts refer only to selected scope and scanner observations.
                comparisons["secret_scope"]={"before":scans["introduced"]["secret_observations"],
                    "after":scans["corrected"]["secret_observations"],"automatic_closure":False}
                counts={}
                for c in comparisons["ordinary"]["observations"]:
                    counts[c["status"]]=counts.get(c["status"],0)+1
                return {"sha256":new_json(root/"remediation.json",comparisons),"ordinary_status_counts":counts,
                        "secret_scope":comparisons["secret_scope"],"automatic_closures":0}
            if stage=="release_dossier":
                introduced=reviews["introduced"]["ordinary"][0]
                # Only authored synthetic SAST fixture exports; no private data or remote calls.
                exported=dry_run(introduced,root/"dojo-dry-run",synthetic=synthetic)
                dossier={"schema":"appsec.operational-release-dossier.v1","repository":repository,
                    "revisions":revisions,"snapshot":snapshot,"worker_sha256":contract["worker_sha256"],
                    "policy_sha256":digest(encode(policy)),"review_receipts":{r:{k:v["receipt_digest"] for k,v in
                    previous["review_"+r].items()} for r in ("introduced","corrected")},
                    "scanner_invocations":sum(s["scanner_invocations"] for s in scans.values()),
                    "coverage":{r:{t:c["issues"] for t,c in s["coverage"].items()} for r,s in scans.items()},
                    "scope":{r:{"selected":len(s["selected"]),"omitted":len(s["omitted"]),
                                "secret_selected":len(s["secret_scope"])} for r,s in scans.items()},
                    "remediation_sha256":previous["remediation"]["sha256"],"dojo":exported,
                    "review_required":True,"production_approved":False,
                    "blockers":["human_review_and_release_authorization","live_defectdojo_not_tested",
                                "remote_ci_not_validated","bounded_scan_and_secret_scope","frontend_release_not_validated",
                                "remaining_hosted_providers_not_live_validated"]}
                return {"sha256":new_json(root/"release.json",dossier),"export_files":exported["files"],
                        "export_plan_sha256":hashfile(root/"dojo-dry-run/plan.json") if exported["status"]=="local_export_plan_only" else None,
                        "scanner_invocations":dossier["scanner_invocations"],"production_approved":False}
            raise ValueError("Unknown operational stage")
        except Exception as e:
            # No untrusted exception text or paths emitted.
            (root/"failure.json").write_text(json.dumps({"stage":stage,"reason":type(e).__name__})+"\n")
            raise

    for _ in STAGES:
        result=advance(db,contract,execute,stages=STAGES)
        if result["status"]!="paused":
            break
    verify_prior(result["outputs"])
    require(hashfile(catalog)==catalog_sha and code_binding()==contract["worker_sha256"] and
            policy_binding(bandit,cache,synthetic)==policy,"Operational contract changed")
    return {"schema":"appsec.operational-result.v1","status":result["status"],"completed":result["completed"],
            "pending_stage":result["pending_stage"],"outputs":result["outputs"],
            "executed_stages_this_invocation":executed,
            "new_scanner_invocations":None if result["status"] in ("failed","in_flight") and str(result["pending_stage"]).startswith("scan_") else sum(result["outputs"][s]["scanner_invocations"] for s in executed if s.startswith("scan_")),
            "contract_sha256":digest(encode(contract)),"model_requests":0,"external_writes":0,
            "production_approved":False,"review_required":True}


def main():
    p=argparse.ArgumentParser(description="Trusted local operator: private three-revision scan and review, no remote publish.")
    p.add_argument("--checkout",type=Path,required=True)
    p.add_argument("--repo",required=True)
    p.add_argument("--baseline",required=True)
    p.add_argument("--introduced",required=True)
    p.add_argument("--corrected",required=True)
    p.add_argument("--secret-path",action="append",required=True)
    p.add_argument("--catalog",type=Path,required=True)
    p.add_argument("--trivy-cache",type=Path,required=True)
    p.add_argument("--bandit-image-id",required=True)
    p.add_argument("--job",type=Path,required=True,help="New or existing private job directory; no automatic failed-stage retry")
    p.add_argument("--local-scan",action="store_true",required=True,
                   help="Explicit authorization to scan the specified local repository revisions")
    a=p.parse_args()
    os.umask(0o077)
    # The CLI accepts no synthetic rule/export switch, no provider keys and no
    # endpoint credentials. In-process API publication belongs to the test gate.
    safe=environment()
    os.environ.clear()
    os.environ.update(safe,GIT_NO_LAZY_FETCH="1",GIT_TERMINAL_PROMPT="0",APPSEC_HOSTED_OPT_IN="no")
    job=a.job.absolute()
    require(not job.is_symlink(),"Symlink job directory forbidden")
    job.mkdir(mode=0o700,exist_ok=True)
    r=run(job,a.checkout,a.repo,{"baseline":a.baseline,"introduced":a.introduced,"corrected":a.corrected},
          a.secret_path,a.catalog,a.bandit_image_id,a.trivy_cache)
    # Do not print full raw paths, findings or selected-file hashes by default.
    result={"status":r["status"],"completed":r["completed"],"pending_stage":r["pending_stage"],
            "new_scanner_invocations":r["new_scanner_invocations"],"contract_sha256":r["contract_sha256"],
            "production_approved":False,"review_required":True}
    path=job/"operator-summary.json"
    tmp=job/"operator-summary.tmp"
    require(not tmp.exists() and not tmp.is_symlink(),"Unexpected temporary summary")
    tmp.write_bytes(encode(result)+b"\n")
    tmp.replace(path)
    print(json.dumps(result,indent=2))
    return 0 if r["status"]=="review_ready" else 2


if __name__=="__main__":
    raise SystemExit(main())
