"""Private, resumable two-revision PR scanning and investigation.

Same-repository open PR snapshots only. The operator is trusted; nothing
claims remote freshness, universal secret coverage or merge authorization.
"""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import hashlib
import zipfile

from .durable_workflow import advance,digest,encode
from .operational_scan import scan_revision,checked_scan,policy_binding,require,environment,TOOLS
from .dependency_inventory import FILES
from .operational_pipeline import review_pair,checked_review,code_binding,new_json,verified_json
from .product_runtime import private_db,hashfile
from .vulnerability_catalog import Catalog
from .source_evidence import GitEvidence
from .pr_intake import normalize,read_metadata,bind
from .pr_secret_scope import verify_side,summarize
from .verify_bundle import MAX_TOTAL

STAGES=("scan_base","scan_head","review_pr","seal")
SCHEMA="appsec.pr-private-job.v1"
ROOT=Path(__file__).resolve().parent
MAX_STAGE_BYTES=8*1024*1024


def worker_identity():
    return digest(encode({"operational":code_binding(),
        **{n:hashfile(ROOT/n) for n in ("pr_intake.py","product_pr.py","pr_secret_scope.py")}}))


def private_root(path):
    path=Path(path).absolute()
    require(path.is_dir() and not path.is_symlink() and not path.stat().st_mode&0o077,
            "Private PR job directory required")
    return path


def bounded_file(path, limit):
    require(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<=limit,
            "Missing, unsafe or oversized sealed artifact")
    return path.stat().st_size


def scan_check(root,side,contract,output):
    folder=root/side
    require(folder.is_dir() and not folder.is_symlink(),"Invalid scan directory")
    bounded_file(folder/"scan.json",MAX_STAGE_BYTES)
    total=0
    for name in output["artifacts"]:
        require(isinstance(name,str) and Path(name).name==name and name not in ("", ".", ".."),
                "Invalid sealed artifact name")
        # Empty scanner outputs may be retained to record incomplete coverage.
        path=folder/name
        require(path.is_file() and not path.is_symlink(),"Missing or unsafe sealed artifact")
        total+=path.stat().st_size
    require(total<=MAX_TOTAL,"Scan evidence exceeds byte budget")
    record=checked_scan(folder,output)
    pr=contract["pr"]
    require(record["commit"]==pr["merge_base" if side=="base" else "head"]
            and record["policy"]==digest(encode(contract["policy"]))
            and record["secret_scope"]==contract["secret_paths"]
            and record["secret_status"] in ("selected_scope_scanned","selected_scope_absent")
            and not set(record["selected"])&set(contract["secret_paths"]),
            "Scan contract mismatch")
    require(type(record["secret_present_count"]) is int and 0<=record["secret_present_count"]<=len(contract["secret_paths"])
            and (record["secret_present_count"]==0)==(record["secret_status"]=="selected_scope_absent"),
            "Restricted scan scope receipt mismatch")
    if contract.get("selected_scope_receipt")==1:
        verify_side(root/side,record)
    return record


def dossier(contract,scans,entries,reviews):
    pr=contract["pr"]
    result={}
    for label,(report,receipt) in reviews.items():
        data=entries[label]
        require(receipt["receipt"]["catalog_sha256"]==contract["catalog_sha256"]
                and receipt["receipt"]["snapshot"]==contract["snapshot"]
                and receipt["receipt"]["bundle_sha256"]==data["bundle_sha256"],
                "Review contract mismatch")
        require(receipt["receipt"]["total_cases"]==data["cases"] and
                receipt["receipt"]["deferred_cases"]==data["deferred_cases"] and
                report["tools"]==data["tools"] and len(report["findings"])==data["observations"],
                "Review counts mismatch")
        result[label]={"bundle_sha256":data["bundle_sha256"],"receipt_digest":receipt["sha256"],
            "observations":data["observations"],"cases":data["cases"],"deferred_cases":data["deferred_cases"],
            "tools":report["tools"]}
    require(set(result)=={"ordinary","restricted"} and reviews["restricted"][0]["tools"]=={"gitleaks":"incomplete"}
            and "gitleaks" not in reviews["ordinary"][0]["tools"],"Separated evidence required")
    excluded=set(contract["secret_paths"])
    require(not any(r["file"] in excluded for r in reviews["ordinary"][0]["findings"]),
            "Excluded source path in ordinary report")
    result_dossier={"schema":"appsec.pr-review-dossier.v1","pr":pr,"contract_sha256":digest(encode(contract)),
            "snapshot":contract["snapshot"],"policy_sha256":digest(encode(contract["policy"])),
            "worker_sha256":contract["worker_sha256"],"reports":result,
            "scope":{s:{"selected_ordinary":len(r["selected"]),"omitted_ordinary":len(r["omitted"]),
                        "secret_selected":len(r["secret_scope"]),"secret_present":r["secret_present_count"],
                        "secret_status":r["secret_status"],"secret_observations":r["secret_observations"],
                        "scanner_invocations":r["scanner_invocations"]} for s,r in scans.items()},
            "review_required":True,"production_approved":False,"remote_currentness":"not_checked",
            "limitations":["private_artifacts_not_external_export","selected_secret_scope_only",
                "operator_identity_binding_not_remote_attestation","staged_files_not_scanner_coverage",
                "no_automatic_closure_or_merge"]}
    if contract.get("selected_scope_receipt")==1:
        result_dossier["selected_secret_execution"]=summarize(scans,result["restricted"]["observations"])
        result_dossier["synthetic_secret_policy"]=contract["policy"].get("synthetic_secret_rule",False)
    return result_dossier


def bind_review_artifacts(root,scans,reviews):
    """Verify that the reviewed bytes are exactly the recorded scan-stage bytes."""
    for label,(report,_) in reviews.items():
        tools=("gitleaks",) if label=="restricted" else TOOLS
        require(set(report["tools"])==set(tools),"Unexpected review tool scope")
        expected={}
        for side,record in scans.items():
            for tool in tools:
                source="secret" if label=="restricted" else tool
                for ext in ("sarif","exitcode"):
                    name=source+"."+ext
                    if name in record["artifacts"]:
                        expected[f"evidence/{side}-{tool}.{ext}"]=record["artifacts"][name]
        if label=="ordinary":
            for kind,name in FILES.items():
                source="trivy.native.json" if kind=="trivy" else name
                for original,member in ((source,name),(str(Path(source).with_suffix(".exitcode")),str(Path(name).with_suffix(".exitcode")))):
                    if original in scans["head"]["artifacts"]:
                        expected["evidence/"+member]=scans["head"]["artifacts"][original]
        with zipfile.ZipFile(root/"review_pr"/label/"bundle.zip") as archive:
            names=archive.namelist()
            require(len(names)==len(set(names)) and set(names)==set(expected)|{"report.json"},
                    "Review artifact set differs from scan stages")
            for member,checksum in expected.items():
                h=hashlib.sha256()
                with archive.open(member) as f:
                    for chunk in iter(lambda:f.read(1024*1024),b""):
                        h.update(chunk)
                require(h.hexdigest()==checksum,"Review artifact differs from scan stage")


def verify_outputs(root,contract,outputs):
    scans={s:scan_check(root,s,contract,outputs["scan_"+s]) for s in ("base","head") if "scan_"+s in outputs}
    reviews={}
    if "review_pr" in outputs:
        require(set(outputs["review_pr"])=={"ordinary","restricted"} and not (root/"review_pr").is_symlink(),"Invalid review directories")
        for label in ("ordinary","restricted"):
            folder=root/"review_pr"/label
            require(folder.is_dir() and not folder.is_symlink(),"Invalid review bundle directory")
            bounded_file(folder/"bundle.zip",MAX_TOTAL)
            bounded_file(folder/"runtime.json",MAX_TOTAL)
            bounded_file(folder/"receipt.json",MAX_TOTAL)
        reviews=checked_review(root,"review_pr",outputs["review_pr"],contract["pr"]["repo"],contract["pr"]["head"])
        require(set(scans)=={"base","head"},"Incomplete scan stages")
        bind_review_artifacts(root,scans,reviews)
    if "seal" in outputs:
        bounded_file(root/"dossier.json",MAX_STAGE_BYTES)
        expected=dossier(contract,scans,outputs["review_pr"],reviews)
        require(verified_json(root/"dossier.json",outputs["seal"]["sha256"])==expected,"Dossier mismatch")
        require(outputs["seal"]["dossier_digest"]==digest(encode(expected)),"Dossier digest mismatch")
    return scans,reviews


def run(root,checkout,doc,repo,number,secret_paths,catalog,bandit,cache,*,synthetic=False):
    require(type(synthetic) is bool and (not synthetic or repo=="synthetic/operational-fixture"),
            "Synthetic secret policy is fixture-only")
    root=private_root(root)
    checkout=Path(checkout).resolve()
    pr=normalize(doc,repo,number)
    top=Path(GitEvidence(checkout,pr["head"])._git("rev-parse","--show-toplevel").decode().strip()).resolve()
    require(root.resolve()!=top and top not in root.resolve().parents,"Job must be outside target worktree")
    pr=bind(checkout,pr,secret_paths)
    catalog=Path(catalog).absolute();cache=Path(cache).resolve()
    require(catalog.is_file() and not catalog.is_symlink(),"Catalog required")
    contract={"schema":SCHEMA,"pr":pr,"checkout":str(checkout),"secret_paths":sorted(secret_paths),
              "catalog":str(catalog),"catalog_sha256":hashfile(catalog),"snapshot":Catalog(catalog).sources()["snapshot"],
              "policy":policy_binding(bandit,cache,synthetic),"cache":str(cache),"worker_sha256":worker_identity(),
              "selected_scope_receipt":1}
    db=private_db(root/"pr.sqlite")
    executed=[]
    def execute(stage,previous):
        executed.append(stage)
        try:
            scans,reviews=verify_outputs(root,contract,previous)
            if stage in ("scan_base","scan_head"):
                side=stage.removeprefix("scan_")
                return scan_revision(checkout,pr["merge_base" if side=="base" else "head"],contract["secret_paths"],
                                     root/side,contract["policy"],cache,allow_absent=True,synthetic=synthetic)
            if stage=="review_pr":
                return review_pair(root,stage,"base","head",repo,catalog,checkout,scans)
            if stage=="seal":
                d=dossier(contract,scans,previous["review_pr"],reviews)
                return {"sha256":new_json(root/"dossier.json",d),"dossier_digest":digest(encode(d))}
            raise ValueError("Unknown PR stage")
        except Exception as e:
            with (root/"failure.json").open("x") as f:
                json.dump({"stage":stage,"reason":type(e).__name__},f)
            raise
    for _ in STAGES:
        result=advance(db,contract,execute,stages=STAGES)
        if result["status"]!="paused":
            break
    verify_outputs(root,contract,result["outputs"])
    require(hashfile(catalog)==contract["catalog_sha256"] and worker_identity()==contract["worker_sha256"]
            and policy_binding(bandit,cache,synthetic)==contract["policy"],"PR inputs changed")
    uncertain=result["status"] in ("failed","in_flight") and str(result["pending_stage"]).startswith("scan_")
    return {"schema":"appsec.pr-job-result.v1","status":result["status"],"completed":result["completed"],
            "pending_stage":result["pending_stage"],"executed_stages":executed,"outputs":result["outputs"],
            "new_scanner_invocations":None if uncertain else sum(result["outputs"][s]["scanner_invocations"]
                for s in executed if s.startswith("scan_")),"model_requests":0,"external_writes":0,
            "production_approved":False}


def load_completed(root,expected_repo,expected_number,expected_head):
    """Read only, no scanner or catalog access; independently verify stored bundles.

    Local SQLite digest checks detect inconsistent bytes, not a malicious
    operator who can rewrite the entire private job and all checksums.
    """
    root=private_root(root)
    path=root/"pr.sqlite"
    require(path.is_file() and not path.is_symlink() and not path.stat().st_mode&0o077,"Private PR database required")
    with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=10)) as db:
        db.execute("PRAGMA query_only=ON");db.execute("BEGIN")
        row=db.execute("SELECT contract FROM job WHERE id=1 AND length(contract)<=1048576").fetchone()
        require(row is not None,"Missing or oversized stored contract")
        raw=row[0]
        require(isinstance(raw,bytes) and len(raw)<=1024*1024,"Invalid stored contract")
        wrapped=json.loads(raw)
        require(wrapped["stage_order"]==list(STAGES),"Invalid stage order")
        contract=wrapped["execution_contract"]
        pr=contract["pr"]
        require(contract["schema"]==SCHEMA and pr["repo"]==expected_repo and pr["number"]==expected_number
                and pr["head"]==expected_head,"Admission scope mismatch")
        records=db.execute("SELECT position,status,CASE WHEN length(body)<=? THEN body END,sha256 FROM stages ORDER BY position LIMIT ?",
                           (MAX_STAGE_BYTES,len(STAGES)+1)).fetchall()
        require(len(records)==len(STAGES),"Completed PR job required")
        outputs={}
        for i,(pos,status,body,checksum) in enumerate(records):
            require(pos==i and status=="completed" and isinstance(body,bytes) and len(body)<=MAX_STAGE_BYTES
                    and digest(body)==checksum,"Invalid stored stage")
            outputs[STAGES[i]]=json.loads(body)
    scans,reviews=verify_outputs(root,contract,outputs)
    return dossier(contract,scans,outputs["review_pr"],reviews),reviews


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--metadata",type=Path,required=True)
    p.add_argument("--checkout",type=Path,required=True)
    p.add_argument("--repo",required=True)
    p.add_argument("--number",type=int,required=True)
    p.add_argument("--secret-path",action="append",required=True)
    p.add_argument("--catalog",type=Path,required=True)
    p.add_argument("--bandit-image-id",required=True)
    p.add_argument("--trivy-cache",type=Path,required=True)
    p.add_argument("--job",type=Path,required=True)
    p.add_argument("--local-scan",action="store_true",required=True)
    a=p.parse_args()
    os.umask(0o077)
    safe=environment();os.environ.clear()
    os.environ.update(safe,GIT_NO_LAZY_FETCH="1",GIT_TERMINAL_PROMPT="0",APPSEC_HOSTED_OPT_IN="no")
    a.job.mkdir(mode=0o700,exist_ok=True)
    r=run(a.job,a.checkout,read_metadata(a.metadata),a.repo,a.number,a.secret_path,a.catalog,a.bandit_image_id,a.trivy_cache)
    print(json.dumps({k:v for k,v in r.items() if k!="outputs"},indent=2))
    return 0 if r["status"]=="review_ready" else 2


if __name__=="__main__":
    raise SystemExit(main())
