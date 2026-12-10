"""Opt-in product investigation job on two verified ordinary scanner bundles.

Trusted local operator. A1 validates bundles, A2 binds dependency comparisons,
A3/A4 execute and verify a bounded follow-up planner. No new scan, publication,
automatic decision, or mutation of the historical worker. Hosted mode only
for explicitly authorized synthetic operational fixtures.
"""
import argparse
import json
import os
from pathlib import Path
from unittest.mock import patch

from .dependency_followup import plan,execute,verify,require
from .hosted_investigation import run as run_planner,choose_hosted
from .product_receipt import validate,binding,R3_SCHEMA,digest
from .product_runtime import load_bundle,private_db
from .secret_restrictions import restricted_files
from .snapshot_session import VerifiedDatabase
from .trusted_pr import worker_environment
from .workspace_recovery import private_dir,private_file,file_identity

ENV_KEYS=("GROQ_API_KEY","APPSEC_HOSTED_OPT_IN","APPSEC_PUBLIC_BENCHMARK_CONSENT",
          "APPSEC_GROQ_FREE_CONFIRMED","SSL_CERT_FILE","SSL_CERT_DIR")
SYNTHETIC_REPO="synthetic/operational-fixture"
MAX_BUNDLE=512*1024*1024
MAX_RECEIPT=262144


def checked_input(path,limit):
    p=private_file(path,limit)
    require(p.stat().st_nlink==1,"Independent input file required")
    return p


def read_receipt(path):
    from .cpe_snapshot import strict_pairs
    p=checked_input(path,MAX_RECEIPT)
    return json.loads(p.read_bytes(),object_pairs_hook=strict_pairs,
                      parse_constant=lambda _:(_ for _ in ()).throw(ValueError("Nonfinite JSON")))


def admit(bundle,secret,receipt):
    """Bind v2 receipt and restricted companion to a verified ordinary bundle.

    Receipt digests are local publisher assertions, not signed attestations.
    Fail closed if any dependency case intersects a known restricted path.
    """
    bundle=checked_input(bundle,MAX_BUNDLE)
    secret=checked_input(secret,MAX_BUNDLE)
    receipt=checked_input(receipt,MAX_RECEIPT)
    files={p:file_identity(p) for p in (bundle,secret,receipt)}
    envelope=read_receipt(receipt)
    body=envelope["receipt"]
    require(body["schema"]==R3_SCHEMA,"R3 receipt required")
    report=load_bundle(bundle,body["repo"],body["commit"])
    companion=load_bundle(secret,body["repo"],body["commit"])
    require(companion["tools"]=={"gitleaks":"incomplete"} and "gitleaks" not in report["tools"],
            "Separate ordinary and restricted bundles required")
    body,cases=validate(envelope,report)
    require(body["bundle_sha256"]==files[bundle]["sha256"],"Receipt bundle binding differs")
    restricted=restricted_files(companion)
    require(not any(c["kind"]=="dependency_observation" and (c["restricted"] or c["paths"]&restricted)
                    for c in cases.values()),"Restricted dependency evidence cannot enter follow-up")
    require(all(file_identity(p)==v for p,v in files.items()),"Input changed during admission")
    return report,envelope,files


def pair_binding(report,envelope,other,other_envelope,*,mode):
    a,b=envelope["receipt"],other_envelope["receipt"]
    require(mode in ("offline_policy","hosted"),"Unknown investigation mode")
    require(report["repo"]==other["repo"] and report["commit"]!=other["commit"],"Distinct revisions in same repository required")
    require(a["catalog_sha256"]==b["catalog_sha256"] and a["snapshot"]==b["snapshot"],"Shared catalog required")
    if mode=="hosted":
        require(report["repo"]==SYNTHETIC_REPO,"Hosted product pilot restricted to synthetic fixtures")
    return {"repository":report["repo"],"revision":report["commit"],"comparison_revision":other["commit"],
            "receipt_sha256":envelope["sha256"],"comparison_receipt_sha256":other_envelope["sha256"],
            "report_binding":binding(report),"comparison_report_binding":binding(other),
            "catalog_sha256":a["catalog_sha256"],"snapshot":a["snapshot"],"mode":mode}


def write_once(path,value):
    from .product_receipt import encode
    raw=encode(value)+b"\n"
    if path.exists() or path.is_symlink():
        p=checked_input(path,8*1024*1024)
        require(p.read_bytes()==raw,"Existing output differs")
        return
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())


def investigate(directory,catalog,first,second,*,mode="offline_policy",chooser=None):
    require((chooser is not None)==(mode=="hosted"),"Explicit chooser required only in hosted mode")
    directory=private_dir(directory)
    report,envelope,files=admit(*first)
    other,other_envelope,peer_files=admit(*second)
    require(not set(files)&set(peer_files),"Independent revision artifacts required")
    files.update(peer_files)
    contract=pair_binding(report,envelope,other,other_envelope,mode=mode)
    # Refuse to use an input directory for generated state.
    require(all(p.parent!=directory and directory not in p.parents for p in files),"Independent job directory required")
    catalog=Path(catalog).absolute()
    require(directory not in catalog.parents and catalog.parent!=directory,"Independent catalog required")
    contract["input_sha256s"]={role:[files[Path(p).absolute()]["sha256"] for p in args]
                                for role,args in (("first",first),("second",second))}
    message=plan(report,envelope,other,other_envelope)
    response=execute(message,report,envelope,other,other_envelope)
    verified=verify(message,response,report,envelope,other,other_envelope)
    followup={"plan":message,"response":response,"verification":verified}
    contract["followup_sha256"]=digest(followup)
    # Job binding is durable before the first optional provider call.
    write_once(directory/"contract.json",contract)
    write_once(directory/"cross-revision.json",followup)
    dbpath=directory/"planner.sqlite"
    require(not dbpath.is_symlink() and (not dbpath.exists() or dbpath.stat().st_nlink==1),
            "Independent planner database required")
    db=private_db(dbpath)
    with VerifiedDatabase(catalog,expected_sha256=contract["catalog_sha256"]) as session:
        output=run_planner(db,session,followup,report,envelope,other,other_envelope,
                           mode=mode,chooser=chooser)
    require(all(file_identity(p)==v for p,v in files.items()),"Historical input changed")
    require(output["status"]=="review_ready","Planner incomplete; inspect private job database; never retry uncertain calls")
    write_once(directory/"planner.json",output)
    summary=output["outputs"]["A4_verify"]
    require(summary["automatic_decisions"]==0 and summary["review_required"] is True,
            "Planner decision boundary differs")
    result={"schema":"appsec.product-investigation-job.v1","status":"review_ready",
            "contract_sha256":digest(contract),"cross_revision":verified,"planner":summary,
            "model_requests":summary["model_requests"],"new_scans":0,"external_publications":0,
            "automatic_decisions":0,"historical_inputs_unchanged":True,"production_approved":False,
            "review_required":True,"limitations":["trusted_local_publisher_receipts",
                "restricted_dependency_paths_fail_closed","exact_reported_identity_only",
                "hosted_synthetic_operator_attestation_only","no_applicability_or_exploitability_verdict",
                "separate_opt_in_job_not_default_worker_or_workspace_publication"]}
    write_once(directory/"receipt.json",result)
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("bundle","restricted-bundle","receipt","comparison-bundle","comparison-restricted-bundle",
                 "comparison-receipt","catalog","output-directory"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--authorize-hosted",action="store_true")
    a=p.parse_args()
    os.umask(0o077)
    mode="hosted" if a.authorize_hosted else "offline_policy"
    credentials={k:os.environ[k] for k in ENV_KEYS if k in os.environ} if a.authorize_hosted else {}
    def choose(cfg,view):
        with patch.dict(os.environ,credentials):
            return choose_hosted(cfg,view)
    with worker_environment():
        result=investigate(a.output_directory,a.catalog,
            (a.bundle,a.restricted_bundle,a.receipt),
            (a.comparison_bundle,a.comparison_restricted_bundle,a.comparison_receipt),
            mode=mode,chooser=choose if a.authorize_hosted else None)
    print(json.dumps(result,indent=2))
    return 0

if __name__=="__main__":
    raise SystemExit(main())
