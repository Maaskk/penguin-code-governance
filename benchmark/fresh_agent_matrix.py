"""Fresh offline scanner-versus-agent comparison on two authored repositories.

No target package installation or execution, network feed acquisition, hosted
model, external publication or automatic vulnerability verdict. Scanner
observations and added evidence are different units, not accuracy estimates.
"""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import sys
import tempfile

from app.operational_pipeline import run as scan_pipeline,checked_review,STAGES
from app.product_runtime import run as review_run,hashfile
from app.product_receipt import build,validate
from app.product_investigation_job import investigate
from app.legacy_osv import discover
from app.vulnerability_catalog import Catalog
from app.trusted_pr import worker_environment,verify_local_docker
from app.workspace_recovery import private_dir
from app.operational_scan import db_files,require
from benchmark.product_operational import bandit_image,git,CACHE
from benchmark.product_cycle import persist,revision
from benchmark.next_acceptance import failure

FIXTURES={
    "requests-persistent":("requests","2.19.1","2.19.1"),
    "jinja-version-change":("Jinja2","2.10.1","3.1.5"),
}
ROLES=("baseline","introduced","corrected")


def fixture(root,profile):
    package,old,new=FIXTURES[profile]
    root.mkdir(mode=0o700)
    git(root,"init","-q")
    revisions={}
    for role,version in zip(ROLES,(old,old,new)):
        files={"requirements.txt":package+"=="+version+"\n",
               "demo.py":"# Authored static analysis fixture; never executed.\nimport hashlib\n"
                         +"def fingerprint(data):\n    return hashlib."+("md5" if role=="introduced" else "sha256")+"(data).hexdigest()\n",
               "credential.txt":"ordinary synthetic text, not a credential\n"}
        for path,value in files.items():
            (root/path).write_text(value,encoding="utf-8")
        git(root,"add","--",*files)
        git(root,"-c","user.name=Fixture","-c","user.email=fixture@example.invalid",
            "-c","commit.gpgsign=false","-c","core.hooksPath=/dev/null","commit","-qm",role)
        revisions[role]=git(root,"rev-parse","HEAD")
    return revisions


def measure(report,envelope):
    body,cases=validate(envelope,report)
    inv=report["dependency_inventory"]
    aggregates=Counter()
    statuses=Counter()
    reasons=Counter()
    source_statuses=Counter()
    records=0
    for row in body["cases"]:
        ev=row.get("dependency_intelligence")
        if ev is None:
            continue
        statuses[ev["status"]]+=1
        if ev["status"]!="verified_assessment":
            continue
        aggregates[ev["aggregate"]]+=1
        reasons.update(ev["reason_counts"])
        records+=ev["catalog_records"]
        source_statuses.update(ev.get("selection",{}).get("source_status_counts",{}))
    native_total=len(inv["vulnerabilities"])
    selected=sum(statuses.values())
    require(selected<=native_total and sum(aggregates.values())==statuses["verified_assessment"],
            "Dependency evidence accounting differs")
    require(sum(source_statuses.values())<=records,"Source evaluation accounting differs")
    return {"scanner_observations":len(report["findings"]),
            "scanner_native_dependency_observations":native_total,
            "scanner_artifact_coverage":{k:v["status"] for k,v in inv["artifacts"].items()},
            "correlated_total_cases":body["total_cases"],"deferred_all_cases":body["deferred_cases"],
            "selected_dependency_cases":selected,"unselected_dependency_cases":native_total-selected,
            "assessment_statuses":dict(statuses),"assessment_aggregates":dict(aggregates),
            "reason_counts":dict(reasons),"selected_catalog_records":records,
            "source_evaluation_counts":dict(source_statuses),
            "verified_range_evidence_cases":aggregates["affected_range_match"],
            "automatic_decisions":0,"review_required":True}


def compare_versions(profile,reports):
    package,old,new=FIXTURES[profile]
    expected={"introduced":old,"corrected":new}
    observed={}
    for role,report in reports.items():
        versions=sorted({c["version"] for c in report["dependency_inventory"]["components"]
                         if c["name"].casefold()==package.casefold()})
        observed[role]=versions
    return {"authored_versions":expected,"reported_versions":observed,
            "authored_change":old!=new,
            "expected_versions_observed":all(expected[r] in observed[r] for r in expected),
            "fix_verdict":"not_assessed"}


def evaluate(root,profile,catalog,cache,bandit,archives):
    repo="synthetic/"+profile
    checkout=root/"fixture-repo"
    revisions=fixture(checkout,profile)
    job=root/"scan";job.mkdir(mode=0o700)
    result=scan_pipeline(job,checkout,repo,revisions,["credential.txt"],catalog,bandit,cache,synthetic=True)
    persist(root,"scan-result",result)
    require(result["status"]=="review_ready" and result["completed"]==list(STAGES),"Fresh scan pipeline incomplete")
    scans=result["outputs"]["release_dossier"]["scanner_invocations"]
    require(scans>0 and result["new_scanner_invocations"]==scans,"Fresh scanner calls not established")
    reports={}; metrics={}; inputs={}
    for role in ("introduced","corrected"):
        stage="review_"+role
        report,_=checked_review(job,stage,result["outputs"][stage],repo,revisions[role])["ordinary"]
        require(all(a["status"]=="captured" for a in report["dependency_inventory"]["artifacts"].values()),
                "Fresh dependency capture incomplete")
        reports[role]=report
        parent=job/stage
        ordinary=parent/"ordinary/bundle.zip"
        restricted=parent/"restricted/bundle.zip"
        out=root/(role+"-r3");out.mkdir(mode=0o700)
        review=review_run(ordinary,catalog,out/"runtime.sqlite",repo,revisions[role],
                          checkout=checkout,secret_bundle=restricted,intelligence=True,aliases=True,osv_archive=archives)
        require(review["status"]=="review_ready" and review["model_requests"]==0 and review["fresh_scanner_runs"]==0,
                "Fresh R3 assessment incomplete")
        envelope=build(review,intelligence=True)
        metrics[role]=measure(report,envelope)
        persist(out,"runtime",review)
        persist(out,"receipt",envelope)
        inputs[role]=(ordinary,restricted,out/"receipt.json")
    version_check=compare_versions(profile,reports)
    followup=root/"investigation";followup.mkdir(mode=0o700)
    investigation=investigate(followup,catalog,inputs["introduced"],inputs["corrected"])
    require(investigation["status"]=="review_ready" and investigation["model_requests"]==0
            and investigation["automatic_decisions"]==0,"Fresh investigation incomplete")
    return {"status":"verified_fresh_evidence" if version_check["expected_versions_observed"] else "coverage_gap",
            "repository":repo,"revisions":revisions,"scanner_invocations":scans,
            "versions":version_check,"roles":metrics,
            "cross_revision":investigation["cross_revision"],"planner":investigation["planner"],
            "historical_inputs_unchanged":investigation["historical_inputs_unchanged"],
            "automatic_decisions":0,"production_approved":False}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--catalog",type=Path,required=True)
    p.add_argument("--trivy-cache",type=Path,default=CACHE)
    p.add_argument("--profile",choices=tuple(FIXTURES),action="append")
    p.add_argument("--authorize-fresh-scans",action="store_true",required=True)
    a=p.parse_args()
    os.umask(0o077)
    state=private_dir(Path.home()/".penguin-experiments")
    folder=Path(tempfile.mkdtemp(prefix="fresh-agent-matrix-",dir=state))
    print("Evidence: "+str(folder),file=sys.stderr,flush=True)
    result={"schema":"appsec.fresh-agent-matrix.v1","status":"incomplete","output":str(folder),
            "model_requests":0,"external_publications":0,"automatic_decisions":0,
            "production_approved":False,"profiles":{}}
    try:
        with worker_environment():
            result["engine_commit"]=revision()
            result["phase"]="preflight"
            verify_local_docker()
            from app.product_intelligence_runtime import configuration
            configuration(None,aliases=True)
            a.catalog=a.catalog.absolute()
            catalog_sha=hashfile(a.catalog)
            cache_before=db_files(a.trivy_cache)
            archives,discovery=discover(Catalog(a.catalog),state)
            require(archives and not discovery["missing_sources"],"Retained archive preflight incomplete")
            result["archive_discovery"]=discovery
            bandit,built=bandit_image(folder,False)
            require(not built,"Unexpected scanner build")
            profiles=a.profile or list(FIXTURES)
            require(len(profiles)==len(set(profiles)),"Duplicate profile")
            for profile in profiles:
                result["phase"]=profile
                print("CHECK fresh scanner and agent evidence: "+profile,file=sys.stderr,flush=True)
                root=folder/profile;root.mkdir(mode=0o700)
                row=evaluate(root,profile,a.catalog,a.trivy_cache,bandit,archives)
                persist(root,"summary",row)
                result["profiles"][profile]=row
            require(hashfile(a.catalog)==catalog_sha and db_files(a.trivy_cache)==cache_before
                    and revision()==result["engine_commit"],"Catalog, cache or engine changed")
            result["phase"]="completed"
            result["scanner_invocations"]=sum(x["scanner_invocations"] for x in result["profiles"].values())
            result["status"]="verified_fresh_agent_matrix" if all(x["status"]=="verified_fresh_evidence" for x in result["profiles"].values()) else "fresh_coverage_gap"
    except Exception as exc:
        result["failure"]=failure(exc)
    result["limitations"]=["authored_repositories_not_independent_real_world_benchmark",
                           "cached_scanner_database_and_catalog_not_fresh_feeds",
                           "exact_version_bearing_purl_not_upgrade_identity",
                           "source_evidence_counts_not_precision_recall_or_exploitability",
                           "no_hosted_model_requests"]
    persist(folder,"receipt",result)
    print(json.dumps(result,indent=2))
    return 0 if result["status"]=="verified_fresh_agent_matrix" else 2

if __name__=="__main__":
    raise SystemExit(main())
