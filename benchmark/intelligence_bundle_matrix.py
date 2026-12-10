"""Compare exact dependency candidates across two accepted scanner bundles.

Runs only in the isolated, tested R2 preview interpreter. Uses actual archived
scanner artifacts from the accepted synthetic operational run, not a fabricated
positive result, a new scan, or the private PR. Exact catalog snapshot and
physical digest are bound to both receipts. No claim of full coverage or closure.
"""
import argparse
from collections import Counter
import json
import os
from pathlib import Path

from app.product_dojo import ACCEPTED_RECEIPT, ACCEPTED_SNAPSHOT, REPO, TOOLS, load_fixture
from app.operational_pipeline import checked_review, STAGES
from app.product_receipt import validate
from app.workspace_recovery import private_dir
from benchmark.product_cycle import read_doc,persist


def require(ok,message):
    if not ok:
        raise ValueError(message)


def accepted_reports(folder):
    folder=private_dir(folder)
    summary=read_doc(folder/"summary.json")
    require(summary["schema"]=="appsec.operational-acceptance.v1"
            and summary["engine_commit"].startswith("3fe38f3")
            and summary["status"]=="operational_checks_passed"
            and summary["production_approved"] is False and summary["model_requests"]==0
            and summary["fresh_acceptance"]["status"]=="verified"
            and summary["fresh_acceptance"]["persistent_dependency"] is True
            and summary["fresh_acceptance"]["scanner_invocations"]==24
            and summary["replay"]["new_scanner_invocations"]==0,"Expected accepted synthetic operational gate")
    result=read_doc(folder/"pipeline-result.json")
    require(result["schema"]=="appsec.operational-result.v1"
            and result["status"]=="review_ready" and result["completed"]==list(STAGES)
            and result["production_approved"] is False and result["model_requests"]==result["external_writes"]==0,
            "Expected completed operational pipeline")
    job=private_dir(folder/"job")
    for tool in TOOLS:
        load_fixture(job,tool)
    reports={}
    for role in ("introduced","corrected"):
        entries=result["outputs"]["review_"+role]
        revision=result["outputs"]["scan_"+role]["commit"]
        # Load only ordinary evidence for assessment; restricted reports are
        # independently validated by checked_review, never printed or exported.
        report,envelope=checked_review(job,"review_"+role,entries,REPO,revision)["ordinary"]
        body,_=validate(envelope,report)
        require(body["snapshot"]==ACCEPTED_SNAPSHOT,"Catalog snapshot differs")
        require(all(row["status"]=="captured" for row in report["dependency_inventory"]["artifacts"].values()),
                "Accepted dependency capture incomplete")
        reports[role]=(report,body,envelope["sha256"])
    require(reports["introduced"][2]==ACCEPTED_RECEIPT
            and reports["introduced"][1]["catalog_sha256"]==reports["corrected"][1]["catalog_sha256"],
            "Accepted receipt or catalog binding differs")
    return reports


def compare_candidates(before,after):
    # Only exact reported PURLs; source refs are artifact-local and must not
    # be used as cross-revision component identities.
    old={row["purl"]:row for row in before if row.get("purl")}
    new={row["purl"]:row for row in after if row.get("purl")}
    require(len(old)==len(before) and len(new)==len(after),"Ambiguous candidate component identity")
    result={"common_exact_components":len(set(old)&set(new)),
            "introduced_candidate_components":len(set(new)-set(old)),
            "not_reobserved_candidate_components":len(set(old)-set(new)),
            "common_same_assessment_status":0,"common_different_assessment_status":0,
            "common_unassessed":0,"automatic_closures":0}
    for key in set(old)&set(new):
        a,b=old[key],new[key]
        if a["status"]!="verified_assessment" or b["status"]!="verified_assessment":
            result["common_unassessed"]+=1
        elif a["aggregate"]==b["aggregate"]:
            result["common_same_assessment_status"]+=1
        else:
            result["common_different_assessment_status"]+=1
    return result


def matrix(folder,catalog,output):
    # These modules are intentionally imported only by the tested R2 child.
    from benchmark.admitted_intelligence import candidates,assessed,MAX_COMPONENTS,MAX_CATALOG
    from app.intelligence_cli import CatalogBatch
    output=private_dir(output)
    catalog=Path(catalog).absolute()
    private_dir(catalog.parent)
    require(catalog.is_file() and not catalog.is_symlink() and catalog.stat().st_nlink==1
            and 0<catalog.stat().st_size<=MAX_CATALOG,"Bounded independent catalog required")
    reports=accepted_reports(folder)
    data={}
    selections={}
    for role,(report,body,receipt) in reports.items():
        inv=report["dependency_inventory"]
        selected,skipped=candidates(inv)
        selections[role]=selected
        data[role]={"components":len(inv["components"]),"native_observations":len(inv["vulnerabilities"]),
                    "candidate_links":len(inv["candidate_links"]),"candidate_components":len(selected),
                    "deferred_components":max(0,len(selected)-MAX_COMPONENTS),"skipped_links":skipped,
                    "receipt_sha256":receipt,"assessments":[]}
    rows={}
    catalog_checked=False
    if any(selections.values()):
        with CatalogBatch(catalog,ACCEPTED_SNAPSHOT,
                          expected_sha256=reports["introduced"][1]["catalog_sha256"]) as batch:
            for role,selected in selections.items():
                rows[role]=[]
                for index,(component,vulnerabilities) in enumerate(selected[:MAX_COMPONENTS],1):
                    report=reports[role][0]
                    row,receipt=assessed(report,batch,component,vulnerabilities,ACCEPTED_SNAPSHOT)
                    rows[role].append(dict(row,purl=component["purl"]))
                    if receipt is not None:
                        filename=role+"-component-"+str(index)
                        persist(output,filename,receipt)
                        row["receipt_file"]=filename+".json"
                    data[role]["assessments"].append(row)
        catalog_checked=True
    for role in reports:
        rows.setdefault(role,[])
    comparison=compare_candidates(rows["introduced"],rows["corrected"])
    counts=Counter(row["aggregate"] for r in data.values() for row in r["assessments"]
                   if row["status"]=="verified_assessment")
    assessments=sum(counts.values())
    require(accepted_reports(folder)==reports,"Accepted scanner bundles changed")
    result={"schema":"appsec.intelligence-bundle-matrix.v1",
            "status":"verified_nonempty_assessment" if assessments else "no_assessable_exact_links",
            "synthetic_scanner_bundles":True,"catalog_checked":catalog_checked,
            "assessment_count":assessments,"assessment_status_counts":dict(counts),
            "revisions":data,"comparison":comparison,"original_bundles_unchanged":True,
            "scanner_invocations":0,"model_requests":0,"external_writes":0,
            "automatic_decisions":0,"production_approved":False,
            "limitations":["accepted_synthetic_scanner_evidence_not_private_pr",
                           "exact_reported_purl_only","cross_revision_comparison_bounded",
                           "no_complete_coverage_or_exploitability_claim","no_automatic_closure"]}
    persist(output,"receipt",result)
    # The terminal-facing projection avoids raw component identity or advisory
    # records; detailed independently verified receipts remain on the local disk.
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--operational",type=Path,required=True)
    p.add_argument("--catalog",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--authorize-synthetic-assessment",action="store_true",required=True)
    a=p.parse_args()
    os.umask(0o077)
    try:
        result=matrix(a.operational,a.catalog,a.output)
    except Exception as exc:
        result={"status":"incomplete","reason":type(exc).__name__,"production_approved":False}
    print(json.dumps(result,indent=2))
    return 0 if result["status"] in ("verified_nonempty_assessment","no_assessable_exact_links") else 2


if __name__=="__main__":
    raise SystemExit(main())
