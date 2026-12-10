"""Explain unknown R2 results and test bounded, attributed OSV alias enrichment.

Historical scanner evidence and R2 code stay immutable. A reverse alias index
is a retrieval hint only: the selected OSV record must itself declare the exact
scanner CVE, with no competing CVE aliases. Never infer CPE mappings, follow
transitive aliases, or claim exploitability, remediation or complete coverage.
"""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re

from app.workspace_recovery import private_dir,private_file,file_identity
from benchmark.product_cycle import read_doc,persist
from benchmark.intelligence_bundle_matrix import accepted_reports

CVE=re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
IDENT=re.compile(r"[A-Za-z0-9:_.-]{1,160}")
HASH=re.compile(r"[a-f0-9]{64}")
KINDS=("advisories","cve_records","osv")
MAX_ROWS=100
MAX_RECORD=1024*1024
MAX_ASSESSMENTS=128
STATUSES={"affected_range_match","evaluated_nonmatch","unknown","inactive_record"}
REASONS={"reviewed_mapping_missing","component_mapping_context_missing",
         "complete_configuration_missing","unsupported_or_invalid_nvd",
         "target_or_environment_unresolved","unsupported_source_projection",
         "component_identity_unknown","incomplete_affected_projection",
         "raw_affected_data_missing","malformed_or_contradictory_osv",
         "package_identity_not_established","unsupported_or_incomplete_osv",
         "supported_osv_evidence","invalid_withdrawal_date","withdrawn","rejected",
         "configuration_and_bound_target_match","complete_relevant_configuration_nonmatch"}


def require(ok,message):
    if not ok:
        raise ValueError(message)


def exact_rows(db,ident):
    require(isinstance(ident,str) and IDENT.fullmatch(ident),"Exact advisory identity required")
    rows=db.execute("SELECT kind,id,source,length(CAST(body AS BLOB)) FROM entries "
                    "WHERE kind IN (?,?,?) AND id=? ORDER BY kind,id,source LIMIT ?",
                    (*KINDS,ident,MAX_ROWS+1)).fetchall()
    require(len(rows)<=MAX_ROWS,"Exact record budget exceeded")
    return [checked_selector(*r) for r in rows]


def checked_selector(kind,ident,source,size):
    require(kind in KINDS and isinstance(ident,str) and IDENT.fullmatch(ident)
            and isinstance(source,str) and 0<len(source)<=256
            and type(size) is int and 0<size<=MAX_RECORD,"Invalid catalog record descriptor")
    return {"kind":kind,"id":ident,"source":source}


def alias_rows(db,ident):
    """Bounded one-hop index lookup; a dangling index is not source evidence."""
    if not CVE.fullmatch(ident):
        return [],"not_cve"
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='catalog_links'").fetchone():
        return [],"index_unavailable"
    rows=db.execute("""SELECT l.kind,l.id,l.source,length(CAST(e.body AS BLOB))
        FROM catalog_links l LEFT JOIN entries e ON e.kind=l.kind AND e.id=l.id AND e.source=l.source
        WHERE l.kind='osv' AND l.target=? ORDER BY l.id,l.source LIMIT ?""",
        (ident,MAX_ROWS+1)).fetchall()
    require(len(rows)<=MAX_ROWS,"Alias record budget exceeded")
    return [checked_selector(*r) for r in rows],"available"


def selector_key(row):
    return row["kind"],row["id"],row["source"]


def record_check(record,selector):
    require(all(record[k]==selector[k] for k in ("kind","id","source"))
            and isinstance(record["record"],dict) and record["record"].get("id")==selector["id"]
            and not record["record"].get("missing_from_snapshot"),
            "Catalog record identity differs")


def retrieve(batch,ident):
    direct=exact_rows(batch.session.db,ident)
    aliases,index_status=alias_rows(batch.session.db,ident)
    union={selector_key(r):r for r in direct+aliases}
    require(len(union)<=MAX_ROWS,"Combined record budget exceeded")
    selected=list(union.values())
    records=batch.records(selected)
    require(len(records)==len(selected),"Catalog record inventory differs")
    exact_keys={selector_key(r) for r in direct}
    exact=[]; linked=[]; rejected=Counter()
    for row,selector in zip(records,selected):
        record_check(row,selector)
        if selector_key(selector) in exact_keys:
            exact.append(row)
            continue
        body=row["record"]
        declared=body.get("aliases")
        if not (isinstance(declared,list) and len(declared)<=1000
                and all(isinstance(v,str) for v in declared) and ident in declared):
            rejected["index_not_confirmed_by_record"]+=1
            continue
        cves={x for x in declared if CVE.fullmatch(x)}
        if CVE.fullmatch(row["id"]):
            cves.add(row["id"])
        if cves!={ident}:
            rejected["ambiguous_cve_identity"]+=1
            continue
        if row["kind"]!="osv":
            rejected["not_osv"]+=1
            continue
        linked.append(row)
    return exact,linked,{"index_status":index_status,"indexed_alias_candidates":len(aliases),
                         "accepted_alias_records":len(linked),"rejected_alias_records":dict(rejected)}


def evidence_summary(rows):
    statuses=Counter(); reasons=Counter(); formats=Counter()
    for row in rows:
        status=row["status"]
        require(status in STATUSES,"Unexpected source assessment status")
        statuses[status]+=1
        formats[row["format"]]+=1
        for reason in row["reason_codes"]:
            reasons[reason if reason in REASONS else "other_engine_reason"]+=1
    if statuses["affected_range_match"] and statuses["evaluated_nonmatch"]:
        evidence="conflicting_source_ranges"
    elif statuses["affected_range_match"]:
        evidence="affected_range_evidence_with_unknowns" if statuses["unknown"] else "affected_range_evidence"
    elif statuses["unknown"] or not rows:
        evidence="unresolved"
    elif statuses["evaluated_nonmatch"]:
        evidence="evaluated_nonmatch_evidence_only"
    else:
        evidence="inactive_records_only"
    return {"source_records":len(rows),"source_status_counts":dict(statuses),
            "reason_counts":dict(reasons),"source_formats":dict(formats),
            "evidence_status":evidence,"review_required":True}


def evaluate(report,batch,component,records):
    # Import the pinned engine only inside the isolated candidate interpreter.
    from app.dependency_assessment import assess,verify
    from app.intelligence_cli import prepare_inputs
    from benchmark.admitted_intelligence import sha
    scope={"repository":report["repo"],"revision":report["commit"],
           "inventory_sha256":sha(report["dependency_inventory"]),"component_ref":component["source_ref"]}
    inputs=prepare_inputs({"admitted_report":report,"scope":scope,"snapshot":batch.snapshot})
    inputs.update(records=records,catalog_database_sha256=batch.sha256)
    receipt=assess(**inputs)
    require(verify(receipt,**inputs) and receipt["assessment"]["review_required"] is True
            and receipt["assessment"]["admitted_report_sha256"]==sha(report)
            and receipt["assessment"]["catalog_database_sha256"]==batch.sha256,
            "Assessment verification failed")
    return receipt


def historical_matrix(folder):
    folder=private_dir(folder)
    outer=read_doc(folder/"receipt.json")
    require(outer["schema"]=="appsec.post-integration.v1" and outer["status"]=="verified"
            and outer["engine_commit"]=="d9e28f9ee937774852aba548cc4c0e27547e9cda"
            and outer["production_approved"] is False and outer["gate"]["verified_tests"]==295
            and outer["intelligence"]["assessment_status_counts"]=={"unknown":2},
            "Expected exact accepted historical matrix")
    matrix=private_dir(folder/"intelligence/matrix")
    require(Path(outer["intelligence"]["receipt_directory"]).resolve()==matrix,
            "Historical matrix location differs")
    receipt=read_doc(matrix/"receipt.json")
    require(receipt["schema"]=="appsec.intelligence-bundle-matrix.v1"
            and receipt["status"]=="verified_nonempty_assessment"
            and receipt["assessment_count"]==2 and receipt["assessment_status_counts"]=={"unknown":2}
            and receipt["original_bundles_unchanged"] is True
            and receipt["production_approved"] is False,"Historical matrix identity differs")
    return matrix,receipt


def resolve(operational,catalog,historical,output):
    from app.intelligence_cli import CatalogBatch
    from app.product_dojo import ACCEPTED_SNAPSHOT
    from benchmark.admitted_intelligence import candidates,assessed,MAX_CATALOG
    output=private_dir(output)
    matrix,old=historical_matrix(historical)
    reports,pipeline_sha=accepted_reports(operational)
    require(old["pipeline_sha256"]==pipeline_sha,"Historical pipeline differs")
    catalog=Path(catalog).absolute()
    private_dir(catalog.parent)
    require(catalog.is_file() and not catalog.is_symlink() and catalog.stat().st_nlink==1
            and 0<catalog.stat().st_size<=MAX_CATALOG,"Independent catalog required")
    original={}; results={}; counts=Counter(); baseline_reasons=Counter(); enriched_reasons=Counter()
    total=0; previous_files={}
    with CatalogBatch(catalog,ACCEPTED_SNAPSHOT,
                      expected_sha256=reports["introduced"][1]["catalog_sha256"]) as batch:
        for role,(report,body,receipt_digest) in reports.items():
            require(old["revisions"][role]["receipt_sha256"]==receipt_digest,"Report receipt differs")
            selected,skipped=candidates(report["dependency_inventory"])
            historical_rows=old["revisions"][role]["assessments"]
            require(len(selected)==len(historical_rows)==1 and not skipped,"Expected accepted exact candidate")
            component,vulnerabilities=selected[0]
            baseline,envelope=assessed(report,batch,component,vulnerabilities,ACCEPTED_SNAPSHOT)
            path=private_file(matrix/(role+"-component-1.json"),2*1024*1024)
            previous_files[path]=file_identity(path)
            require(envelope==read_doc(path) and historical_rows[0]==dict(baseline,receipt_file=path.name),
                    "Original assessment does not replay exactly")
            original[role]=evidence_summary(envelope["assessment"]["advisory_results"])
            baseline_reasons.update(original[role]["reason_counts"])
            items=[]
            for ident in sorted({r["vulnerability_id"] for r in vulnerabilities}):
                total+=1
                require(total<=MAX_ASSESSMENTS,"Assessment budget exceeded")
                exact,linked,selection=retrieve(batch,ident)
                enriched=evaluate(report,batch,component,exact+linked)
                summary=evidence_summary(enriched["assessment"]["advisory_results"])
                counts[summary["evidence_status"]]+=1
                enriched_reasons.update(summary["reason_counts"])
                filename=role+"-advisory-"+str(len(items)+1)
                persist(output,filename,{"scanner_advisory_id":ident,"selection":selection,
                         "exact_records":len(exact),"linked_records":len(linked),"receipt":enriched})
                items.append({"scanner_advisory_id":ident,"exact_records":len(exact),"selection":selection,
                              "summary":summary,"receipt_file":filename+".json"})
            results[role]=items
    require(accepted_reports(operational)==(reports,pipeline_sha)
            and historical_matrix(historical)==(matrix,old)
            and all(file_identity(p)==v for p,v in previous_files.items()),"Historical evidence changed")
    result={"schema":"appsec.intelligence-resolution.v1","status":"verified_resolution_experiment",
            "historical_assessments_replayed":len(original),"scanner_advisory_assessments":total,
            "original_reason_counts":dict(baseline_reasons),"enriched_reason_counts":dict(enriched_reasons),
            "evidence_status_counts":dict(counts),"baseline":original,"revisions":results,
            "catalog_checked":True,"original_evidence_unchanged":True,
            "automatic_decisions":0,"model_requests":0,"scanner_invocations":0,"external_writes":0,
            "production_approved":False,"limitations":["synthetic_scanner_bundles_only",
            "source_declared_one_hop_alias_only","no_automatic_cpe_mapping","not_exploitability",
            "no_complete_coverage_or_clean_scan_claim","no_automatic_closure"]}
    persist(output,"receipt",result)
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("operational","catalog","historical","output"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--authorize-synthetic-assessment",action="store_true",required=True)
    a=p.parse_args()
    os.umask(0o077)
    try:
        r=resolve(a.operational,a.catalog,a.historical,a.output)
    except Exception as exc:
        r={"status":"incomplete","reason":type(exc).__name__,"production_approved":False}
    print(json.dumps(r,indent=2))
    return 0 if r["status"]=="verified_resolution_experiment" else 2


if __name__=="__main__":
    raise SystemExit(main())
