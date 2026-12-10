"""Explicit R3 dependency tool for the durable A3/A4 worker.

Only exact native-observation links from verified bundles. No network,
source transfer, inferred mapping, raw advisory output, or reviewer decision.
"""
from collections import Counter
from contextlib import ExitStack
from importlib.metadata import version
from pathlib import Path
import re

from .cpe_snapshot import encoded
from .dependency_assessment import POLICY, assess, verify, strict_timestamp
from .dependency_inventory import validate_inventory
from .durable_workflow import digest
from .intelligence_cli import CatalogBatch, prepare_inputs
from .product_receipt import R3_REASONS

PINS={"packaging":"25.0","semantic-version":"2.10.0","packageurl-python":"0.17.6"}
KINDS=("advisories","cve_records","osv")
IDENT=re.compile(r"[A-Za-z0-9:_.-]{1,160}")
FILES=("product_intelligence_runtime.py","advisory_identity.py","dependency_assessment.py",
       "dependency_mapping.py","intelligence_cli.py","snapshot_session.py","cpe_snapshot.py",
       "cpe_lookup.py","cpe_documents.py","cpe_profile.py","osv_retained.py","advisory_selection.py","legacy_osv.py")


def require(ok,message):
    if not ok:
        raise ValueError(message)


def configuration(as_of,*,aliases=False):
    require(type(aliases) is bool,"Explicit alias mode required")
    require(as_of is None or bool(strict_timestamp(as_of)),"Invalid evidence cutoff")
    actual={name:version(name) for name in PINS}
    require(actual==PINS,"Pinned intelligence dependencies required")
    return {"policy":POLICY,"as_of":as_of,"comparators":actual,
            "selection":"source_declared_osv_aliases_v1" if aliases else "exact_ids"}


def assess_cases(report,selected,restricted,catalog,snapshot,physical,config,*,osv_archive=None):
    """Return only compact per-case evidence after the verified batch exits."""
    result={}
    tasks=[]
    inv=report.get("dependency_inventory")
    if inv is not None:
        validate_inventory(inv)
        components={r["source_ref"]:r for r in inv["components"]}
        vulnerabilities={r["source_ref"]:r for r in inv["vulnerabilities"]}
        links={r["vulnerability_ref"]:r["component_ref"] for r in inv["candidate_links"]}
    for case in selected:
        if case["kind"]!="dependency_observation":
            continue
        key=case["id"]
        row={"status":"no_exact_candidate","applicability":"not_assessed","review_required":True}
        result[key]=row
        if case["file"] in restricted or any(e.get("file") in restricted or e["tool"]=="gitleaks" for e in case["evidence"]):
            row["status"]="restricted"
            continue
        if inv is None:
            continue
        refs=[e["source_ref"] for e in case["evidence"] if e["tool"]=="trivy-native"]
        require(len(refs)==1 and refs[0] in vulnerabilities,"Native case identity differs")
        ref=refs[0]
        component=components.get(links.get(ref))
        vuln=vulnerabilities[ref]
        if component is None or not component["version"] or component["version"]!=vuln["package"]["installed_version"]:
            continue
        require(case["component_ref"]==component["source_ref"],"Component binding differs")
        ident=vuln["vulnerability_id"]
        if not IDENT.fullmatch(ident):
            row["status"]="unsupported_advisory_identity"
            continue
        tasks.append((key,component,ident))
    if not tasks:
        return result
    opened={}
    with CatalogBatch(Path(catalog),snapshot,expected_sha256=physical) as batch, ExitStack() as stack:
        for key,component,ident in tasks:
            selection=None
            if config["selection"]=="source_declared_osv_aliases_v1":
                from .advisory_selection import select,SelectionBudget
                try:
                    records,selection=select(batch,ident)
                except SelectionBudget:
                    result[key]["status"]="deferred_selector_budget"
                    continue
            else:
                found=batch.session.db.execute(
                    "SELECT kind,id,source FROM entries WHERE kind IN (?,?,?) AND id=? "
                    "ORDER BY kind,id,source LIMIT 101",(*KINDS,ident)).fetchall()
                if len(found)>100:
                    result[key]["status"]="deferred_selector_budget"
                    continue
                selectors=[{"kind":kind,"id":record_id,"source":source} for kind,record_id,source in found]
                records=batch.records(selectors)
            if osv_archive is not None:
                from .legacy_osv import RetainedArchive
                outcomes=Counter()
                recovered=[]; used=set()
                for record in records:
                    source=record["source"]
                    if record["format"]!="osv" or record["record"].get("withdrawn")!="":
                        recovered.append(record)
                        continue
                    if source not in osv_archive:
                        recovered.append(record)
                        outcomes["archive_unavailable"]+=1
                        continue
                    if source not in opened:
                        path,sha=osv_archive[source]
                        require(sha==config["retained_osv_archives"][source],"Archive contract differs")
                        opened[source]=stack.enter_context(RetainedArchive(path,sha,source=source))
                    archive=opened[source]
                    value,state=archive.recover(record)
                    recovered.append(value)
                    used.add(archive.expected)
                    outcomes[state]+=1
                records=recovered
                selection["withdrawal_recovery"]={"policy":"verified_absent_withdrawal_v1",
                    "archive_sha256s":sorted(used),"verified_absent":outcomes["verified_absent"],
                    "explicit_withdrawal_preserved":outcomes["explicit_withdrawal_preserved"],
                    "archive_unavailable":outcomes["archive_unavailable"]}
            scope={"repository":report["repo"],"revision":report["commit"],
                   "inventory_sha256":digest(encoded(inv).encode()),"component_ref":component["source_ref"]}
            inputs=prepare_inputs({"admitted_report":report,"scope":scope,"snapshot":snapshot,
                                   "as_of":config["as_of"]})
            inputs.update(records=records,catalog_database_sha256=physical)
            receipt=assess(**inputs)
            require(verify(receipt,**inputs),"R3 independent verification failed")
            body=receipt["assessment"]
            require(body["policy"]==config["policy"] and body["review_required"] is True
                    and body["catalog_database_sha256"]==physical and body["as_of"]==config["as_of"],
                    "R3 assessment binding differs")
            counts=Counter()
            for record in body["advisory_results"]:
                codes=record["reason_codes"]
                for reason in codes[:2]:
                    counts[reason if reason in R3_REASONS else "other_bounded_reason"]+=1
            if not records:
                counts["missing_exact_records"]=1
            result[key].update(status="verified_assessment",aggregate=body["aggregate"],
                               reason_counts=dict(counts),
                               assessment_sha256=receipt["sha256"],input_sha256=body["input_sha256"],
                               catalog_records=len(records),policy=body["policy"],
                               as_of=body["as_of"])
            if selection is not None:
                selection["source_status_counts"]=dict(Counter(row["status"] for row in body["advisory_results"]))
                result[key]["selection"]=selection
    return result
