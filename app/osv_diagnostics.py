"""Diagnose malformed OSV assessments without changing accepted policy.

Only fixed categories and record digests leave the local diagnostic. Reuse the
accepted selector, retained-archive recovery and assessment implementation.
"""
from collections import Counter
from contextlib import ExitStack
from pathlib import Path
from packaging.utils import canonicalize_name
from .dependency_assessment import identity,compare,interval_match,package_purl_agrees,osv_status,assess
from .dependency_inventory import validate_inventory
from .product_receipt import validate,digest
from .cpe_snapshot import encoded
from .intelligence_cli import CatalogBatch,prepare_inputs
from .advisory_selection import select
from .legacy_osv import RetainedArchive
from .dependency_followup import require

REASON="malformed_or_contradictory_osv"
MAX_CASES=8
ERRORS=(ValueError,TypeError,KeyError,AttributeError)


def diagnostic(component,advisory,*,as_of=None,explain_ranges=False):
    """Locate a failed check; do not reinterpret the original assessment."""
    ident=identity(component)
    status,reasons=osv_status(ident,advisory,as_of=as_of)
    if REASON not in reasons:
        return "not_malformed"
    for entry in advisory["affected"]:
        if not isinstance(entry,dict) or not isinstance(entry.get("package"),dict):
            return "affected_entry_shape"
        package=entry["package"]
        if not isinstance(package.get("name"),str) or not isinstance(package.get("ecosystem"),str):
            return "package_identity_shape"
        name=canonicalize_name(package["name"]) if package["ecosystem"]=="PyPI" else package["name"]
        if package["ecosystem"]!=ident["ecosystem"] or name!=ident["name"]:
            continue
        if "purl" in package:
            try:
                if not package_purl_agrees(package["purl"],ident):
                    return "advisory_purl_disagrees"
            except ERRORS:
                return "advisory_purl_invalid_or_unsupported"
        mode={"PyPI":"pep440","npm":"semver"}.get(ident["ecosystem"])
        if mode is None:
            continue
        installed=ident["version"]
        try:
            compare(installed,installed,mode)
        except ERRORS:
            return "installed_version_unsupported"
        versions=entry.get("versions",[])
        ranges=entry.get("ranges",[])
        if not isinstance(versions,list) or len(versions)>10000 or not all(isinstance(v,str) and len(v)<=256 for v in versions):
            return "explicit_versions_shape"
        if not isinstance(ranges,list) or len(ranges)>1000:
            return "ranges_shape"
        for interval in ranges:
            if not isinstance(interval,dict):
                return "range_entry_shape"
            if interval.get("type")=="ECOSYSTEM" or (interval.get("type")=="SEMVER" and mode=="semver"):
                try:
                    interval_match(interval.get("events"),installed,mode)
                except ERRORS:
                    if explain_ranges:
                        from .osv_range_diagnostics import explain_interval
                        return explain_interval(interval.get("events"),installed,mode)
                    return "range_events_or_bounds_invalid"
        for version in versions:
            try:
                compare(version,version,mode)
            except ERRORS:
                return "explicit_version_unsupported"
    return "unclassified_malformed_osv"


def targeted(report,envelope):
    body,cases=validate(envelope,report)
    inv=report["dependency_inventory"]
    validate_inventory(inv)
    components={c["source_ref"]:c for c in inv["components"]}
    native={v["source_ref"]:v for v in inv["vulnerabilities"]}
    links={l["vulnerability_ref"]:l["component_ref"] for l in inv["candidate_links"]}
    result=[]
    for row in body["cases"]:
        evidence=row.get("dependency_intelligence",{})
        if evidence.get("status")!="verified_assessment" or row["semantic_status"]=="restricted" or REASON not in evidence.get("reason_counts",{}):
            continue
        refs=[x["source_ref"] for x in cases[row["id"]]["refs"] if x["tool"]=="trivy-native"]
        require(len(refs)==1 and refs[0] in native and refs[0] in links,"Native identity unavailable")
        result.append((row["id"],native[refs[0]]["vulnerability_id"],components[links[refs[0]]],evidence))
    require(len(result)<=MAX_CASES,"Diagnostic case budget")
    return result


def investigate(fixtures,catalog,archives,*,explain_ranges=False):
    first=next(iter(fixtures.values()))["envelopes"][-1]["receipt"]
    physical,snapshot=first["catalog_sha256"],first["snapshot"]
    results={}
    with CatalogBatch(Path(catalog),snapshot,expected_sha256=physical) as batch, ExitStack() as stack:
        opened={}
        for role,fixture in fixtures.items():
            report,envelope=fixture["report"],fixture["envelopes"][-1]
            receipt=envelope["receipt"]
            require(receipt["catalog_sha256"]==physical and receipt["snapshot"]==snapshot,"Catalog binding differs")
            rows=[]
            for case,ident,component,evidence in targeted(report,envelope):
                records,selection=select(batch,ident)
                recovered=[]
                for record in records:
                    source=record["source"]
                    if record["format"]=="osv" and record["record"].get("withdrawn")=="":
                        require(source in archives,"Retained archive unavailable")
                        if source not in opened:
                            path,sha=archives[source]
                            opened[source]=stack.enter_context(RetainedArchive(path,sha,source=source))
                        record,state=opened[source].recover(record)
                        require(state in ("verified_absent","explicit_withdrawal_preserved"),"Recovery outcome differs")
                    recovered.append(record)
                import hashlib
                scope={"repository":report["repo"],"revision":report["commit"],
                       "inventory_sha256":hashlib.sha256(encoded(report["dependency_inventory"]).encode()).hexdigest(),
                       "component_ref":component["source_ref"]}
                inputs=prepare_inputs({"admitted_report":report,"scope":scope,"snapshot":snapshot,"as_of":evidence["as_of"]})
                assessed=assess(**dict(inputs,records=recovered,catalog_database_sha256=physical))
                body=assessed["assessment"]
                require(assessed["sha256"]==evidence["assessment_sha256"] and body["input_sha256"]==evidence["input_sha256"],
                        "Accepted assessment cannot be reproduced")
                by_key={(v["source"],v["id"]):v for v in recovered}
                diagnostics=[]
                for observation in body["advisory_results"]:
                    if REASON not in observation["reason_codes"]:
                        continue
                    record=by_key[(observation["source"],observation["id"])]
                    require(observation["status"]=="unknown" and record["format"]=="osv","Unexpected malformed source")
                    entry={"record_sha256":observation["record_sha256"],
                        "raw_record_digest":record["record"].get("record_sha256"),
                        "category":diagnostic(component,record["record"],as_of=evidence["as_of"]),
                        "status":"unknown"}
                    if explain_ranges and entry["category"]=="range_events_or_bounds_invalid":
                        entry["range_detail"]=diagnostic(component,record["record"],as_of=evidence["as_of"],explain_ranges=True)
                        require(isinstance(entry["range_detail"],dict) and entry["range_detail"]["category"]!="no_interval_failure","Range diagnostic differs")
                    diagnostics.append(entry)
                require(len(diagnostics)==evidence["reason_counts"][REASON],"Malformed record count differs")
                rows.append({"case":case,"assessment_sha256":assessed["sha256"],
                    "diagnostics":diagnostics,"aggregate":body["aggregate"],"review_required":True})
            results[role]={"cases":rows,"assessments_reproduced":len(rows),
                "malformed_records":sum(len(row["diagnostics"]) for row in rows),
                "diagnostic_counts":dict(Counter(d["category"] for row in rows for d in row["diagnostics"]))}
    return results
