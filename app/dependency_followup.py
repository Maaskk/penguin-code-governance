"""Bounded A4 -> A3 -> A4 dependency follow-up on admitted report pairs.

No scanner execution, package installation, source excerpts, inferred aliases,
model calls, external writes or vulnerability decisions. The tool compares exact
reported package identities, versions and native advisory observations only.
"""
from collections import Counter,defaultdict
import re

from .dependency_inventory import validate_inventory
from .product_receipt import validate,digest,binding,R3_SCHEMA

SCHEMA="appsec.dependency-followup.v1"
TOOL="compare_exact_dependency_observations"
MAX_TASKS=20
MAX_INVENTORY=10000
GAPS={
    "reviewed_mapping_missing":"review_product_identity_mapping",
    "unsupported_or_invalid_nvd":"review_nvd_configuration_evidence",
    "malformed_or_contradictory_osv":"review_original_osv_record",
    "invalid_withdrawal_date":"review_original_osv_record",
    "unsupported_source_projection":"review_source_projection",
    "raw_affected_data_missing":"review_original_osv_record",
    "package_identity_not_established":"review_package_identity",
    "target_or_environment_unresolved":"review_target_environment",
    "component_mapping_context_missing":"review_product_identity_mapping",
    "complete_configuration_missing":"review_nvd_configuration_evidence",
}


def require(ok,message):
    if not ok:
        raise ValueError(message)


def index(report):
    """Exact native observation identity; references remain artifact-local."""
    inv=report.get("dependency_inventory")
    if inv is None:
        return {},{},False
    validate_inventory(inv)
    require(len(inv["components"])<=MAX_INVENTORY and len(inv["vulnerabilities"])<=MAX_INVENTORY,
            "Follow-up inventory budget")
    components={c["source_ref"]:c for c in inv["components"]}
    links={l["vulnerability_ref"]:l["component_ref"] for l in inv["candidate_links"]}
    by_case={}; by_identity=defaultdict(list)
    for row in inv["vulnerabilities"]:
        case=digest([report["repo"],report["commit"],row["source_ref"]])[:24]
        c=components.get(links.get(row["source_ref"]))
        p=row["package"]
        identity=None
        if (c and c["purl"] and c["purl"]==p["purl"] and c["version"]
                and c["version"]==p["installed_version"] and row["vulnerability_id"]):
            # Preserve the full reported PURL; no stripping qualifiers or versions
            # from an opaque string. A different PURL is not the same package.
            identity=(c["purl"],row["vulnerability_id"])
        item={"identity":identity,"version":c["version"] if identity else None,
              "target":row["target"],"case":case}
        require(case not in by_case,"Duplicate native case")
        by_case[case]=item
        if identity:
            by_identity[identity].append(item)
    captured=all(a["status"]=="captured" for a in inv["artifacts"].values())
    return by_case,dict(by_identity),captured


def compare_observation(case,source,other):
    """Never conclude fixed/not affected from missing or changed observations."""
    current,_,captured=source
    _,others,other_captured=other
    row=current.get(case)
    if not captured or not other_captured or row is None or row["identity"] is None:
        return {"status":"identity_or_capture_unresolved","matching_cases":[],
                "exact_identity_sha256":None,"target_comparison":"not_assessed"}
    ident=row["identity"]
    peers=others.get(ident,[])
    same_source=[r for r in current.values() if r["identity"]==ident]
    if len(same_source)!=1 or len(peers)>1:
        state="ambiguous_exact_identity"
    elif not peers:
        state="not_reobserved_exact_identity"
    elif peers[0]["version"]==row["version"]:
        state="same_reported_version_reobserved"
    else:
        state="different_reported_version_reobserved"
    return {"status":state,"matching_cases":sorted(p["case"] for p in peers)[:MAX_TASKS],
            "exact_identity_sha256":digest(list(ident)),
            "target_comparison":("same_reported_target" if len(peers)==1 and peers[0]["target"]==row["target"]
                                 else "different_reported_target" if len(peers)==1 else "not_assessed")}


def plan(report,envelope,other_report,other_envelope,*,budget=MAX_TASKS):
    require(type(budget) is int and 0<=budget<=MAX_TASKS,"Invalid follow-up budget")
    body,_=validate(envelope,report)
    peer,_=validate(other_envelope,other_report)
    require(body["schema"]==peer["schema"]==R3_SCHEMA and report["repo"]==other_report["repo"]
            and report["commit"]!=other_report["commit"],"Distinct admitted revisions in same repository required")
    rows=[]
    for row in body["cases"]:
        ev=row.get("dependency_intelligence")
        if not ev or ev["status"]=="restricted" or row["semantic_status"]=="restricted":
            continue
        if ev["status"]!="verified_assessment":
            gaps=["review_dependency_evidence_availability"]
        else:
            gaps=sorted({GAPS[r] for r in ev["reason_counts"] if r in GAPS})
            if ev["aggregate"]=="conflict":
                gaps.append("review_conflicting_source_evidence")
            if ev["selection"]["source_status_counts"].get("unknown",0) if "selection" in ev else ev["aggregate"]=="unknown":
                gaps.append("preserve_unresolved_source_evidence")
        rows.append({"case":row["id"],"tool":TOOL,"human_followups":sorted(set(gaps)),
                     "prior_aggregate":ev.get("aggregate","not_assessed"),
                     "evidence_sha256":ev.get("assessment_sha256")})
    # Conflict and unresolved aggregate first, then stable case identity.
    rows.sort(key=lambda x:({"conflict":0,"unknown":1,"not_assessed":2}.get(x["prior_aggregate"],3),x["case"]))
    return {"schema":SCHEMA,"sender":"A4","recipient":"A3","repository":report["repo"],
            "revision":report["commit"],"comparison_revision":other_report["commit"],
            "receipt_sha256":envelope["sha256"],"comparison_receipt_sha256":other_envelope["sha256"],
            "report_binding":binding(report),"comparison_report_binding":binding(other_report),
            "budget":budget,"eligible_cases":len(rows),"deferred_cases":max(0,len(rows)-budget),
            "tasks":rows[:budget],"review_required":True}


def execute(message,report,envelope,other_report,other_envelope):
    require(message==plan(report,envelope,other_report,other_envelope,budget=message["budget"]),
            "Follow-up task binding differs")
    source=index(report);other=index(other_report)
    results=[]
    for task in message["tasks"]:
        result=compare_observation(task["case"],source,other)
        # Peer receipt restriction is authoritative for this metadata exchange.
        restricted={row["id"] for row in other_envelope["receipt"]["cases"]
                    if row["semantic_status"]=="restricted" or
                    row.get("dependency_intelligence",{}).get("status")=="restricted"}
        if restricted.intersection(result["matching_cases"]):
            result={"status":"identity_or_capture_unresolved","matching_cases":[],
                    "exact_identity_sha256":None,"target_comparison":"not_assessed"}
        results.append({"case":task["case"],"tool":TOOL,"observation":result,
                        "prior_aggregate":task["prior_aggregate"],
                        "human_followups":task["human_followups"],
                        "applicability":"not_assessed","review_required":True})
    body={"schema":SCHEMA,"sender":"A3","recipient":"A4","task_sha256":digest(message),
          "results":results,"tool_executions":len(results),"model_requests":0,
          "automatic_decisions":0,"external_writes":0,"review_required":True}
    return {"sha256":digest(body),"response":body}


def verify(message,response,report,envelope,other_report,other_envelope):
    # Independent deterministic replay; the response hash alone is insufficient.
    require(response==execute(message,report,envelope,other_report,other_envelope),
            "Follow-up response verification differs")
    rows=response["response"]["results"]
    return {"status":"verified_followup","tool_executions":len(rows),
            "observation_counts":dict(Counter(r["observation"]["status"] for r in rows)),
            "human_followup_counts":dict(Counter(g for r in rows for g in r["human_followups"])),
            "task_sha256":digest(message),"response_sha256":response["sha256"],
            "deferred_cases":message["deferred_cases"],"automatic_decisions":0,
            "review_required":True,"production_approved":False}
