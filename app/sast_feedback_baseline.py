"""Course-aligned SAST evidence feedback baseline, public archived cohort only.

Reconstruct both scanner observations and an immutable source check before
writing a conditional ASVS report. Deterministic baseline, not LLM Reflection
and not an independent accuracy benchmark. No target execution or publication.
"""
from collections import Counter
from .agents import audit, HASH_REQUIREMENT
from .product_runtime import source_anchor
from .product_investigation import inspect_case
from .product_receipt import digest

def require(ok,message):
    if not ok:
        raise ValueError(message)

def initial(review):
    rows=review["evidence"]
    return {"case":review["id"],"priority":review["priority"],
            "disagreement":len({r["severity"] for r in rows})>1,
            "scanner_observations":[{k:r[k] for k in ("tool","rule","severity","source_ref","location_index")} for r in rows],
            "assessment":"scanner_claim_only","review_required":True}

def revise(before,signal):
    """Do not equate syntactic confirmation with risk or purpose."""
    supported=signal["status"]=="syntactic_observation"
    observation=signal["observations"] if supported else []
    require(not supported or bool(signal["citations"]),"Supported observation requires citations")
    return {"case":before["case"],"priority":before["priority"],
            "scanner_disagreement":before["disagreement"],
            "source_evidence_status":signal["status"],"observations":observation,
            "citation_ids":sorted(c["id"] for c in signal["citations"]) if supported else [],
            "asvs_requirement":HASH_REQUIREMENT["id"],"requirement_source":HASH_REQUIREMENT["source"],
            "requirement_source_sha256":HASH_REQUIREMENT["source_sha256"],
            "applicability":"insufficient_evidence","security_purpose":"unresolved",
            "open_question":"Does the digest serve a cryptographic security property?",
            "decision":None,"review_required":True}

def case_for(review):
    return {"id":review["id"],"kind":"scanner_finding","file":review["file"],
            "line":review["line"],"evidence":review["evidence"],"family":review["family"],
            "priority":review["priority"]}

def run(report,source):
    require(report["commit"]==source.commit,"Source revision differs")
    reviewed=audit({k:report[k] for k in ("repo","commit","tools","findings")})
    cases=reviewed["reviews"]
    require(0<len(cases)<=8 and all(c["family"]=="hash-policy" for c in cases),"Bounded digest cohort required")
    output=[]
    for review in sorted(cases,key=lambda c:(c["file"],c["line"],c["id"])):
        require(len(review["evidence"])==2 and {r["tool"] for r in review["evidence"]}=={"semgrep","pmd"},
                "Expected two original scanner observations")
        case=case_for(review)
        before=initial(review)
        anchor=source_anchor(source,case,set())
        signal=inspect_case(source,case,anchor)
        after=revise(before,signal)
        # Re-execute the bounded local verifier and verify exact metadata citations.
        require(inspect_case(source,case,source_anchor(source,case,set()))==signal,"External evidence replay differs")
        for c in signal["citations"]:
            original=source.lookup(c["path"],c["start"],c["end"])
            require(source.verify(original) and all(original[k]==v for k,v in c.items()),"Citation differs")
        output.append({"case":case["id"],"file":case["file"],"line":case["line"],
                       "V1":before,"external_feedback":signal,"V2":after,
                       "feedback_sha256":digest(signal),"replay_verified":True})
    return {"schema":"appsec.sast-feedback-baseline.v1","commit":source.commit,
            "scanner_observations":len(report["findings"]),"cases":len(output),
            "severity_disagreements":sum(x["V1"]["disagreement"] for x in output),
            "source_evidence_counts":dict(Counter(x["V2"]["source_evidence_status"] for x in output)),
            "asvs_unknown":len(output),"automatic_decisions":0,"model_requests":0,
            "production_approved":False,"review_required":True,"rows":output}

def markdown(row,commit):
    before,after=row["V1"],row["V2"]
    lines=["# SAST assessment — "+row["case"],"", "Revision: "+commit,
           "Location: "+row["file"]+":"+str(row["line"]), "", "## Original scanner observations"]
    for item in before["scanner_observations"]:
        lines.append("- "+item["tool"]+" / "+item["rule"]+": "+item["severity"]+" ("+item["source_ref"]+")")
    lines.extend(["","Initial priority: "+before["priority"],
                  "Severity disagreement: "+str(before["disagreement"]),
                  "","## External feedback","Status: "+after["source_evidence_status"],
                  "Observations: "+(", ".join(after["observations"]) or "No supported observation"),
                  "Citation IDs: "+(", ".join(after["citation_ids"]) or "None"),
                  "","## Revised assessment","ASVS: "+after["asvs_requirement"],
                  "Requirement source: "+after["requirement_source"],
                  "Applicability: "+after["applicability"],
                  "Open question: "+after["open_question"],
                  "Original priority preserved; security purpose is unresolved.",
                  "Human review required; no automatic decision."])
    return "\n".join(lines)+"\n"
