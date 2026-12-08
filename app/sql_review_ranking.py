"""Exploratory equal-budget review ranking; never a vulnerability verdict."""
import hashlib
from collections import Counter

from .sqli_benchmark import RULES,normalized_path,score_baseline

SEED="appsec-sql-review-order-v1"
POLICIES=("scanner_only","evidence_priority")
BUDGETS=(10,20)


def require(ok):
    if not ok:
        raise ValueError("Invalid review evaluation contract")


def build_features(doc,manifest,links,inventory):
    hashes={r["file"]:r["sha256"] for r in manifest}
    require(len(hashes)==len(manifest) and 1<=len(hashes)<=100)
    # This checks scanner scope and rules without supplying real outcomes.
    score_baseline(doc,dict.fromkeys(hashes,False))
    flags={name:set() for name in hashes}
    for r in doc["results"]:
        flags[normalized_path(r["path"])].add(r["check_id"].rsplit(".",1)[-1])
    sinks=Counter((r["file"],r["line"],r["detail"]) for r in inventory
                  if r["kind"] in ("jdbc_call","framework_call"))
    witnesses={name:set() for name in hashes}
    seen=set()
    for r in links:
        require(set(r)=={"file","read_line","sink_line","method","origin","sha256","status"})
        n=r["file"]
        require(n in hashes and r["sha256"]==hashes[n] and r["status"]=="local_may_dependency")
        require(r["origin"] in ("identifier_origin","literal_origin","unresolved"))
        require(type(r["read_line"]) is int and type(r["sink_line"]) is int and 0<r["read_line"]<=r["sink_line"])
        require(sinks[n,r["sink_line"],r["method"]]==1)
        k=(n,r["read_line"],r["sink_line"],r["method"])
        require(k not in seen)
        seen.add(k)
        witnesses[n].add(r["origin"])
    return {n:{"sink":RULES[0] in flags[n],"taint":RULES[1] in flags[n],
               "identifier_witness":"identifier_origin" in witnesses[n],
               "witness_origins":sorted(witnesses[n])} for n in sorted(hashes)}


def rank(features,policy):
    require(policy in POLICIES)
    def key(n):
        f=features[n]
        require(set(f)=={"sink","taint","identifier_witness","witness_origins"})
        require(all(type(f[k]) is bool for k in ("sink","taint","identifier_witness")))
        score=(0 if f["sink"] and f["taint"] else 1 if f["taint"] else
               2 if f["sink"] else 3)
        tie=hashlib.sha256((SEED+":"+n).encode()).hexdigest()
        # The evidence policy promotes identifier-origin witnesses, never drops a file.
        # Ranking is a review-priority hypothesis, not evidence that the identifier is tainted.
        return ((0 if f["identifier_witness"] else 1),score,tie,n) if policy=="evidence_priority" else (score,tie,n)
    return sorted(features,key=key)


def measure(order,labels,budget):
    require(len(order)==len(set(order)) and set(order)==set(labels))
    require(type(budget) is int and 1<=budget<=len(order))
    require(all(type(v) is bool for v in labels.values()))
    selected=order[:budget]
    positives=sum(labels[n] for n in selected)
    total=sum(labels.values())
    return {"review_budget":budget,"positive_cases_selected":positives,
            "negative_cases_selected":budget-positives,"positives_remaining":total-positives,
            "positive_yield":positives/budget,"positive_coverage":positives/total if total else None}


def compare(features,labels,budgets=BUDGETS):
    orders={p:rank(features,p) for p in POLICIES}
    comparisons=[]
    for budget in budgets:
        a,b=(orders[p][:budget] for p in POLICIES)
        added,removed=set(b)-set(a),set(a)-set(b)
        x=measure(orders[POLICIES[0]],labels,budget)
        y=measure(orders[POLICIES[1]],labels,budget)
        comparisons.append({"budget":budget,"scanner_only":x,"evidence_priority":y,
            "delta_positive_cases":y["positive_cases_selected"]-x["positive_cases_selected"],
            "added_positive":sum(labels[n] for n in added),"added_negative":sum(not labels[n] for n in added),
            "removed_positive":sum(labels[n] for n in removed),"removed_negative":sum(not labels[n] for n in removed),
            "changed_slots":len(added)})
    identifier={n for n,f in features.items() if f["identifier_witness"]}
    unflagged={n for n in identifier if not features[n]["sink"] and not features[n]["taint"]}
    return {"schema":"appsec.sql-review-ranking.v1","files":len(labels),"positive_cases":sum(labels.values()),
            "policies":list(POLICIES),"seed":SEED,"comparisons":comparisons,
            "identifier_witness_files":len(identifier),"unflagged_identifier_witness_files":len(unflagged),
            "unflagged_identifier_positive_cases":sum(labels[n] for n in unflagged),
            "unflagged_identifier_negative_cases":sum(not labels[n] for n in unflagged),
            "review_required":True,"limitations":["exploratory_previously_measured_public_cohort",
              "file_labels_not_sink_truth","review_selection_not_classification",
              "no_model_superiority_claim","no_findings_closed_or_confirmed"]}
