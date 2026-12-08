"""Prospective public SQL review evaluation; policy frozen before new results."""
import csv
import hashlib
from pathlib import Path
from .sqli_benchmark import select_cohort
from .sqli_disjoint import select_disjoint
from .sql_review_ranking import compare,build_features,require

SEED="appsec-sql-review-confirmation-v1"
BUDGETS=(25,50)
FROZEN_REVISION="d994075fd3119fa21072dc0a7b66e5cf713b1662"
FROZEN_BLOBS={
    "app/collection_evidence.py":"dd0507e968b36461d0e7c51d9a2d864dd4b9e2c0",
    "app/java/CollectionEvidence.java":"7f702d605c97352d5f2aedb8f118decaac73822b",
    "app/java/SqlEvidence.java":"67b1db17959ad808206b2ff630e098a5c9d891fc",
    "app/java/SqlReadFlow.java":"507a8419a490d9386fd14b0e1f57b846b6f8a77a",
    "app/sql_evidence.py":"a35b089426235490112db05e4d30e37ec6702f1e",
    "app/sql_read_flow.py":"cad1291b84e58e9688b15e1c6349c0a673cee66d",
    "app/sql_review_ranking.py":"bb0b563aa5b364f84a3e781b527ca9c8c7b18728",
}


def frozen_policy(root):
    hashes={}
    for path,expected in FROZEN_BLOBS.items():
        f=Path(root)/path
        require(f.is_file() and not f.is_symlink())
        raw=f.read_bytes()
        blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
        require(blob==expected)
        hashes[path]=hashlib.sha256(raw).hexdigest()
    return {"revision":FROZEN_REVISION,"sha256":hashes}


def select_confirmation(raw):
    excluded=set(select_cohort(raw))|set(select_disjoint(raw))
    require(len(excluded)==140)
    groups={True:[],False:[]}
    for row in csv.reader(raw.decode("utf-8").splitlines()):
        if not row or row[0].startswith("#") or row[1]!="sqli":
            continue
        name=row[0]+".java"
        if name not in excluded:
            groups[row[2]=="true"].append(name)
    result={}
    for label,names in groups.items():
        require(len(set(names))==len(names) and len(names)>=50)
        ordered=sorted(names,key=lambda n:(hashlib.sha256((SEED+":"+n).encode()).hexdigest(),n))
        result.update({n:label for n in ordered[:50]})
    require(len(result)==100 and sum(result.values())==50 and not set(result)&excluded)
    return dict(sorted(result.items()))


def evaluate(doc,manifest,links,inventory,labels):
    require(len(labels)==100 and sum(labels.values())==50)
    result=compare(build_features(doc,manifest,links,inventory),labels,BUDGETS)
    result["schema"]="appsec.sql-review-confirmation.v1"
    result["cohort_seed"]=SEED
    result["excluded_previous_cases"]=140
    result["limitations"]=["policy_frozen_before_this_cohort_execution",
        "public_benchmark_not_secret_holdout","file_labels_not_sink_truth",
        "review_selection_not_classification","no_model_superiority_claim",
        "no_findings_closed_or_confirmed"]
    return result
