"""Evaluate the existing configuration-flow evidence on the frozen hash cohort.

This is a retrospective development-cohort experiment, not a held-out
vulnerability classifier. Run parse-only trusted verifiers, never target code.
"""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import tempfile

from app.config_investigation import ConfigScope, investigate_binding, ConfigBindingError
from app.config_claims import verify_config_claim
from app.java_flow_claims import compiled_verifier, verify_java_flow
from app.source_evidence import GitEvidence
from app.trusted_pr import worker_environment
from app.sqli_benchmark import PIN, LABEL_BLOB
from benchmark.course_benchmark_evaluation import evaluate, labels_for, score, require
from benchmark.sast_feedback_baseline import load_report
from benchmark.replay_investigations import ROOT, SOURCE

RECORD="e99fa843179ec54859f3b9397170bbadb3833fd8"
BINDINGS="docs/research/config-snapshot/bindings.tsv"
BLOB="e7ae06b5c6c635d1827c6ce12c12ab6cabeac225"
RESOURCE="src/main/resources/benchmark.properties"

def select(raw, cohort):
    """Select by frozen source identity alone, without access to labels."""
    require(len(cohort)==24 and len(set(cohort))==24,"Expected frozen cohort")
    scope={SOURCE+n+".java" for n in cohort}
    require(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==BLOB,
            "Unexpected configuration artifact")
    rows=[]
    for i,line in enumerate(raw.decode("utf-8").splitlines()):
        fields=line.split("\t")
        require(len(fields)==8,"Invalid binding artifact")
        if fields[0] in scope:
            rows.append((i,fields[0]))
    require(len(rows)==10 and len({p for _,p in rows})==10,"Unexpected configuration subset")
    return rows

def predictions(cohort, records):
    """Only independently supported weak candidates enter the hybrid queue."""
    allowed=set(cohort)
    seen=set()
    weak=set()
    for row in records:
        name=row["file"]
        require(name in allowed and name not in seen,"Unexpected or duplicate record")
        seen.add(name)
        require(row["resource_status"] in ("supported","contradicted","insufficient_evidence")
                and row["flow_status"] in ("supported","contradicted","insufficient_evidence"),
                "Invalid verification status")
        if row["resource_status"]==row["flow_status"]=="supported":
            require(row["classification"] in ("weak_digest_candidate","outside_weak_list")
                    and bool(row["citation_ids"]),"Missing verified classification or citation")
            if row["classification"]=="weak_digest_candidate":
                weak.add(name)
    return weak

def summarize(labels, baseline, records):
    weak=predictions(labels,records)
    original=set(baseline)
    require(original<=set(labels),"Baseline outside cohort")
    combined=original|weak
    return {"baseline":score(labels,original),"configuration_candidates":score(labels,weak),
            "hybrid":score(labels,combined),
            "additional_flagged_files":sorted(weak-original),
            "recovered_baseline_misses":sorted(n for n in weak-original if labels[n]),
            "additional_false_positive_files":sorted(n for n in weak-original if not labels[n]),
            "configuration_status_counts":dict(Counter(
                "supported_"+r["classification"] if r["resource_status"]==r["flow_status"]=="supported"
                else "unresolved_or_contradicted" for r in records)),
            "files_without_archived_configuration_binding":len(labels)-len(records)}

def replay(checkout):
    cohort=[Path(x).stem for x in (ROOT/"benchmark/planner/development-files.txt").read_text().splitlines()]
    src=GitEvidence(checkout,PIN)
    archive=GitEvidence(ROOT,RECORD)
    require(archive._git("rev-parse",RECORD+":"+BINDINGS).decode().strip()==BLOB,
            "Unexpected archived binding identity")
    raw=archive._git("cat-file","blob",BLOB)
    selected=select(raw,cohort)
    scope=ConfigScope(PIN,hashlib.sha256(raw).hexdigest(),
                      frozenset(SOURCE+n+".java" for n in cohort),{RESOURCE:(1,7)})
    records=[]
    with tempfile.TemporaryDirectory() as t, compiled_verifier() as command:
        artifact=Path(t)/"bindings.tsv"
        artifact.write_bytes(raw)
        for index,path in selected:
            record={"file":Path(path).stem,"binding_row":index,
                    "resource_status":"insufficient_evidence","flow_status":"insufficient_evidence",
                    "classification":"unresolved","citation_ids":[]}
            try:
                inv=investigate_binding(checkout,scope,artifact,index)
            except ConfigBindingError:
                record["reason"]="binding_rejected"
            else:
                resource=verify_config_claim(checkout,inv)
                flow=verify_java_flow(checkout,inv,"src/main/resources",command)
                record.update(resource_status=resource["status"],flow_status=flow["status"],
                              classification=resource.get("resource_classification","unresolved"),
                              citation_ids=sorted(set(resource["citation_ids"]+flow["citation_ids"])),
                              resource_reason=resource["reason"],flow_reason=flow["reason"])
            records.append(record)
    # Freeze all candidate predictions before reading the ground-truth CSV.
    weak=predictions(cohort,records)
    report=load_report()
    original={Path(row["file"]).stem for row in report["findings"]}
    require(original<=set(cohort),"Unexpected baseline predictions")
    require(src._git("rev-parse",PIN+":expectedresults-1.2.csv").decode().strip()==LABEL_BLOB,
            "Unexpected oracle object")
    labels_raw=src._git("cat-file","blob",LABEL_BLOB)
    labels=labels_for(labels_raw,cohort)
    baseline=evaluate(labels_raw,cohort,report,json.loads((ROOT/"benchmark/results/evaluation.json").read_text()))
    summary=summarize(labels,original,records)
    require(summary["baseline"]==baseline["scores"]["union"],"Baseline score changed")
    return {"schema":"appsec.course-hash-recovery.v1","status":"completed_retrospective_evaluation",
            "source_commit":PIN,"binding_commit":RECORD,"binding_blob":BLOB,
            "label_sha256":baseline["label_sha256"],"cohort_size":len(cohort),
            "binding_cases":len(records),"verified_weak_candidates":sorted(weak),
            "summary":summary,"records":records,"new_sast_scans":0,"model_requests":0,
            "target_executions":0,"automatic_decisions":0,"review_required":True,
            "limitations":["same_development_cohort_not_independent_holdout",
                           "archived_configuration_candidates_not_fresh_discovery",
                           "parse_only_local_flow_no_runtime_resolution",
                           "benchmark_file_level_proxy_not_confirmed_vulnerability",
                           "no_asvs_compliance_verdict"]}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("checkout",type=Path)
    p.add_argument("--output",type=Path)
    a=p.parse_args()
    os.umask(0o077)
    with worker_environment():
        result=replay(a.checkout)
    if a.output:
        with a.output.open("x",encoding="utf-8") as f:
            json.dump(result,f,indent=2)
    print(json.dumps(result,indent=2))
    return 0

if __name__=="__main__":
    raise SystemExit(main())
