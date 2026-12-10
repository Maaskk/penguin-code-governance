"""Read-only re-evaluation of the frozen OWASP digest development cohort.

No new scans, model requests, or target execution. CodeQL XSS is outside
the designated hash oracle and receives no invented classification.
"""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import re

from app.sqli_benchmark import PIN,LABEL_BLOB
from app.source_evidence import GitEvidence
from app.trusted_pr import worker_environment
from benchmark.sast_feedback_baseline import load_report
from benchmark.replay_investigations import ROOT,SOURCE

def require(ok,message):
    if not ok:
        raise ValueError(message)

def labels_for(raw,cohort):
    require(len(cohort)==24 and len(set(cohort))==24,"Expected frozen 24-case cohort")
    labels={}
    seen=set()
    for row in csv.reader(raw.decode("utf-8").splitlines()):
        if not row or row[0].startswith("#"):
            continue
        require(len(row)==4 and re.fullmatch(r"BenchmarkTest\d{5}",row[0]) and row[0] not in seen,
                "Invalid benchmark label row")
        seen.add(row[0])
        if row[0] in cohort:
            require(row[1]=="hash" and row[2] in ("true","false") and row[3]=="328",
                    "Unexpected designated benchmark category")
            labels[row[0]]=row[2]=="true"
    require(set(labels)==set(cohort) and sum(labels.values())==12,"Expected balanced frozen labels")
    return labels

def score(labels,predicted):
    require(set(predicted)<=set(labels),"Prediction outside cohort")
    tp=sum(labels[n] for n in predicted)
    fp=len(predicted)-tp
    fn=sum(labels.values())-tp
    tn=len(labels)-tp-fp-fn
    return {"tp":tp,"fp":fp,"fn":fn,"tn":tn,
            "precision":tp/(tp+fp) if tp+fp else None,
            "recall":tp/(tp+fn) if tp+fn else None,
            "f1":2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None,
            "accuracy":(tp+tn)/len(labels)}

def evaluate(raw,cohort,report,archived):
    labels=labels_for(raw,cohort)
    require(labels==archived["labels"],"Archived labels differ from pinned oracle")
    require(report["commit"]==PIN and report["tools"]=={"semgrep":"complete","pmd":"complete"},
            "Expected archived digest artifacts")
    hits={"semgrep":set(),"pmd":set()}
    counts=dict.fromkeys(hits,0)
    for row in report["findings"]:
        tool=row["tool"]; path=row["file"]
        require(tool in hits and path.startswith(SOURCE) and path.endswith(".java"),"Unexpected scanner evidence")
        name=path[len(SOURCE):-5]
        require(name in labels,"Observation outside frozen cohort")
        hits[tool].add(name);counts[tool]+=1
    predictions={**hits,"union":hits["semgrep"]|hits["pmd"]}
    scores={tool:score(labels,pred) for tool,pred in predictions.items()}
    for tool,s in scores.items():
        require(all(s[k]==v for k,v in archived["metrics"][tool].items()),"Archived score differs")
    require(sum(counts.values())==archived["alerts"],"Archived observation count differs")
    return {"schema":"appsec.course-benchmark-evaluation.v1","status":"verified_archived_development_evaluation",
            "source_commit":PIN,"label_blob":LABEL_BLOB,"label_sha256":hashlib.sha256(raw).hexdigest(),
            "cohort_size":len(labels),"positive":sum(labels.values()),"negative":len(labels)-sum(labels.values()),
            "category":"hash","cwe":328,"scores":scores,
            "raw_observations_by_tool":counts,
            "flagged_files_by_tool":{k:sorted(v) for k,v in hits.items()},
            "same_file_predictions":hits["semgrep"]==hits["pmd"],
            "missed_positive_files":sorted(n for n,v in labels.items() if v and n not in predictions["union"]),
            "codeql_xss_evaluation":"not_scored_no_category_matched_oracle",
            "fresh_scanner_runs":0,"model_requests":0,"review_required":True,
            "limitations":["development_cohort_not_independent_holdout","file_level_not_location_level",
                           "custom_digest_rules_not_full_scanner_accuracy",
                           "benchmark_category_does_not_label_other_vulnerability_types",
                           "archived_scan_scope_not_freshly_reexecuted"]}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("checkout",type=Path)
    p.add_argument("--output",type=Path)
    a=p.parse_args()
    with worker_environment():
        source=GitEvidence(a.checkout,PIN)
        require(source._git("rev-parse",PIN+":expectedresults-1.2.csv").decode().strip()==LABEL_BLOB,
                "Unexpected label object")
        raw=source._git("cat-file","blob",LABEL_BLOB)
        cohort=[Path(x).stem for x in (ROOT/"benchmark/planner/development-files.txt").read_text().splitlines()]
        for name in cohort:
            source.lookup(SOURCE+name+".java",1,1)
        archived=json.loads((ROOT/"benchmark/results/evaluation.json").read_text())
        result=evaluate(raw,cohort,load_report(),archived)
    if a.output:
        with a.output.open("x",encoding="utf-8") as f:
            json.dump(result,f,indent=2)
    print(json.dumps(result,indent=2))

if __name__=="__main__":
    main()
