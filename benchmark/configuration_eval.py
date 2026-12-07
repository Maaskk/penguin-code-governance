"""Score file-level predictions independently of the analyzer. Never import this from a worker."""
import argparse
import csv
import gzip
import json
from pathlib import Path


def scores(truth, predicted):
    tp = sum(label and name in predicted for name,label in truth.items())
    tn = sum(not label and name not in predicted for name,label in truth.items())
    fp = sum(not label and name in predicted for name,label in truth.items())
    fn = sum(label and name not in predicted for name,label in truth.items())
    return dict(n=len(truth),tp=tp,tn=tn,fp=fp,fn=fn,
                precision=tp/(tp+fp) if tp+fp else None,recall=tp/(tp+fn) if tp+fn else None,
                f1=2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None)


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument("snapshot",type=Path)
    cli.add_argument("evidence",type=Path)
    args = cli.parse_args()
    with (args.snapshot/"expectedresults-1.2.csv").open() as rows:
        labels={name:real.strip()=="true" for name,category,real,*_ in csv.reader(rows) if category=="hash"}
    selected=json.loads(Path(__file__).with_name("results").joinpath("evaluation.json").read_text())["labels"]
    predictions = {}
    for tool,rule in (("semgrep","weak-java-digest"),("pmd","WeakDigestLiteral")):
        with gzip.open(args.evidence/f"head-{tool}.sarif.gz","rt") as raw:
            runs=json.load(raw)["runs"]
        names=set()
        for run in runs:
            for result in run["results"]:
                if result["ruleId"].rsplit(".",1)[-1]!=rule: continue
                for location in result.get("locations",[]):
                    file=location["physicalLocation"]["artifactLocation"]["uri"]
                    if "/org/owasp/benchmark/testcode/" in file: names.add(Path(file).stem)
        predictions[tool]=names
    predictions["scanner_union"]=predictions["semgrep"]|predictions["pmd"]
    rows=[line.split("\t") for line in (args.evidence/"bindings.tsv").read_text().splitlines()]
    predictions["config_resolver"]={Path(r[0]).stem for r in rows if r[-1]=="weak_digest_candidate"}
    predictions["union_with_configuration"]=predictions["scanner_union"]|predictions["config_resolver"]
    summary={}
    for cohort,truth in (("original_24",selected),("all_hash_cases",labels)):
        summary[cohort]={method:scores(truth,pred) for method,pred in predictions.items()}
    summary["full_snapshot_remaining_errors"]={
        "false_negative":[k for k,v in labels.items() if v and k not in predictions["union_with_configuration"]],
        "false_positive":[k for k,v in labels.items() if not v and k in predictions["union_with_configuration"]]}
    print(json.dumps(summary,indent=2))


if __name__=="__main__":
    main()
