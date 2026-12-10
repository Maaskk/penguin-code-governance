"""Reproduce original Semgrep/PMD conflict cohort and SAST feedback baseline."""
import argparse
import json
import os
from pathlib import Path
import tempfile
from benchmark.replay_investigations import ROOT,PIN,SOURCE,ARTIFACTS
from app.review import read_scan
from app.source_evidence import GitEvidence
from app.sast_feedback_baseline import run,markdown,require
from app.trusted_pr import worker_environment
from app.workspace_recovery import private_dir
from benchmark.product_cycle import persist

def load_report():
    paths={name:SOURCE+name for name in (ROOT/"benchmark/planner/development-files.txt").read_text().splitlines()}
    rows=[]
    for tool,(sha,rule) in ARTIFACTS.items():
        artifact=ROOT/"docs/research/r0"/("head-"+tool+".sarif")
        observations,receipt=read_scan(artifact)
        require(receipt["sha256"]==sha and not receipt["issues"],"Archived scanner evidence changed")
        for row in observations:
            if row["rule"].rsplit(".",1)[-1]==rule:
                require(row["file"] in paths,"Unexpected archived source path")
                rows.append(dict(row,tool=tool,file=paths[row["file"]],state="Snapshot"))
    require(len(rows)==16,"Expected original 16-observation cohort")
    report={"repo":"OWASP-Benchmark/BenchmarkJava","commit":PIN,
            "tools":{t:"complete" for t in ARTIFACTS},"findings":rows}
    return report

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("checkout",type=Path)
    a=p.parse_args()
    os.umask(0o077)
    folder=Path(tempfile.mkdtemp(prefix="sast-feedback-baseline-",dir=private_dir(Path.home()/".penguin-experiments")))
    print("Evidence: "+str(folder),flush=True)
    with worker_environment():
        report=load_report()
        result=run(report,GitEvidence(a.checkout,PIN))
        require(result["cases"]==result["severity_disagreements"]==8,"Original conflict cohort differs")
        persist(folder,"receipt",result)
        for row in result["rows"]:
            with (folder/(row["case"]+".md")).open("x") as f:
                f.write(markdown(row,PIN))
        print(json.dumps({k:v for k,v in result.items() if k!="rows"},indent=2))
    return 0

if __name__=="__main__":
    raise SystemExit(main())
