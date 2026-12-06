import csv
import json
import shutil
import sys
from pathlib import Path

repo = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(repo / "app"))
from review import load_sarif, write_report

action, raw, output = sys.argv[1:]
work, out = Path(raw), Path(output)
labels = {}
with (work / "expectedresults-1.2.csv").open() as file:
    for name, category, real, *_ in csv.reader(file):
        if category == "hash":
            labels[name] = real.strip() == "true"
# Select the first 12 labeled cases per class, ordered by upstream test ID.
sample = {}
for positive in (True, False):
    names = sorted(n for n,v in labels.items() if v == positive)[:12]
    sample.update({n:positive for n in names})
if action == "select":
    for name in sample:
        shutil.copy(work / "src/main/java/org/owasp/benchmark/testcode" / (name + ".java"), work / "sample")
else:
    report = dict(repo="OWASP-Benchmark/BenchmarkJava", commit="cf1a3e951c25e07dee587d5d6f5474f22f81928c",
                  title="Java benchmark review", findings=[], tools={})
    predictions = {}
    for tool in ("pmd", "semgrep"):
        rows = load_sarif(out / f"head-{tool}.sarif")
        for r in rows: r["file"] = Path(r["file"]).name
        rows = [r for r in rows if r["rule"].endswith(("WeakDigestLiteral", "weak-java-digest"))]
        predictions[tool] = {Path(r["file"]).stem for r in rows}
        report["findings"].extend(dict(**r, tool=tool, state="Snapshot") for r in rows)
        report["tools"][tool] = "complete"
    predictions["union"] = predictions["pmd"] | predictions["semgrep"]
    write_report(report,out)
    predictions["grouped"] = {Path(r["file"]).stem for r in report["reviews"]}
    scores = {}
    for tool, names in predictions.items():
        tp = sum(sample[n] for n in names)
        fp = len(names)-tp
        fn = sum(sample.values())-tp
        scores[tool] = dict(tp=tp,fp=fp,fn=fn,tn=len(sample)-tp-fp-fn,
                            precision=tp/len(names) if names else None,recall=tp/sum(sample.values()))
    (out/"evaluation.json").write_text(json.dumps(dict(labels=sample,metrics=scores,alerts=len(report["findings"]),groups=len(report["reviews"])),indent=2))
