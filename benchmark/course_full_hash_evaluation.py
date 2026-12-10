"""Fresh bounded local discovery across all 236 public OWASP hash cases.

Archived SAST predictions are the comparator, not fresh scanner executions.
No target execution, inference, or automatic security decisions.
"""
import argparse
import csv
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
from collections import Counter

from app.fresh_config import resolve_revision
from app.source_evidence import GitEvidence
from app.trusted_pr import worker_environment
from app.sqli_benchmark import PIN,LABEL_BLOB
from benchmark.course_benchmark_evaluation import score,require
from benchmark.replay_investigations import ROOT,SOURCE

RECORD="e99fa843179ec54859f3b9397170bbadb3833fd8"
ARCHIVE="docs/research/config-snapshot/"
ARTIFACTS={"semgrep":("cc8501b64a39a85f6f30edc90f0565c0ba44ec32","weak-java-digest"),
           "pmd":("8f3ebdb91a92ca87a755407e73e52bfc44135277","WeakDigestLiteral")}
RESOURCE_ROOT="src/main/resources"
RESOURCES=[RESOURCE_ROOT+"/benchmark.properties"]
BATCH=24

def oracle(raw):
    selected={}
    seen=set()
    for row in csv.reader(raw.decode("utf-8").splitlines()):
        if not row or row[0].startswith("#"):
            continue
        require(len(row)==4 and re.fullmatch(r"BenchmarkTest\d{5}",row[0]) and row[0] not in seen,
                "Invalid pinned oracle")
        seen.add(row[0])
        if row[1]=="hash":
            require(row[2] in ("true","false") and row[3]=="328","Invalid hash label")
            selected[row[0]]=row[2]=="true"
    require(len(selected)==236 and sum(selected.values())==129,"Unexpected hash population")
    return selected

def archived_hits(archive,names):
    result={}
    for tool,(blob,rule) in ARTIFACTS.items():
        path=ARCHIVE+"head-"+tool+".sarif.gz"
        require(archive._git("rev-parse",RECORD+":"+path).decode().strip()==blob,
                "Archive identity differs")
        raw=archive._git("cat-file","blob",blob)
        require(len(raw)<=1024*1024,"Compressed artifact exceeds budget")
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
            decoded=stream.read(32*1024*1024+1)
        require(len(decoded)<=32*1024*1024,"SARIF exceeds budget")
        doc=json.loads(decoded)
        require(doc["version"]=="2.1.0" and doc["runs"],"Invalid archived SARIF")
        found=set()
        for run in doc["runs"]:
            for finding in run["results"]:
                if finding["ruleId"].rsplit(".",1)[-1]!=rule:
                    continue
                for loc in finding["locations"]:
                    uri=loc["physicalLocation"]["artifactLocation"]["uri"]
                    if "/org/owasp/benchmark/testcode/" in uri:
                        name=Path(uri).stem
                        if name in names:
                            found.add(name)
        result[tool]=found
    return result

def collect(paths,result):
    require(result["discovery"]["discovered"] is True,"Discovery failed")
    require(result["analyzer_status"] in ("completed","not_needed"),"Configuration analysis incomplete")
    require({r["path"] for r in result["discovery"]["scope"]}==set(paths),"Discovery scope differs")
    weak=set(); unresolved=set(); bound=set(); records=[]
    for r in result["discovery"]["candidates"]:
        require(r["path"] in paths and r["status"] in ("weak_literal","unresolved"),"Invalid candidate")
        if r["status"]=="weak_literal" and r["evidence_status"]=="git_bound" and r["citation_id"]:
            weak.add(Path(r["path"]).stem)
    for r in result["investigations"]:
        require(r["path"] in paths,"Investigation outside scope")
        name=Path(r["path"]).stem
        rec={"file":name,"line":r["line"],"status":r["status"],"reason":r["reason"]}
        if r["status"]=="configuration_claims_supported":
            require(r["resource_claim"]["status"]==r["flow_claim"]["status"]=="supported"
                    and r["discovery_citation_id"] and r["resource_claim"]["citation_ids"]
                    and r["flow_claim"]["citation_ids"],"Missing verified evidence")
            classification=r["resource_claim"]["resource_classification"]
            require(classification==r["binding"]["analyzer_classification"]
                    and classification in ("weak_digest_candidate","outside_weak_list"),"Invalid classification")
            rec["classification"]=classification
            rec["citation_ids"]=sorted(set(r["resource_claim"]["citation_ids"]+r["flow_claim"]["citation_ids"]))
            if classification=="weak_digest_candidate":
                bound.add(name)
        else:
            unresolved.add(name)
        records.append(rec)
    for r in result["discovery"]["candidates"]:
        if r["evidence_status"]!="git_bound" or not r["citation_id"]:
            unresolved.add(Path(r["path"]).stem)
    return weak,bound,unresolved,records

def score_arms(labels,arms):
    return {k:score(labels,set(v)&set(labels)) for k,v in arms.items()}

def replay(checkout):
    source=GitEvidence(checkout,PIN)
    archive=GitEvidence(ROOT,RECORD)
    require(source._git("rev-parse",PIN+":expectedresults-1.2.csv").decode().strip()==LABEL_BLOB,
            "Unexpected oracle object")
    raw=source._git("cat-file","blob",LABEL_BLOB)
    # Only cohort membership is passed to the source analyzers.
    names=sorted(oracle(raw))
    original={Path(x).stem for x in (ROOT/"benchmark/planner/development-files.txt").read_text().splitlines()}
    require(len(original)==24 and original<=set(names),"Unexpected original cohort")
    archived=archived_hits(archive,set(names))
    baseline=archived["semgrep"]|archived["pmd"]
    literal=set();config=set();unresolved=set();records=[];batches=[]
    for start in range(0,len(names),BATCH):
        paths=[SOURCE+n+".java" for n in names[start:start+BATCH]]
        result=resolve_revision(checkout,PIN,paths,RESOURCE_ROOT,RESOURCES)
        w,c,u,rows=collect(paths,result)
        literal.update(w);config.update(c);unresolved.update(u);records.extend(rows)
        batch={"files":len(paths),"scope_sha256":result["discovery"]["scope_sha256"],
               "discovery_counts":result["discovery"]["counts"],"analyzer_status":result["analyzer_status"],
               "fresh_configuration_runs":result["fresh_analyzer_runs"],"bound_weak_files":len(c),
               "unresolved_files":len(u)}
        batches.append(batch)
        print("CHECK batch "+str(len(batches))+" / "+str((len(names)+BATCH-1)//BATCH)+": "+json.dumps(batch),flush=True)
    labels=oracle(raw)
    arms={"archived_semgrep":archived["semgrep"],"archived_pmd":archived["pmd"],
          "archived_union":baseline,"fresh_literal":literal,"fresh_configuration":config,
          "fresh_local_hybrid":literal|config,"archived_union_plus_fresh_configuration":baseline|config}
    full=score_arms(labels,arms)
    expected=json.loads((ROOT/ARCHIVE/"metrics.json").read_text())["all_hash_cases"]["scanner_union"]
    require(all(full["archived_union"][k]==expected[k] for k in ("tp","fp","fn","tn","precision","recall","f1")),
            "Archived comparator differs")
    outside={n:v for n,v in labels.items() if n not in original}
    return {"schema":"appsec.course-full-hash-evaluation.v1","status":"completed_fresh_local_evaluation",
            "source_commit":PIN,"archived_scanner_commit":RECORD,
            "label_sha256":hashlib.sha256(raw).hexdigest(),"files":len(labels),
            "outside_original_24":len(outside),"batches":batches,
            "full_cohort_scores":full,"outside_original_scores":score_arms(outside,arms),
            "fresh_recovered_baseline_misses":sorted(n for n in config-baseline if labels[n]),
            "fresh_additional_false_positives":sorted(n for n in config-baseline if not labels[n]),
            "unresolved_files":sorted(unresolved),
            "configuration_records":records,"configuration_status_counts":dict(Counter(
                r.get("classification",r["status"]) for r in records)),
            "fresh_sast_scans":0,"fresh_discovery_batches":len(batches),
            "fresh_configuration_runs":sum(b["fresh_configuration_runs"] for b in batches),
            "model_requests":0,"target_executions":0,"automatic_decisions":0,"review_required":True,
            "limitations":["public_development_population_not_independent_holdout",
                           "archived_scanner_comparator_not_fresh_scanner_runs",
                           "file_level_candidate_scoring_unknowns_count_as_unflagged",
                           "parse_only_no_runtime_classpath_or_security_purpose_proof",
                           "no_automatic_compliance_verdict"]}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("checkout",type=Path)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    os.umask(0o077)
    require(not a.output.exists(),"Output already exists")
    with worker_environment():
        result=replay(a.checkout)
    with a.output.open("x",encoding="utf-8") as f:
        json.dump(result,f,indent=2)
    print(json.dumps({k:v for k,v in result.items() if k not in ("batches","configuration_records")},indent=2))
    return 0

if __name__=="__main__":
    raise SystemExit(main())
