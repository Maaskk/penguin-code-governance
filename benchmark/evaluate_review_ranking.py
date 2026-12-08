"""Revalidate existing 40-case public scan and compare two review queues."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
from collections import Counter

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from app.sqli_benchmark import PIN,LABEL_BLOB,score_baseline,normalized_path
from app.sqli_disjoint import SEED,select_disjoint
from app.sqli_audit import read_bound,POLICY_SHA256
from app.source_evidence import GitEvidence
from app.sql_evidence import inventory
from app.sql_read_flow import trace
from app.sql_review_ranking import build_features,compare,require

ARCHIVED_SCAN="b06de52695b1c692cf33b6323ac22624b8ccdc0f6b06b46d364e06d227656aff"
SOURCE="src/main/java/org/owasp/benchmark/testcode/"

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("checkout",type=Path)
    p.add_argument("folder",type=Path,help="Existing --scan acceptance disjoint-sql directory")
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    require(not a.output.exists())
    source=GitEvidence(a.checkout,PIN)
    require(source._git("rev-parse",PIN+":expectedresults-1.2.csv").decode().strip()==LABEL_BLOB)
    labels=select_disjoint(source._git("cat-file","blob",LABEL_BLOB))
    f=a.folder
    manifest=json.loads(read_bound(f/"manifest.json",1024*1024))
    summary=json.loads(read_bound(f/"summary.json",1024*1024))
    expected=[]
    lengths={}
    for n in sorted(labels):
        c=source.lookup(SOURCE+n,1,1)
        raw=read_bound(f/"source"/n,256*1024,c["sha256"])
        expected.append({"file":n,"sha256":c["sha256"]})
        lengths[n]=len(raw.decode("utf-8").splitlines())
    require(manifest=={"commit":PIN,"seed":SEED,"label_blob":LABEL_BLOB,"policy_sha256":POLICY_SHA256,
                       "excluded_development_files":100,"files":expected})
    require(summary["contract"]==manifest and summary["scanner_status"]=="scored" and
            summary["fresh_scanner_runs"]==1 and summary["exit_code"]==0 and summary["artifact_sha256"]==ARCHIVED_SCAN)
    read_bound(f/"policy.yml",1024*1024,POLICY_SHA256)
    doc=json.loads(read_bound(f/"semgrep.json",32*1024*1024,ARCHIVED_SCAN))
    require(score_baseline(doc,labels)==summary["scores"])
    for r in doc["results"]:
        start,end=r["start"]["line"],r["end"]["line"]
        require(type(start) is int and type(end) is int and 1<=start<=end<=lengths[normalized_path(r["path"])])
    # Fresh parse-only evidence reproduction; no fresh scan or source execution.
    rows=inventory(f/"source",expected)
    links=trace(f/"source",expected)
    archived=json.loads(read_bound(f/"evidence.json",16*1024*1024))
    require(archived=={"inventory":rows,"links":links})
    require(dict(Counter(r["kind"] for r in rows))==summary["inventory_counts"] and len(links)==summary["dependency_witnesses"])
    features=build_features(doc,expected,links,rows)
    result=compare(features,labels)
    result.update(commit=PIN,scanner_artifact_sha256=ARCHIVED_SCAN,
        evidence_sha256=hashlib.sha256(json.dumps(archived,sort_keys=True,separators=(",",":")).encode()).hexdigest(),
        fresh_scanner_runs=0,hosted_requests=0,local_evidence_reproduced=True)
    with a.output.open("x") as out:
        json.dump(result,out,indent=2,allow_nan=False)
        out.write("\n")
    print(json.dumps(result,indent=2))

if __name__=="__main__":
    main()
