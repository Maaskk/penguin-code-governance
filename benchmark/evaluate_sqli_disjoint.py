"""Disjoint SQL benchmark with frozen rules; optional existing Docker image only."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import uuid

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from app.sqli_benchmark import PIN,LABEL_BLOB,score_baseline
from app.sqli_disjoint import SEED,select_disjoint
from app.sqli_audit import POLICY_SHA256,read_bound
from app.source_evidence import GitEvidence
from app.sql_evidence import inventory
from app.sql_read_flow import trace
from app.benchmark_preflight import check_images
from probe_sqli import IMAGE,SOURCE,POLICY

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("checkout",type=Path)
    p.add_argument("output",type=Path)
    p.add_argument("--scan",action="store_true")
    a=p.parse_args()
    source=GitEvidence(a.checkout,PIN)
    if source._git("rev-parse",PIN+":expectedresults-1.2.csv").decode().strip()!=LABEL_BLOB:
        raise ValueError("Unexpected label revision")
    labels=select_disjoint(source._git("cat-file","blob",LABEL_BLOB))
    out=a.output.resolve()
    out.mkdir(mode=0o700,exist_ok=False)
    staged=out/"source"
    staged.mkdir(mode=0o755)
    staged.chmod(0o755)
    manifest=[]
    for name in labels:
        c=source.lookup(SOURCE+name,1,1)
        raw=source._git("cat-file","blob",c["blob"])
        if hashlib.sha256(raw).hexdigest()!=c["sha256"]:
            raise ValueError("Source changed")
        (staged/name).write_bytes(raw)
        (staged/name).chmod(0o444)
        manifest.append({"file":name,"sha256":c["sha256"]})
    policy=read_bound(POLICY,1024*1024,POLICY_SHA256)
    (out/"policy.yml").write_bytes(policy)
    (out/"policy.yml").chmod(0o444)
    contract={"commit":PIN,"seed":SEED,"label_blob":LABEL_BLOB,"policy_sha256":POLICY_SHA256,
              "excluded_development_files":100,"files":manifest}
    (out/"manifest.json").write_text(json.dumps(contract,indent=2))
    # The tools receive no labels.
    rows=inventory(staged,manifest)
    links=trace(staged,manifest)
    result={"schema":"appsec.sqli-disjoint.v1","contract":contract,"files":len(manifest),
            "inventory_counts":dict(Counter(r["kind"] for r in rows)),
            "dependency_witnesses":len(links),"fresh_scanner_runs":0,"model_requests":0,
            "scanner_status":"not_requested","review_required":True,
            "limitations":["disjoint_from_recorded_100_only","public_cases_not_secret_holdout",
                           "dependency_witness_not_vulnerability_classifier"]}
    if a.scan:
        preflight=check_images({"semgrep":IMAGE})
        result["preflight"]=preflight
        result["scanner_status"]="blocked"
        if preflight["status"]=="ready":
            job="penguin-disjoint-"+uuid.uuid4().hex
            cmd=["docker","run","--name",job,"--pull=never","--rm","--network","none",
                 "--cpus=1","--memory=900m","--pids-limit=160","--cap-drop=ALL",
                 "--security-opt=no-new-privileges","-v",f"{staged}:/src:ro",
                 "-v",f"{out/'policy.yml'}:/policy.yml:ro",IMAGE,"semgrep","scan",
                 "--metrics=off","--disable-version-check","--no-git-ignore","--strict",
                 "--config","/policy.yml","--json","/src"]
            result["fresh_scanner_runs"]=1
            with (out/"semgrep.json").open("wb") as f,(out/"semgrep.log").open("wb") as log:
                try:
                    code=subprocess.run(cmd,stdout=f,stderr=log,timeout=240).returncode
                except subprocess.TimeoutExpired:
                    code=124
                    subprocess.run(["docker","rm","-f",job],stdout=log,stderr=log,timeout=20,check=False)
            result["exit_code"]=code
            if code==0:
                try:
                    raw=read_bound(out/"semgrep.json",32*1024*1024)
                    for entry in manifest:
                        read_bound(staged/entry["file"],256*1024,entry["sha256"])
                    read_bound(out/"policy.yml",1024*1024,POLICY_SHA256)
                    result["scores"]=score_baseline(json.loads(raw),labels)
                    result["artifact_sha256"]=hashlib.sha256(raw).hexdigest()
                    result["scanner_status"]="scored"
                except (ValueError,KeyError,TypeError):
                    result["scanner_status"]="invalid_artifact"
            else:
                result["scanner_status"]="failed"
    (out/"summary.json").write_text(json.dumps(result,indent=2))
    (out/"evidence.json").write_text(json.dumps({"inventory":rows,"links":links},indent=2))
    print(json.dumps({k:v for k,v in result.items() if k!="contract"},indent=2))
    return 0 if not a.scan or result["scanner_status"]=="scored" else 2

if __name__=="__main__":
    raise SystemExit(main())
