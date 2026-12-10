"""Offline re-admission of retained Checkov SARIF, no scanner execution."""
import argparse
from collections import defaultdict
import json
import os
from pathlib import Path

from .rc_ecosystem_retry import load_core, read, require
from app.ecosystem import parse_companion,compare_sides,relevant,verify
from app.product_runtime import hashfile
from app.workspace_recovery import private_dir
from app.agents import audit

EXPECTED_CORE="639f785505fcff3c0c40de414dd7af1a75e3e7944537240a8c566b932de9e914"
EXPECTED_HEAD="56bf13f7a950f3ab2f3c8aa9b9a27da93163ba1c8c0050ef67bc53ebbf0c9886"
EXPECTED_NATIVE="18ad73046c7a83560f506594c2b25002b5d91ba8f24eb5fdd83d151d928e0928"

def groups(rows):
    # Preserve each source observation; group only shared alias identities
    # within exactly the same source/package/version.
    result=[]
    for row in rows:
        scope=tuple(row[k] for k in ("source","ecosystem","name","version"))
        ids={row["id"],*row["aliases"]}
        refs={row["source_ref"]}
        matched=[g for g in result if g[0]==scope and g[1]&ids]
        for g in matched:
            ids.update(g[1]);refs.update(g[2]);result.remove(g)
        result.append((scope,ids,refs))
    return [{"source":s[0],"ecosystem":s[1],"name":s[2],"version":s[3],
             "aliases":sorted(ids),"source_refs":sorted(refs)} for s,ids,refs in result]

def run(previous,retry,output):
    old,trace,item,report=load_core(previous)
    require(hashfile(previous/"receipt.json")==EXPECTED_CORE,"Unexpected core receipt")
    retry=private_dir(retry)
    saved=read(retry/"receipt.json")
    require(saved["schema"]=="appsec.rc-ecosystem-retry.v1"
            and saved["original_receipt_sha256"]==EXPECTED_CORE
            and saved["original_job"]==old["job"] and saved["original_commit"]==item["head"]
            and saved["status"]=="companion_retry_incomplete"
            and all(saved["checks"][k] for k in ("zizmor","osv","conftest","historical_syft","historical_otel"))
            and saved["artifact_sha256"]["head-checkov.sarif"]==EXPECTED_HEAD
            and saved["artifact_sha256"]["head-checkov.native.json"]==EXPECTED_NATIVE,
            "Unexpected retry receipt")
    folder=retry/"ecosystem"
    verify(folder,{"artifacts":saved["artifact_sha256"]})
    sides={}
    for side in ("base","head"):
        manifest={p:v for p,v in trace["collect"]["operational_receipts"][side]["selected"].items()
                  if relevant("checkov",p)}
        dest=folder/(side+"-checkov.sarif")
        code=int(dest.with_suffix(".exitcode").read_text().strip())
        require(code==0,"Checkov execution unsuccessful")
        sides[side]=parse_companion("checkov",dest,manifest,code,native=dest.with_suffix(".native.json"))
    rows,cov=compare_sides("checkov",sides["base"],sides["head"])
    require(not any(v["issues"] for v in cov.values()) and len(rows)==2 and
            all(x["state"]=="New" for x in rows),"Checkov source mapping remains incomplete")
    report["findings"].extend(rows)
    report["tools"]["checkov"]="complete"
    report["coverage"]["checkov"]=cov
    reviewed=audit(report)
    advisory_groups=groups(saved["new_tools"]["osv"]["observations"])
    output.mkdir(mode=0o700)
    receipt={"schema":"appsec.rc-companion-replay.v1","status":"verified_retained_companion_evidence",
             "source_commit":item["head"],"original_core_receipt_sha256":EXPECTED_CORE,
             "retry_receipt_sha256":hashfile(retry/"receipt.json"),"checkov_coverage":cov,
             "checkov_observations":[{k:x[k] for k in ("rule","file","line","state","source_ref")} for x in rows],
             "osv_raw_observations":len(saved["new_tools"]["osv"]["observations"]),
             "osv_alias_groups":len(advisory_groups),"advisory_groups":advisory_groups,
             "historical_checks":saved["checks"],"new_scans":0,"model_requests":0,
             "automatic_decisions":0,"production_approved":False,
             "limitations":["retained_artifacts_reparsed_not_fresh_execution",
                            "original_policy_denied_on_previous_input_not_new_policy_run",
                            "review_groups_not_confirmed_vulnerabilities"]}
    (output/"receipt.json").write_text(json.dumps(receipt,indent=2))
    return receipt

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--previous",type=Path,required=True)
    p.add_argument("--retry",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    os.umask(0o077)
    print(json.dumps(run(a.previous.absolute(),a.retry.absolute(),a.output.absolute()),indent=2))
if __name__=="__main__":
    main()
