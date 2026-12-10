"""Targeted real companion retry against the original accepted synthetic core.

Read-only historical inputs, new private output; no repeated core scans or
hosted requests. Results from different executions remain separately attributed.
"""
import argparse
import json
import os
from pathlib import Path
import sqlite3
from contextlib import closing
from .product_operational import REPO
from app.audit_repository import verify_pair_artifacts
from app.ecosystem import run as run_ecosystem, validate
from app.product_runtime import hashfile
from app.operational_scan import tree
from app.product_receipt import digest
from app.workspace_recovery import private_dir,private_file

def require(ok,message):
    if not ok:
        raise ValueError(message)

def read(path,limit=8*1024*1024):
    return json.loads(private_file(path,limit).read_bytes())

def load_core(previous):
    previous=private_dir(previous)
    old=read(previous/"receipt.json")
    trace=read(previous/"trace.json")
    item=read(previous/"registry.json")[0]
    require(old["status"]=="core_verified_ecosystem_incomplete" and old["model_requests"]==0
            and old["automatic_decisions"]==0 and old["scanner_invocations"]>0
            and item["repo"]==REPO and item["full_scan"]["synthetic"] is True,
            "Expected original synthetic core checkpoint")
    # Bind retained trace to the saved queue records.
    dbpath=private_file(previous/"workspace.db",64*1024*1024)
    with closing(sqlite3.connect(dbpath.as_uri()+"?mode=ro",uri=True)) as db:
        rows=db.execute("SELECT position,body,sha FROM audit_steps WHERE job=? ORDER BY position",(old["job"],)).fetchall()
        require(len(rows)==4,"Original audit stages incomplete")
        for (pos,body,sha),stage in zip(rows,("collect","correlate","investigate","report")):
            value=json.loads(body)
            require(pos==("collect","correlate","investigate","report").index(stage)
                    and digest(value)==sha and value==trace[stage],"Original trace binding differs")
    collect=trace["collect"]
    require(digest(item)==collect["enrollment_sha256"],"Original registry changed")
    directory=collect["artifact_directory"]
    require(Path(directory).name==directory and directory.startswith("scan-"),"Invalid retained directory")
    batch=private_dir(previous/"worker"/old["job"]/directory)
    verify_pair_artifacts(batch,collect)
    for side in ("base","head"):
        source,entries=tree(item["checkout"],item[side])
        for path,sha in collect["operational_receipts"][side]["selected"].items():
            import hashlib
            require(path in entries and hashlib.sha256(source._git("cat-file","blob",entries[path]["oid"])).hexdigest()==sha,
                    "Original source changed")
    report=read(batch/"ordinary/report.json")
    require(report["repo"]==REPO and report["commit"]==item["head"],"Original report identity differs")
    return old,trace,item,report

def run(previous,output,config_path):
    old,trace,item,report=load_core(previous)
    collect=trace["collect"]
    config=validate(read(config_path))
    required={"checkov","zizmor","osv","conftest"}
    require(required<=set(config["images"]) and config["osv_cache"] is not None,"Retry inputs incomplete")
    item["full_scan"]["ecosystem"]={"images":{k:v for k,v in config["images"].items() if k in required},
                                    "osv_cache":config["osv_cache"]}
    output.mkdir(mode=0o700)
    result=run_ecosystem(item,output/"ecosystem",report,collect["operational_receipts"],lambda:None)
    tools=result["tools"]
    checks={
        "checkov":tools["checkov"]["status"]=="complete" and tools["checkov"].get("observations",0)>0,
        "zizmor":tools["zizmor"]["status"]=="complete" and tools["zizmor"].get("observations",0)>0,
        "osv":tools["osv"]["status"]=="captured" and any(
            x["name"]=="urllib3" and x["version"]=="1.26.5" for x in tools["osv"].get("observations",[])),
        "conftest":tools["conftest"]["status"]=="evaluated" and tools["conftest"].get("decision") in ("deny","review"),
        "historical_syft":old["ecosystem_checks"]["syft"] is True,
        "historical_otel":old["opentelemetry_spans"]==4}
    receipt={"schema":"appsec.rc-ecosystem-retry.v1",
             "status":"verified_companion_retry" if all(checks.values()) else "companion_retry_incomplete",
             "original_receipt_sha256":hashfile(previous/"receipt.json"),"original_job":old["job"],
             "original_commit":item["head"],"checks":checks,"new_tools":tools,
             "artifact_sha256":result["artifacts"],"new_core_scans":0,
             "model_requests":0,"automatic_decisions":0,"production_approved":False,
             "limitations":["separate_companion_execution_not_a_fresh_unified_job",
                            "historical_syft_and_telemetry_preserved"]}
    (output/"receipt.json").write_text(json.dumps(receipt,indent=2))
    return receipt

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--previous",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--config",type=Path,required=True)
    a=p.parse_args()
    os.umask(0o077)
    receipt=run(a.previous.absolute(),a.output.absolute(),a.config.absolute())
    print(json.dumps(receipt,indent=2))
    return 0 if receipt["status"]=="verified_companion_retry" else 2
if __name__=="__main__":
    raise SystemExit(main())
