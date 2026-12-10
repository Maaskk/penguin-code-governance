"""Actual synthetic full-worker acceptance. No hosted calls, builds or image pulls."""
import argparse
import json
import os
from pathlib import Path
import sys
from unittest.mock import patch
import zipfile

from benchmark.product_operational import fixture, bandit_image, REPO, SECRET_PATH, MARKER
from app.operational_scan import db_files, image_id
from app.audit_telemetry import Telemetry
from app.ecosystem import RELEASES, validate

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"deploy"),str(ROOT/"app")]
from fastapi.testclient import TestClient
from accounts import provision
import store
from server import app
from deploy.audit_worker import drain

def require(ok,message):
    if not ok:
        raise ValueError(message)

def run(root,cache,bandit=None,otel=False,ecosystem_config=None):
    root.mkdir(mode=0o700)
    db_files(cache)
    bandit=image_id(bandit) if bandit else bandit_image(root,False)[0]
    checkout=root/"fixture"
    ecosystem=validate(json.loads(ecosystem_config.read_text())) if ecosystem_config else None
    extra=None
    if ecosystem:
        baseline={"Dockerfile":"FROM alpine:3.18\nRUN adduser -D app\nUSER app\nHEALTHCHECK CMD true\nCMD [\"true\"]\n",
                  ".github/workflows/ci.yml":"name: Synthetic CI\non: [push]\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo fixture\n"}
        introduced={"Dockerfile":"FROM alpine:3.18\nCMD [\"true\"]\n",
                    ".github/workflows/ci.yml":"name: Synthetic CI\non: [push]\npermissions: write-all\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n"}
        extra={"baseline":baseline,"introduced":introduced,"corrected":baseline}
    revisions=fixture(checkout,extra_files=extra)
    registry=root/"registry.json"
    full={"authorized":True,"secret_paths":[SECRET_PATH],"trivy_cache":str(cache),"synthetic":True}
    if ecosystem:
        full["ecosystem"]=ecosystem
    registry.write_text(json.dumps([{"repo":REPO,"checkout":str(checkout),"base":revisions["baseline"],
            "head":revisions["introduced"],"paths":["demo.py","Example.java"],"bandit_image":bandit,
            "full_scan":full}]))
    registry.chmod(0o600)
    password="disposable-rc-acceptance-password"
    telemetry=Telemetry(root/"spans.jsonl") if otel else None
    try:
        with patch.object(store,"DB",root/"workspace.db"),patch.dict(os.environ,PENGUIN_AUTH="accounts",
                APPSEC_HOSTED_OPT_IN="no"):
            for user,role,scope in (("reviewer","reviewer",REPO),("viewer","viewer",REPO),
                                    ("other","reviewer","different/repo")):
                provision(user,role,password,[scope])
            seed=store.publish({"repo":REPO,"commit":revisions["introduced"],
                   "title":"Authorized synthetic enrollment request; no scan yet",
                   "tools":{"semgrep":"incomplete"},"findings":[]})
            with TestClient(app,base_url="http://localhost") as c:
                url="/api/workspace/"+seed+"/audit-jobs"
                reviewer=("reviewer",password)
                viewer=("viewer",password)
                other=("other",password)
                payload={"profile":"enrolled_full"}
                require(c.post(url,json=payload,auth=viewer).status_code==403,"Viewer job admission")
                require(c.post(url,json=payload,auth=other).status_code==404,"Cross-repo job admission")
                job=c.post(url,json=payload,auth=reviewer).raise_for_status().json()
                require(c.post(url,json=payload,auth=reviewer).raise_for_status().json()["id"]==job["id"],
                        "Duplicate job admitted")
                require(drain(root/"worker",registry=registry,telemetry=telemetry)==1,"Worker did not process job")
                endpoint=url+"/"+job["id"]
                state=c.get(endpoint,auth=viewer).raise_for_status().json()
                require(state["status"]=="review_ready" and state["cursor"]==4,"Worker incomplete: "+str(state))
                trace=c.get(endpoint+"/trace",auth=viewer).raise_for_status().json()
                require(c.get(endpoint+"/trace",auth=other).status_code==404,"Cross-repo trace")
                require(drain(root/"worker",registry=registry,telemetry=telemetry)==0,"Duplicate scanner execution")
                report=store.read(state["report_id"])
                secret=store.read(trace["collect"]["restricted_report_id"])
                require(all(report["tools"].get(t)=="complete" for t in
                        ("semgrep","pmd","bandit","trivy","trivy-iac")),"Ordinary scanner coverage incomplete")
                require(secret["tools"]=={"gitleaks":"incomplete"} and len(secret["findings"])==1,
                        "Expected restricted synthetic observation")
                require(all(r["file"]!=SECRET_PATH for r in report["findings"]),"Restricted path in ordinary report")
                required={"semgrep":"review-md5","pmd":"WeakDigestLiteral","bandit":"B324"}
                for tool,rule in required.items():
                    require(any(r["tool"]==tool and r["rule"].rsplit(".",1)[-1]==rule for r in report["findings"]),
                            "Expected authored fixture observation missing: "+tool)
                inventory=report["dependency_inventory"]
                require(all(x["status"]=="captured" for x in inventory["artifacts"].values()),
                        "Dependency artifacts incomplete")
                require(any(x["name"]=="urllib3" and x["version"]=="1.26.5" for x in inventory["components"]),
                        "Expected CycloneDX package missing")
                item=next(x for x in report["reviews"] if x["file"]=="demo.py")
                path="/api/runs/"+state["report_id"]+"/findings/"+item["id"]+"/decision"
                body={"expected_version":0,"status":"deferred","priority":"warning",
                      "reason":"Synthetic acceptance: human verification required."}
                require(c.post(path,json=body,auth=reviewer).status_code==200,"Reviewer decision failed")
                require(c.post(path,json=body,auth=reviewer).status_code==409,"Stale decision accepted")
                require(c.post(path,json=body,auth=viewer).status_code==403,"Viewer decision accepted")
                require(trace["investigate"]["model_requests"]==0 and trace["report"]["automatic_decisions"]==0,
                        "Unexpected hosted call or decision")
                result={"schema":"appsec.rc-full-worker-acceptance.v1","status":"verified_synthetic_full_worker",
                        "job":job["id"],"ordinary_report_id":state["report_id"],
                        "restricted_report_id":trace["collect"]["restricted_report_id"],
                        "coverage":report["tools"],"observations":len(report["findings"]),
                        "restricted_observations":len(secret["findings"]),"review_groups":len(report["reviews"]),
                        "scanner_invocations":sum(x["scanner_invocations"] for x in trace["collect"]["operational_receipts"].values()),
                        "api_mode":"in_process_http_test_client","idempotence":True,"repository_isolation":True,
                        "stale_decision_denied":True,"model_requests":0,"automatic_decisions":0,
                        "production_approved":False}
                (root/"trace.json").write_text(json.dumps(trace,indent=2))
                if ecosystem:
                    companions=trace["collect"]["ecosystem"]["tools"]
                    result["ecosystem_status"]={k:v["status"] for k,v in companions.items()}
                # Authored secret marker must never reach worker outputs or the workspace.
                for f in [root/"workspace.db",root/"trace.json",*list((root/"worker").rglob("*"))]:
                    if not f.is_file():
                        continue
                    if f.suffix==".zip":
                        with zipfile.ZipFile(f) as z:
                            require(all(MARKER.encode() not in z.read(n) for n in z.namelist()),"Marker leaked into bundle")
                    else:
                        with f.open("rb") as stream:
                            tail=b""
                            while chunk:=stream.read(1024*1024):
                                require(MARKER.encode() not in tail+chunk,"Marker leaked into evidence")
                                tail=(tail+chunk)[-(len(MARKER)-1):]
    finally:
        if telemetry:
            telemetry.close()
    if telemetry:
        spans=[json.loads(l) for l in (root/"spans.jsonl").read_text().splitlines()]
        require(not telemetry.failed and len(spans)==4 and all(s["status"]=="OK" for s in spans),
                "Local OpenTelemetry stage export incomplete")
        result["opentelemetry_spans"]=len(spans)
    if ecosystem:
        companions=trace["collect"]["ecosystem"]["tools"]
        checks={
            "all_requested":set(companions)==set(RELEASES),
            "checkov":companions.get("checkov",{}).get("status")=="complete" and companions.get("checkov",{}).get("observations",0)>0,
            "zizmor":companions.get("zizmor",{}).get("status")=="complete" and companions.get("zizmor",{}).get("observations",0)>0,
            "syft":companions.get("syft",{}).get("status")=="captured" and any(
                x["name"]=="urllib3" and x["version"]=="1.26.5" for x in companions.get("syft",{}).get("components",[])),
            "osv":companions.get("osv",{}).get("status")=="captured" and any(
                x["name"]=="urllib3" and x["version"]=="1.26.5" for x in companions.get("osv",{}).get("observations",[])),
            "conftest":companions.get("conftest",{}).get("status")=="evaluated" and
                       companions.get("conftest",{}).get("decision") in ("deny","review")}
        result["ecosystem_checks"]=checks
        if not all(checks.values()):
            result["status"]="core_verified_ecosystem_incomplete"
    (root/"receipt.json").write_text(json.dumps(result,indent=2))
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--trivy-cache",type=Path,required=True)
    p.add_argument("--bandit-image")
    p.add_argument("--otel",action="store_true")
    p.add_argument("--ecosystem-config",type=Path)
    a=p.parse_args()
    os.umask(0o077)
    result=run(a.output.absolute(),a.trivy_cache.resolve(),a.bandit_image,a.otel,a.ecosystem_config)
    print(json.dumps(result,indent=2))
    return 0 if result["status"]=="verified_synthetic_full_worker" else 2

if __name__=="__main__":
    raise SystemExit(main())
