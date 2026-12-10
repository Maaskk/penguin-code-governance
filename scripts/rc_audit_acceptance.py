"""Exercise real HTTP, Git evidence, isolated scanners and persistent human review on a fresh RC."""
import json
import os
from pathlib import Path
import secrets
import time

import httpx
import store
from accounts import provision
from deploy.audit_worker import drain


def main():
    root = Path(os.environ["RC_RUN"])
    data = json.loads(Path(os.environ["RC_PUBLIC_REPORT"]).read_text())
    run = store.publish(data,public_snapshot=True)
    password = secrets.token_urlsafe(28)
    for name,role,scope in (("rc-reviewer","reviewer",data["repo"]),("rc-other","viewer","different/project")):
        provision(name,role,password,[scope])
    os.chown(store.DB,65534,65534)
    with httpx.Client(base_url="http://127.0.0.1:"+os.environ["RC_PORT"],trust_env=False,
                      auth=("rc-reviewer",password),timeout=20) as client:
        for _ in range(50):
            try:
                client.get("/api/runs").raise_for_status()
                break
            except httpx.TransportError:
                time.sleep(.2)
        path = "/api/workspace/"+run+"/audit-jobs"
        payload = {"profile":os.getenv("RC_PROFILE","public_java_rescan"),"inference":os.getenv("RC_INFERENCE","offline")}
        def admit():
            r = client.post(path,json=payload)
            r.raise_for_status()
            return r.json()["id"]
        job = admit()
        if job != admit():
            raise RuntimeError("Duplicate job admitted")
        url = path+"/"+job
        if client.get(url,auth=("rc-other",password)).status_code != 404:
            raise RuntimeError("Repository isolation failure")
        drain(root/"worker",Path(os.environ["RC_PUBLIC_CHECKOUT"]))
        record = client.get(url).raise_for_status().json()
        trace = client.get(url+"/trace").raise_for_status().json()
        (root/"trace.json").write_text(json.dumps(trace,indent=2))
        if record["status"] != "review_ready" or record["cursor"] != 4:
            raise RuntimeError("Audit failed: "+str(record))
        scanners = trace["collect"]["scanners"]
        if any(scanners[t]["exit_code"]!=0 for t in ("pmd","semgrep")):
            raise RuntimeError("Fresh scanner did not succeed")
        key = record["report_id"]
        report = client.get("/api/report",params={"run":key}).raise_for_status().json()
        if payload["profile"]=="public_java_rescan" and (report["tools"]["codeql"] != "incomplete" or not report["codeql_diagnostics"]):
            raise RuntimeError("Lost CodeQL diagnostic evidence")
        if payload["profile"]=="public_java_context" and scanners["codeql"]["issue"]:
            raise RuntimeError(scanners["codeql"]["issue"])
        decision = {"expected_version":0,"status":"deferred","priority":"warning",
                    "reason":"Acceptance reviewer requested manual verification."}
        endpoint = "/api/runs/"+key+"/findings/"+report["reviews"][0]["id"]+"/decision"
        client.post(endpoint,json=decision).raise_for_status()
        if client.post(endpoint,json=decision).status_code != 409:
            raise RuntimeError("Concurrent stale decision accepted")
        revised = client.get("/api/report",params={"run":key}).raise_for_status().json()
        if revised["reviews"][0]["decision"]["reason"] != decision["reason"]:
            raise RuntimeError("Review did not persist")
        reflection = trace["investigate"]["reflection"]
        receipt = {"job":job,"run":key,"status":record["status"],"coverage":report["tools"],
                   "observations":len(report["findings"]),"review_groups":len(report["reviews"]),
                   "diagnostics":len(report["codeql_diagnostics"]),"reflection":reflection["status"],
                   "model_requests":trace["investigate"]["model_requests"],"native_tools":trace["investigate"]["native_tools"]["status"],"human_decisions_exercised":1,
                   "automatic_decisions":0,"fresh_scanners":[t for t,v in scanners.items() if v["origin"]=="worker_execution"],
                   "archived_scanners":[t for t,v in scanners.items() if v["origin"]=="admitted_artifact"]}
        (root/"receipt.json").write_text(json.dumps(receipt,indent=2))
        print(json.dumps(receipt))


if __name__ == "__main__":
    main()
