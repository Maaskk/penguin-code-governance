"""Reuse accepted scanner artifacts and the validated extended catalog."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import sqlite3

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from app.product_runtime import run,load_bundle
from app.product_receipt import build
from app.vulnerability_catalog import Catalog

SUITES=("test_product_investigation","test_sql_read_flow","test_product_review_api","test_integration_api","test_workspace_api","test_dependency_correlation","test_provider_gateway","test_product_runtime","test_durable_workflow","test_dependency_inventory",
        "test_product_scanners","test_catalog_api","test_audit","test_source_evidence")
STATE=Path.home()/".penguin-experiments"
CATALOG=STATE/"product-certfr-xndwcbb2/catalog.sqlite"
SNAPSHOT="42fd4f531ee3d306038389bf2cf39cefd3fe38dd6f56e0edab7af314904f3d6e"


def require(ok,msg):
    if not ok:
        raise ValueError(msg)


def workspace_gate(out,completed):
    # In-process authenticated API; private disposable database, no deployment.
    from unittest.mock import patch
    sys.path[:0]=[str(ROOT/"app"),str(ROOT/"deploy")]
    from fastapi.testclient import TestClient
    import store
    from accounts import provision
    from server import app
    password="local-disposable-governance-fixture"
    with patch.object(store,"DB",out/"workspace.sqlite"),patch.dict(os.environ,
            PENGUIN_AUTH="accounts",REVIEW_ENGINE_PUBLISHERS="publisher"):
        provision("publisher","reviewer",password,[r["repo"] for r,_ in completed])
        provision("reader","viewer",password,None)
        provision("other","reviewer",password,["unrelated/repo"])
        rows=[]
        with TestClient(app,base_url="http://localhost") as client:
            for report,envelope in completed:
                key=store.publish(report)
                path=f"/api/workspace/{key}/product-reviews"
                a=client.post(path,json=envelope,auth=("publisher",password))
                b=client.post(path,json=envelope,auth=("publisher",password))
                view=client.get(path,auth=("reader",password))
                denied=client.get(path,auth=("other",password))
                require(a.status_code==200 and b.status_code==200 and a.json()==b.json(),
                        "Workspace publication or replay failed")
                require(view.status_code==200 and view.json()["total"]==1 and denied.status_code==404,
                        "Workspace scope or read failed")
                require(len(view.json()["items"][0]["cases"])==len(envelope["receipt"]["cases"]),
                        "Workspace queue count mismatch")
                rows.append({"repo":report["repo"],"receipt":a.json()["digest"],"cases":len(envelope["receipt"]["cases"]),
                             "idempotent":True,"scope_denied":True})
    return {"status":"verified","publications":rows,"mode":"in_process_test_client"}


def main():
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--catalog",type=Path,default=CATALOG)
    a=p.parse_args()
    def git(*args):
        return subprocess.check_output(["git","-C",str(ROOT),*args],text=True,timeout=20).strip()
    require(git("branch","--show-current")=="integration/r1-platform" and not git("status","--porcelain","--untracked-files=no"),"Clean integration branch required")
    os.umask(0o077)
    out=Path(tempfile.mkdtemp(prefix="product-b3-runtime-",dir=STATE))
    print("Results:",out,flush=True)
    summary={"schema":"appsec.product-b3-runtime.v1","engine_commit":git("rev-parse","HEAD"),
             "tests":[],"runs":[],"model_requests":0,"fresh_scanner_runs":0,"production_approved":False}
    def save():
        tmp=out/"summary.tmp";tmp.write_text(json.dumps(summary,indent=2)+"\n");tmp.replace(out/"summary.json")
    save()
    env={k:v for k,v in os.environ.items() if k in ("PATH","HOME","LANG","LC_ALL","LC_CTYPE","TMPDIR","SYSTEMROOT")}
    env.update(PYTHONPATH=str(ROOT),APPSEC_HOSTED_OPT_IN="no")
    for suite in SUITES:
        log=out/(suite+".log")
        with log.open("w") as f:
            rc=subprocess.run([sys.executable,"-m","unittest","discover","-s","tests","-p",suite+".py","-v"],
                              cwd=ROOT,env=env,stdout=f,stderr=subprocess.STDOUT,timeout=180).returncode
        body=log.read_text(errors="replace");m=re.findall(r"Ran (\d+) tests? in",body)
        ok=rc==0 and bool(m) and int(m[-1])>0 and body.rstrip().endswith("OK")
        summary["tests"].append({"suite":suite,"status":"passed" if ok else "failed","tests":int(m[-1]) if m else 0,"log":log.name})
        print("PASSED" if ok else "FAILED",suite,flush=True)
        if not ok:
            print(body[-12000:],flush=True)
        save()
    if any(r["status"]!="passed" for r in summary["tests"]):
        summary["status"]="tests_failed";save();print("Summary:",out/"summary.json");return 1
    require(Catalog(a.catalog).sources()["snapshot"]==SNAPSHOT,"Expected accepted CERT-FR catalog")
    fixtures=STATE/"product-b2-scanners-1uulii61"
    inputs=(
        ("dependencies",STATE/"product-b2-dependencies-pgh6ndut/bundle.zip","synthetic/dependency-fixture","a"*40,None),
        ("java",fixtures/"pmd-bundle.zip","synthetic/java-fixture","a0eaf3e0f816375ae06dceda77f97186202ba20a",fixtures/"synthetic-repo"),
        ("secrets",fixtures/"secret-report/bundle.zip","synthetic/secret-fixture","a0eaf3e0f816375ae06dceda77f97186202ba20a",None))
    completed=[]
    for name,path,repo,commit,checkout in inputs:
        print("Executing four roles:",name,flush=True)
        try:
            db=out/(name+".sqlite")
            result=run(path,a.catalog,db,repo,commit,checkout=checkout)
            (out/(name+".json")).write_text(json.dumps(result,indent=2)+"\n")
            replay=run(path,a.catalog,db,repo,commit,checkout=checkout)
            outputs=result["outputs"]
            same=result["status"]=="review_ready" and replay["status"]=="review_ready" and not replay["executed_stages_this_invocation"] and outputs==replay["outputs"]
            if not same or not all(s in outputs for s in ("A1_intake","A2_correlate","A3_investigate","A4_review")):
                summary["runs"].append({"name":name,"status":"incomplete","runtime_status":result["status"],
                    "completed":result["completed"],"replay_status":replay["status"],
                    "replay_executed":replay["executed_stages_this_invocation"],"result_file":name+".json"})
                print(json.dumps(summary["runs"][-1]),flush=True);save();continue
            a2=outputs["A2_correlate"];a3=outputs["A3_investigate"];a4=outputs["A4_review"]
            rows=a2["selected_cases"]
            native=sum(c["kind"]=="dependency_observation" for c in rows)
            paired=sum(c["relationship"]=="unique_reported_package_representation" for c in rows)
            anchors=[c["status"] for c in a2["anchors"].values()]
            good=same and len(result["executed_stages_this_invocation"])==4 and a4["automatic_decisions"]==0
            if name=="dependencies":
                good=good and native==10 and paired==10 and a2["total_cases"]==10 and a3["actual_queries"]>0
            elif name=="java":
                good=good and anchors==["verified_location_not_semantics"] and a3["investigations"][0]["semantic"]["observations"]==["weak_digest_literal_only"]
            else:
                good=good and anchors==["restricted"]
            envelope=build(result)
            (out/(name+".receipt.json")).write_text(json.dumps(envelope,indent=2)+"\n")
            if good:
                completed.append((load_bundle(path,repo,commit),envelope))
            summary["runs"].append({"name":name,"status":"verified" if good else "incomplete",
                "completed":result["completed"],"scanner_observations":outputs["A1_intake"]["observations"],
                "cases":a2["total_cases"],"native_dependency_cases":native,"paired_representations":paired,"deferred_cases":a2["deferred_cases"],
                "catalog_queries":a3["actual_queries"],"catalog_hits":sum(x["total"]>0 for x in a3["lookups"]),
                "source_statuses":anchors,"review_queue":len(a4["queue"]),"resume_no_new_stages":same,
                "semantic_attempts":a3["semantic_attempts"],"semantic_statuses":[x["semantic"]["status"] for x in a3["investigations"]],
                "known_exploitation_reference_cases":sum(x["attention"]=="known_exploitation_reference" for x in a4["queue"]),
                "guidance_codes":[x["guidance"]["code"] for x in a4["queue"]]})
        except (OSError,ValueError,KeyError,TypeError,sqlite3.Error) as e:
            summary["runs"].append({"name":name,"status":"failed_or_blocked","reason":type(e).__name__,"detail":str(e)[:160]})
        print(json.dumps(summary["runs"][-1]),flush=True);save()
    good=all(x["status"]=="verified" for x in summary["runs"])
    if good:
        try:
            summary["workspace"]=workspace_gate(out,completed)
            good=summary["workspace"]["status"]=="verified"
        except Exception as e:
            summary["workspace"]={"status":"failed","reason":type(e).__name__,"detail":str(e)[:160]}
            good=False
    summary["status"]="governance_checks_passed" if good else "incomplete"
    save();print(json.dumps(summary,indent=2));print("Summary:",out/"summary.json")
    return 0 if good else 1

if __name__=="__main__":
    raise SystemExit(main())
