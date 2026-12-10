"""Consolidated local fresh-scanner operational acceptance (synthetic only)."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import zipfile

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from app.operational_scan import SEMGREP,TRIVY,PMD,GITLEAKS,environment,image_id,db_files,require
from app.operational_pipeline import run,checked_review,STAGES
from app.product_runtime import hashfile
from app.vulnerability_catalog import Catalog
from app.benchmark_preflight import check_images
from benchmark.product_b3_runtime import SUITES as GOVERNANCE,STATE,CATALOG,SNAPSHOT

REPO="synthetic/operational-fixture"
SECRET_PATH="credential.txt"
MARKER="PENGUIN_TEST_TOKEN_"+"A1"*12
CACHE=STATE/"product-b2-dependencies-pgh6ndut/trivy-db"
SUITES=("test_operational_pipeline",)+GOVERNANCE+("test_bundle","test_review","test_gitleaks_scan",
          "test_vulnerability_metadata","test_defectdojo_adapter","test_defectdojo_scope","test_defectdojo_reconcile","test_accounts")


def git(folder,*args):
    return subprocess.check_output(["git","-C",str(folder),*args],text=True,
                                   stderr=subprocess.DEVNULL,timeout=30).strip()


def fixture(root,extra_files=None):
    root.mkdir(mode=0o700)
    git(root,"init","-q")
    revisions={}
    for name,alg,java,secret in (
        ("baseline","sha256","SHA-256","ordinary fixture"),
        ("introduced","md5","MD5",MARKER),
        ("corrected","sha512","SHA-512","corrected fixture")):
        # Same authored dependency remains intentionally unresolved across revisions.
        files={"demo.py":f"import hashlib\ndef digest(data):\n    return hashlib.{alg}(data)\n",
               "Example.java":f'class Example {{ String algorithm = "{java}"; }}\n',
               "requirements.txt":"urllib3==1.26.5\n",SECRET_PATH:secret+"\n"}
        if extra_files:
            files.update(extra_files[name])
        for path,text in files.items():
            target=root/path
            target.parent.mkdir(parents=True,exist_ok=True)
            target.write_text(text)
        git(root,"add","--",*files)
        git(root,"-c","user.name=Fixture","-c","user.email=fixture@example.invalid",
            "-c","commit.gpgsign=false","-c","core.hooksPath=/dev/null","commit","-qm",name)
        revisions[name]=git(root,"rev-parse","HEAD")
    return revisions


def bandit_image(out,allow_build):
    # Build the existing trusted scanner recipe only if this exact local tag is absent.
    recipe=ROOT/"app/Dockerfile.scanners"
    tag="penguin-operational-scanners:"+hashfile(recipe)[:16]
    try:
        return image_id(tag),False
    except (OSError,ValueError,subprocess.SubprocessError):
        require(allow_build,"Trusted local Bandit image absent; explicit --build-scanners-if-missing needed")
    with (out/"scanner-build.log").open("wb") as f:
        subprocess.run(["docker","build","-f",str(recipe),"-t",tag,str(ROOT/"app")],
            stdout=f,stderr=subprocess.STDOUT,env=environment(),timeout=1200,check=True)
    return image_id(tag),True


def workspace(out,job,result,revisions):
    from unittest.mock import patch
    sys.path[:0]=[str(ROOT/"app"),str(ROOT/"deploy")]
    from fastapi.testclient import TestClient
    import store
    from accounts import provision
    from server import app
    password="disposable-operational-fixture-password"
    publications={}
    with patch.object(store,"DB",out/"workspace.sqlite"),patch.dict(os.environ,
            PENGUIN_AUTH="accounts",REVIEW_ENGINE_PUBLISHERS="publisher"):
        provision("publisher","reviewer",password,[REPO])
        provision("reader","viewer",password,[REPO])
        provision("other","reviewer",password,["unrelated/repo"])
        with TestClient(app,base_url="http://localhost") as client:
            pub=("publisher",password);read=("reader",password);other=("other",password)
            for role in ("introduced","corrected"):
                stage="review_"+role
                reports=checked_review(job,stage,result["outputs"][stage],REPO,revisions[role])
                for label in ("restricted","ordinary"):
                    report,envelope=reports[label]
                    key=store.publish(report)
                    path=f"/api/workspace/{key}/product-reviews"
                    a=client.post(path,json=envelope,auth=pub)
                    b=client.post(path,json=envelope,auth=pub)
                    view=client.get(path,auth=read)
                    require(a.status_code==200 and b.status_code==200 and a.json()==b.json(),"Receipt admission failed")
                    require(view.status_code==200 and view.json()["total"]==1 and
                            client.get(path,auth=other).status_code==404 and
                            client.post(path,json=envelope,auth=read).status_code==403,"Workspace scope failed")
                    publications[role+"_"+label]={"run":key,"receipt":a.json()["digest"],
                        "cases":len(view.json()["items"][0]["cases"]),"idempotent":True,"scope_denied":True}
            old=publications["introduced_ordinary"]["run"]
            new=publications["corrected_ordinary"]["run"]
            item=next(r for r in store.read(old)["reviews"] if r["file"]=="demo.py")
            endpoint=f"/api/runs/{old}/findings/{item['id']}/decision"
            body={"expected_version":0,"status":"deferred","priority":item["priority"],
                  "reason":"Synthetic fixture: source observation requires human security-purpose review."}
            require(client.post(endpoint,json=body,auth=pub).status_code==200,"Human review fixture failed")
            require(client.post(endpoint,json=body,auth=pub).status_code==409,"Stale decision not rejected")
            require(store.read(old)["reviews"] and next(r for r in store.read(old)["reviews"] if r["id"]==item["id"])["decision"]["status"]=="deferred",
                    "Decision missing")
            require(not any(r.get("decision") for r in store.read(new)["reviews"]),"Decision leaked across revisions")
    return {"status":"verified","publications":publications,"synthetic_human_decision":"deferred",
            "stale_version_denied":True,"cross_revision_decision_inheritance":False,"mode":"in_process_test_client"}


def acceptance(job,result):
    outputs=result["outputs"]
    require(result["status"]=="review_ready" and result["completed"]==list(STAGES),"Operational stages incomplete")
    scans={r:outputs["scan_"+r] for r in ("baseline","introduced","corrected")}
    before=outputs["review_introduced"]["ordinary"];after=outputs["review_corrected"]["ordinary"]
    require(all(before["tools"].get(t)=="complete" and after["tools"].get(t)=="complete"
                for t in ("semgrep","bandit","pmd","trivy","trivy-iac")),"Ordinary scanner coverage incomplete")
    reports={r:json.loads((job/("review_"+r)/"ordinary/report.json").read_bytes()) for r in ("introduced","corrected")}
    required={"semgrep":"review-md5","bandit":"B324","pmd":"WeakDigestLiteral"}
    for tool,rule in required.items():
        def matches(report):
            return [x for x in report["findings"] if x["tool"]==tool and x["rule"].rsplit(".",1)[-1]==rule]
        require(matches(reports["introduced"]) and not matches(reports["corrected"]),"Expected scanner regression missing: "+tool)
    for report in reports.values():
        inv=report["dependency_inventory"]
        require(all(x["status"]=="captured" for x in inv["artifacts"].values()),"Dependency artifacts incomplete")
        require(any(x["name"]=="urllib3" and x["version"]=="1.26.5" for x in inv["components"]),"Expected SBOM component missing")
        require(any(x["package"]["name"]=="urllib3" and x["package"]["installed_version"]=="1.26.5" for x in inv["vulnerabilities"]),
                "Expected persistent dependency observation missing")
    require(before["semantic_observations"]>=1 and before["catalog_queries"]>0 and before["catalog_hits"]>0,"Expected investigation missing")
    require(outputs["remediation"]["ordinary_status_counts"].get("not_reobserved_after_source_change",0)>=3,"Expected re-scan observations missing")
    require([scans[r]["secret_observations"] for r in ("baseline","introduced","corrected")]==[0,1,0],"Expected selected secret transition missing")
    require(outputs["remediation"]["automatic_closures"]==0,"Unexpected closure")
    require(len(outputs["release_dossier"]["export_files"])==3,"Expected three SAST export files")
    require(all(v["automatic_decisions"]==0 and v["deferred_cases"]==0 for s in ("review_introduced","review_corrected")
                for v in outputs[s].values()),"Unexpected decision or deferred fixture cases")
    for file in job.rglob("*"):
        if not file.is_file():
            continue
        if file.suffix==".zip":
            with zipfile.ZipFile(file) as z:
                require(all(MARKER.encode() not in z.read(n) for n in z.namelist()),"Synthetic marker leaked into bundle")
        else:
            # Include SQLite and other binary receipts. Check across chunk boundaries.
            needle=MARKER.encode();tail=b""
            with file.open("rb") as f:
                while chunk:=f.read(1024*1024):
                    require(needle not in tail+chunk,"Synthetic marker leaked into worker output")
                    tail=(tail+chunk)[-(len(needle)-1):]
    return {"status":"verified","introduced_cases":before["cases"],"corrected_cases":after["cases"],
            "scanner_invocations":outputs["release_dossier"]["scanner_invocations"],"secret_counts":[0,1,0],
            "persistent_dependency":True,"remediation":outputs["remediation"]["ordinary_status_counts"],
            "catalog_queries":before["catalog_queries"]+after["catalog_queries"],
            "catalog_hits":before["catalog_hits"]+after["catalog_hits"],"export_files":3,"automatic_closures":0}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--live-scanners",action="store_true")
    p.add_argument("--build-scanners-if-missing",action="store_true")
    p.add_argument("--catalog",type=Path,default=CATALOG)
    p.add_argument("--trivy-cache",type=Path,default=CACHE)
    a=p.parse_args()
    require(not a.build_scanners_if_missing or a.live_scanners,"Build requires live scanner switch")
    require(git(ROOT,"branch","--show-current")=="integration/r1-platform" and not git(ROOT,"status","--porcelain","--untracked-files=no"),
            "Clean integration branch required")
    os.umask(0o077)
    # Strip provider and service secrets from this process and its children.
    safe=environment()
    os.environ.clear();os.environ.update(safe,GIT_NO_LAZY_FETCH="1",GIT_TERMINAL_PROMPT="0",
            APPSEC_HOSTED_OPT_IN="no")
    out=Path(tempfile.mkdtemp(prefix="product-operational-",dir=STATE))
    print("Results:",out,flush=True)
    summary={"schema":"appsec.operational-acceptance.v1","engine_commit":git(ROOT,"rev-parse","HEAD"),
             "tests":[],"model_requests":0,"external_publications":0,"production_approved":False}
    def save():
        tmp=out/"summary.tmp";tmp.write_text(json.dumps(summary,indent=2)+"\n");tmp.replace(out/"summary.json")
    save()
    for suite in SUITES:
        log=out/(suite+".log")
        with log.open("w") as f:
            rc=subprocess.run([sys.executable,"-m","unittest","discover","-s","tests","-p",suite+".py","-v"],
                cwd=ROOT,env=dict(os.environ,PYTHONPATH=str(ROOT)),stdout=f,stderr=subprocess.STDOUT,timeout=240).returncode
        body=log.read_text(errors="replace");m=re.findall(r"Ran (\d+) tests? in",body)
        ok=rc==0 and bool(m) and int(m[-1])>0 and re.search(r"(?m)^OK(?: \([^\n]*\))?$",body) is not None
        skipped=re.search(r"skipped=(\d+)",body)
        summary["tests"].append({"suite":suite,"status":"passed" if ok else "failed",
            "tests":int(m[-1]) if m else 0,"skipped":int(skipped[1]) if skipped else 0,"log":log.name})
        print("PASSED" if ok else "FAILED",suite,flush=True)
        if not ok:
            print(body[-12000:],flush=True)
        save()
    if any(x["status"]!="passed" for x in summary["tests"]):
        summary["status"]="tests_failed"
    elif not a.live_scanners:
        summary["status"]="offline_checks_passed"
    else:
        try:
            require(Catalog(a.catalog).sources()["snapshot"]==SNAPSHOT,"Accepted catalog required")
            db_files(a.trivy_cache)
            summary["preflight"]=check_images({"semgrep":SEMGREP,"trivy":TRIVY,"pmd":PMD,"gitleaks":GITLEAKS})
            save()
            require(summary["preflight"]["status"]=="ready","Previously validated pinned images required")
            bandit,built=bandit_image(out,a.build_scanners_if_missing)
            summary["scanner_image"]={"bandit_image_id":bandit,"built_trusted_recipe":built}
            checkout=out/"fixture-repo";revisions=fixture(checkout)
            job=out/"job";job.mkdir(mode=0o700)
            print("Executing immutable baseline, introduced and corrected revisions",flush=True)
            args=(job,checkout,REPO,revisions,[SECRET_PATH],a.catalog,bandit,a.trivy_cache)
            result=run(*args,synthetic=True)
            (out/"pipeline-result.json").write_text(json.dumps(result,indent=2)+"\n")
            summary["pipeline"]={"status":result["status"],"completed":result["completed"],
                                 "pending_stage":result["pending_stage"],"new_scanner_invocations":result["new_scanner_invocations"]}
            save()
            summary["fresh_acceptance"]=acceptance(job,result);save()
            again=run(*args,synthetic=True)
            require(again["status"]=="review_ready" and again["outputs"]==result["outputs"] and
                    not again["executed_stages_this_invocation"] and again["new_scanner_invocations"]==0,"Replay failed")
            summary["replay"]={"status":"verified","new_stages":0,"new_scanner_invocations":0};save()
            summary["workspace"]=workspace(out,job,result,revisions)
            summary["status"]="operational_checks_passed"
        except Exception as e:
            summary["status"]="incomplete"
            summary["failure"]={"type":type(e).__name__}
            if isinstance(e,ValueError):
                # Only controlled invariant text; never provider or target response.
                summary["failure"]["detail"]=str(e)[:200]
            if (out/"job/failure.json").is_file():
                summary["failure"]["stage"]=json.loads((out/"job/failure.json").read_bytes())
    save()
    print(json.dumps(summary,indent=2));print("Summary:",out/"summary.json")
    return 0 if summary["status"] in ("offline_checks_passed","operational_checks_passed") else 1

if __name__=="__main__":
    raise SystemExit(main())
