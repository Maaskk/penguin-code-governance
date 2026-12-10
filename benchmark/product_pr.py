"""Consolidated PR integration gate; optional fresh same-repository-shaped fixture."""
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
from app.operational_scan import SEMGREP,TRIVY,PMD,GITLEAKS,environment,db_files,require
from app.product_pr import run,load_completed,STAGES
from app.vulnerability_catalog import Catalog
from app.benchmark_preflight import check_images
from app.product_dojo import build_plan as dojo_plan
from benchmark.product_operational import SUITES as OPERATIONAL,CACHE,STATE,CATALOG,SNAPSHOT,git

SUITES=("test_intelligence_resolution","test_followup_acceptance","test_intelligence_preview","test_product_cycle","test_terminal_review","test_dojo_live_acceptance","test_dojo_install","test_dojo_release_prepare","test_dojo_pilot_config","test_local_review","test_runtime_acceptance","test_container_smoke","test_pr_readiness","test_compact_summary","test_release_rehearsal","test_dojo_config_guard","test_dojo_preflight","test_workspace_recovery","test_trusted_pr","test_release_evidence","test_dojo_http","test_dojo_pilot","test_pr_secret_scope","test_pr_remote","test_pull_request","test_ci_status","test_product_dojo")+OPERATIONAL
REPO="synthetic/operational-fixture"
BANDIT="sha256:0c7bd774cb0a745cb8e8279867ae283ff6c210a23bac8e7f75acfd14f1b3283d"
SECRET="credential.txt"
MARKER="PENGUIN_TEST_TOKEN_"+"A1"*12


def commit(folder,message):
    git(folder,"add","--all")
    git(folder,"-c","user.name=Fixture","-c","user.email=fixture@example.invalid",
        "-c","commit.gpgsign=false","-c","core.hooksPath=/dev/null","commit","-qm",message)
    return git(folder,"rev-parse","HEAD")


def fixture(folder):
    folder.mkdir(mode=0o700)
    git(folder,"init","-q")
    (folder/"demo.py").write_text("import hashlib\ndef f(data):\n    return hashlib.sha256(data)\n")
    (folder/"Example.java").write_text('class Example { String algorithm = "SHA-256"; }\n')
    (folder/"requirements.txt").write_text("urllib3==1.26.5\n")
    common=commit(folder,"common base")
    (folder/"base-only.txt").write_text("independent base change\n")
    base=commit(folder,"base branch advances")
    git(folder,"checkout","--detach",common)
    (folder/"demo.py").write_text("import hashlib\ndef f(data):\n    return hashlib.md5(data)\n")
    (folder/"Example.java").write_text('class Example { String algorithm = "MD5"; }\n')
    # Authored synthetic marker; live fixture explicitly uses the synthetic rule.
    (folder/SECRET).write_text(MARKER+"\n")
    head=commit(folder,"head introduces source candidates")
    r={"id":21,"full_name":REPO}
    doc={"id":111,"number":7,"state":"open","draft":False,
         "base":{"sha":base,"repo":r},"head":{"sha":head,"repo":r}}
    return doc,common


def workspace(out,dossier,reports):
    sys.path[:0]=[str(ROOT/"app"),str(ROOT/"deploy")]
    from unittest.mock import patch
    from fastapi.testclient import TestClient
    import store
    from pr_store import admit
    from accounts import provision
    from server import app
    password="disposable-pr-acceptance-password"
    with patch.object(store,"DB",out/"workspace.sqlite"),patch.dict(os.environ,PENGUIN_AUTH="accounts"):
        provision("reader","viewer",password,[REPO])
        provision("other","reviewer",password,["other/repo"])
        first=admit(dossier,reports);second=admit(dossier,reports)
        require(not first["replayed"] and second["replayed"] and first["id"]==second["id"],"Atomic admission replay failed")
        with TestClient(app,base_url="http://localhost") as c:
            reader=("reader",password);other=("other",password)
            path="/api/workspace/pr-reviews/"
            a=c.get(path+"list",auth=reader)
            b=c.get(path+first["id"],auth=reader)
            require(a.status_code==200 and a.json()["total"]==1 and b.status_code==200 and
                    c.get(path+first["id"],auth=other).status_code==404 and
                    c.get(path+"list",auth=other).json()["total"]==0,"PR history scope failed")
            for label,key in first["run_ids"].items():
                receipt=c.get(f"/api/workspace/{key}/product-reviews",auth=reader)
                require(receipt.status_code==200 and receipt.json()["total"]==1 and
                        len(receipt.json()["items"][0]["cases"])==dossier["reports"][label]["cases"],
                        "Receipt view mismatch")
        return {"status":"verified","pr_review_id":first["id"],"run_ids":first["run_ids"],
                "idempotent":True,"cross_scope_denied":True,"mode":"in_process_test_client"}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--live-pr",action="store_true")
    p.add_argument("--catalog",type=Path,default=CATALOG)
    p.add_argument("--trivy-cache",type=Path,default=CACHE)
    p.add_argument("--bandit-image-id",default=BANDIT)
    p.add_argument("--accepted-operational-job",type=Path,default=STATE/"product-operational-w3d16qzn/job")
    p.add_argument("--recover-accepted-workspace",action="store_true")
    p.add_argument("--release-evidence",action="store_true")
    p.add_argument("--dojo-preflight",action="store_true")
    p.add_argument("--release-rehearsal",action="store_true")
    p.add_argument("--compact",action="store_true")
    p.add_argument("--output-directory",type=Path,help="New private result directory within experiment storage")
    a=p.parse_args()
    require(not (a.release_evidence or a.release_rehearsal) or a.recover_accepted_workspace,"Release evidence/rehearsal requires recovery gate")
    require(git(ROOT,"branch","--show-current")=="integration/r1-platform" and
            not git(ROOT,"status","--porcelain","--untracked-files=no"),"Clean integration branch required")
    os.umask(0o077)
    safe=environment();os.environ.clear();os.environ.update(safe,GIT_NO_LAZY_FETCH="1",GIT_TERMINAL_PROMPT="0",APPSEC_HOSTED_OPT_IN="no")
    if a.output_directory is None:
        out=Path(tempfile.mkdtemp(prefix="product-pr-",dir=STATE))
    else:
        from app.workspace_recovery import private_dir
        requested=a.output_directory.absolute()
        parent=private_dir(requested.parent)
        require(parent==STATE.resolve() or STATE.resolve() in parent.parents,
                "Result directory must remain under private experiment storage")
        out=parent/requested.name
        out.mkdir(mode=0o700)
    print("Results:",out,flush=True)
    summary={"schema":"appsec.pr-acceptance.v1","engine_commit":git(ROOT,"rev-parse","HEAD"),
             "tests":[],"model_requests":0,"external_writes":0,"production_approved":False}
    def save():
        temp=out/"summary.tmp";temp.write_text(json.dumps(summary,indent=2)+"\n");temp.replace(out/"summary.json")
    save()
    for suite in SUITES:
        log=out/(suite+".log")
        with log.open("w") as f:
            rc=subprocess.run([sys.executable,"-m","unittest","discover","-s","tests","-p",suite+".py","-v"],
                cwd=ROOT,env=dict(os.environ,PYTHONPATH=str(ROOT)),stdout=f,stderr=subprocess.STDOUT,timeout=240).returncode
        body=log.read_text(errors="replace");m=re.findall(r"Ran (\d+) tests? in",body)
        ok=rc==0 and bool(m) and int(m[-1])>0 and re.search(r"(?m)^OK(?: \([^\n]*\))?$",body) is not None
        skipped=re.search(r"skipped=(\d+)",body)
        ok=ok and not skipped and re.search(r"(?m)^OK$",body) is not None
        summary["tests"].append({"suite":suite,"status":"passed" if ok else "failed",
             "tests":int(m[-1]) if m else 0,"skipped":int(skipped[1]) if skipped else 0,"log":log.name})
        print("PASSED" if ok else "FAILED",suite,flush=True)
        if not ok: print(body[-12000:],flush=True)
        save()
    if not any(x["status"]!="passed" for x in summary["tests"]):
        try:
            plans=[]
            for tool in ("semgrep","bandit","pmd"):
                plan,raw=dojo_plan(a.accepted_operational_job,tool,1,"Synthetic fixture product",2,"Synthetic fixture engagement")
                plans.append({"tool":tool,"plan_sha256":plan["sha256"],"artifact_sha256":plan["payload"]["artifact_sha256"],
                              "expected_test_type":plan["payload"]["expected_test_type"],"observations":plan["payload"]["observations"]})
            from app.dojo_pilot import pilot
            dry=pilot(a.accepted_operational_job,1,"Synthetic fixture product",2,"Synthetic fixture engagement")
            require(dry["status"]=="dry_run" and dry["plans"]==[
                {"tool":p["tool"],"sha256":p["plan_sha256"],"observations":p["observations"]} for p in plans]
                and dry["remote_reads_attempted"]==0 and dry["remote_writes_attempted"]==0,
                "Consolidated pilot dry run differs from accepted plans")
            summary["defectdojo"]={"status":"accepted_artifact_dry_run_verified","plans":plans,
                "consolidated_pilot_dry_run_verified":True,"remote_reads":0,"remote_writes":0}
        except Exception as e:
            summary["defectdojo"]={"status":"incomplete","reason":type(e).__name__}
        save()
    if any(x["status"]!="passed" for x in summary["tests"]):
        summary["status"]="tests_failed"
    elif summary["defectdojo"]["status"]!="accepted_artifact_dry_run_verified":
        summary["status"]="accepted_export_incomplete"
    elif not a.live_pr:
        summary["status"]="offline_checks_passed"
    else:
        try:
            require(Catalog(a.catalog).sources()["snapshot"]==SNAPSHOT,"Accepted catalog required")
            db_files(a.trivy_cache)
            summary["preflight"]=check_images({"semgrep":SEMGREP,"trivy":TRIVY,"pmd":PMD,"gitleaks":GITLEAKS,"bandit":a.bandit_image_id})
            save()
            require(summary["preflight"]["status"]=="ready","Previously validated local scanner images required")
            checkout=out/"fixture-repo";doc,common=fixture(checkout)
            job=out/"job";job.mkdir(mode=0o700)
            print("Scanning diverged PR fixture, exact merge base and head",flush=True)
            args=(job,checkout,doc,REPO,7,[SECRET],a.catalog,a.bandit_image_id,a.trivy_cache)
            r=run(*args,synthetic=True)
            summary["pipeline"]={k:v for k,v in r.items() if k!="outputs"};save()
            require(r["status"]=="review_ready" and r["completed"]==list(STAGES),"PR workflow incomplete")
            d,reports=load_completed(job,REPO,7,doc["head"]["sha"])
            require(d["pr"]["merge_base"]==common and d["pr"]["base_tip"]!=common,"Wrong comparison baseline")
            require(d["scope"]["base"]["secret_status"]=="selected_scope_absent" and d["scope"]["base"]["secret_present"]==0 and
                    d["scope"]["head"]["secret_status"]=="selected_scope_scanned" and d["scope"]["head"]["secret_present"]==1,
                    "Expected added secret-scope file")
            restricted=reports["restricted"][0]
            coverage=d["selected_secret_execution"]
            require(d["synthetic_secret_policy"] is True and coverage["added_selected_paths"]==1 and
                    coverage["base"]["reported_observations"]==0 and coverage["head"]["reported_observations"]==1 and
                    coverage["repository_coverage"]=="not_established" and not coverage["automatic_closure"] and
                    len(restricted["findings"])==1 and restricted["findings"][0]["file"]==SECRET and
                    restricted["findings"][0]["state"]=="Baseline unavailable",
                    "Synthetic restricted detection/coverage verification failed")
            ordinary=reports["ordinary"][0]
            require(all(v=="complete" for v in ordinary["tools"].values()),"Incomplete ordinary scan")
            for tool,rule in (("semgrep","review-md5"),("bandit","B324"),("pmd","WeakDigestLiteral")):
                require(any(x["tool"]==tool and x["rule"].rsplit(".",1)[-1]==rule and x["state"]=="New" for x in ordinary["findings"]),
                        "Expected authored source observation missing: "+tool)
            require(any(x["package"]["name"]=="urllib3" for x in ordinary["dependency_inventory"]["vulnerabilities"]),
                    "Expected dependency evidence missing")
            require(all(x["file"] not in (SECRET,"base-only.txt") for x in ordinary["findings"]),"Incorrect scan input")
            require(all(MARKER.encode() not in p.read_bytes() for p in job.rglob("*.json") if p.is_file()),
                    "Marker leaked into JSON")
            for archive in job.rglob("*.zip"):
                with zipfile.ZipFile(archive) as z:
                    require(all(MARKER.encode() not in z.read(name) for name in z.namelist()),"Marker leaked into bundle")
            summary["secret_acceptance"]={"status":"verified","synthetic_rule":True,
                "selected_base_absent":True,"selected_head_observations":1,"marker_absent_from_json_and_bundles":True,
                "repository_coverage":"not_established","automatic_closure":False}
            summary["dossier"]=d;save()
            replay=run(*args,synthetic=True)
            require(replay["status"]=="review_ready" and not replay["executed_stages"] and
                    replay["new_scanner_invocations"]==0 and replay["outputs"]==r["outputs"],"PR replay failed")
            summary["replay"]={"status":"verified","new_scanner_invocations":0}
            summary["workspace"]=workspace(out,d,reports)
            summary["status"]="pr_checks_passed"
        except Exception as e:
            summary["status"]="incomplete"
            summary["failure"]={"type":type(e).__name__}
            if isinstance(e,ValueError):
                summary["failure"]["detail"]=str(e)[:200]
            if (out/"job/failure.json").is_file():
                summary["failure"]["stage"]=json.loads((out/"job/failure.json").read_bytes())
    if a.recover_accepted_workspace and summary["status"] in ("offline_checks_passed","pr_checks_passed"):
        try:
            from app.workspace_recovery import backup,restore,verify,file_identity
            source=STATE/"product-pr-6_mndu1d/workspace.sqlite"
            old=file_identity(source)
            manifest=backup(source,out/"workspace-backup")
            require(verify(out/"workspace-backup")==manifest,"Backup verification failed")
            dest=out/"workspace-restored.sqlite"
            recovered=restore(out/"workspace-backup",dest)
            require(file_identity(source)==old,"Archived workspace changed")
            require(recovered["table_counts"]["reports"]==2 and recovered["table_counts"]["pr_reviews"]==1
                    and recovered["table_counts"]["product_reviews"]==2,"Unexpected accepted workspace counts")
            from unittest.mock import patch
            from fastapi.testclient import TestClient
            sys.path[:0]=[str(ROOT/"app"),str(ROOT/"deploy")]
            import store
            from server import app
            password="disposable-pr-acceptance-password"
            with patch.object(store,"DB",dest),patch.dict(os.environ,PENGUIN_AUTH="accounts"):
                with TestClient(app,base_url="http://localhost") as client:
                    endpoint="/api/workspace/pr-reviews/"
                    visible=client.get(endpoint+"list",auth=("reader",password))
                    require(visible.status_code==200 and visible.json()["total"]==1,"Restored account/scope mismatch")
                    item=visible.json()["items"][0]
                    require(item["id"]=="25bcec2fea6ce7eff1e4ceddd88b70854cb2ca76b30e0b249c2a9de524834adf"
                            and client.get(endpoint+item["id"],auth=("other",password)).status_code==404
                            and client.get(endpoint+"list",auth=("other",password)).json()["total"]==0,
                            "Restored PR or cross-scope mismatch")
                    for label,key in item["run_ids"].items():
                        receipt=client.get(f"/api/workspace/{key}/product-reviews",auth=("reader",password))
                        require(receipt.status_code==200 and receipt.json()["total"]==1
                                and len(receipt.json()["items"][0]["cases"])==item["reports"][label]["cases"],
                                "Restored product receipt mismatch")
            summary["recovery"]={"status":"verified","table_counts":recovered["table_counts"],
                "backup_integrity":"ok","restored_identity_matches":True,"source_unchanged":True,
                "cross_scope_denied":True,"receipt_views_verified":True,"production_approved":False}
            from benchmark.collaboration_recovery import drill
            summary["collaboration_recovery"]=drill(dest,out/"collaboration-recovery")
        except Exception as e:
            summary["recovery"]={"status":"incomplete","reason":type(e).__name__}
            if isinstance(e,ValueError):
                summary["recovery"]["detail"]=str(e)[:200]
            summary["status"]="incomplete"
    if a.release_rehearsal and summary["status"] in ("offline_checks_passed","pr_checks_passed"):
        try:
            from benchmark.release_rehearsal import rehearse
            summary["release_rehearsal"]=rehearse(out/"collaboration-recovery/restored.sqlite",
                out/"release-rehearsal",summary["engine_commit"])
        except Exception as e:
            summary["release_rehearsal"]={"status":"incomplete","reason":type(e).__name__}
            if isinstance(e,ValueError):
                summary["release_rehearsal"]["detail"]=str(e)[:200]
            summary["status"]="incomplete"
    if a.dojo_preflight:
        from app.dojo_preflight import inspect
        summary["dojo_preflight"]=inspect(STATE)
    save()
    if a.release_evidence and summary["status"] in ("offline_checks_passed","pr_checks_passed"):
        try:
            from app.release_evidence import seal,verify
            evidence=seal(out,summary["engine_commit"],SUITES)
            require(verify(out,summary["engine_commit"],SUITES)==evidence,"Release evidence verification failed")
            print("Release evidence:",out/"release-evidence.json")
            print("Verified release evidence:",evidence["tests_passed"],"tests /",evidence["suites_passed"],"suites")
        except Exception as e:
            summary["status"]="incomplete"
            summary["release_evidence_failure"]={"reason":type(e).__name__}
            if isinstance(e,ValueError):
                summary["release_evidence_failure"]["detail"]=str(e)[:200]
            save()
    from benchmark.compact_summary import compact
    print(json.dumps(compact(summary) if a.compact else summary,indent=2));print("Summary:",out/"summary.json")
    return 0 if summary["status"] in ("offline_checks_passed","pr_checks_passed") else 1


if __name__=="__main__":
    raise SystemExit(main())
