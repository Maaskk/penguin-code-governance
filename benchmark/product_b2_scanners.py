"""B2 Java and restricted secret product acceptance: one synthetic paired revision."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from app.java_pipeline import IMAGE as PMD,scan
from app.secret_pair import IMAGE as GITLEAKS,selected_pair
from app.review import compare,write_report
from app.verify_bundle import verify
from app.benchmark_preflight import check_images

SUITES=("test_product_scanners","test_gitleaks_scan","test_workspace_api","test_integration_api",
        "test_bundle","test_review","test_audit","test_dependency_inventory","test_source_evidence")


def require(ok,msg):
    if not ok:
        raise ValueError(msg)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--live-scanners",action="store_true")
    a=p.parse_args()
    def git(path,*args):
        return subprocess.check_output(["git","-C",str(path),*args],text=True,stderr=subprocess.DEVNULL,timeout=30).strip()
    require(git(ROOT,"branch","--show-current")=="integration/r1-platform" and not git(ROOT,"status","--porcelain","--untracked-files=no"),"Clean integration branch required")
    os.umask(0o077)
    parent=Path.home()/".penguin-experiments"
    parent.mkdir(mode=0o700,exist_ok=True)
    out=Path(tempfile.mkdtemp(prefix="product-b2-scanners-",dir=parent))
    print("Results:",out,flush=True)
    env={k:v for k,v in os.environ.items() if k not in {"GROQ_API_KEY","OPENROUTER_API_KEY","GEMINI_API_KEY",
        "GOOGLE_API_KEY","DASHSCOPE_API_KEY","ALIBABA_API_KEY","OPENAI_API_KEY","ANTHROPIC_API_KEY",
        "APPSEC_DOJO_TOKEN","APPSEC_HOSTED_LEDGER","REVIEW_PUBLISH_PASSWORD"}}
    env.update(PYTHONPATH=str(ROOT),APPSEC_HOSTED_OPT_IN="no")
    summary={"schema":"appsec.product-b2-scanners.v1","engine_commit":git(ROOT,"rev-parse","HEAD"),
             "tests":[],"pmd":{"status":"not_requested"},"secret_pair":{"status":"not_requested"},
             "model_requests":0,"production_approved":False}
    def save():
        tmp=out/"summary.tmp"
        tmp.write_text(json.dumps(summary,indent=2)+"\n")
        tmp.replace(out/"summary.json")
    save()
    for suite in SUITES:
        log=out/(suite+".log")
        with log.open("w") as f:
            rc=subprocess.run([sys.executable,"-m","unittest","discover","-s","tests","-p",suite+".py","-v"],
                              cwd=ROOT,env=env,stdout=f,stderr=subprocess.STDOUT,timeout=180).returncode
        import re
        text=log.read_text(errors="replace")
        m=re.findall(r"Ran (\d+) tests? in",text)
        good=rc==0 and bool(m) and text.rstrip().endswith("OK")
        summary["tests"].append({"suite":suite,"status":"passed" if good else "failed","tests":int(m[-1]) if m else 0,"log":log.name})
        save()
        print("PASSED" if good else "FAILED",suite,flush=True)
    if any(r["status"]!="passed" for r in summary["tests"]):
        summary["status"]="tests_failed"
        save()
        print("Summary:",out/"summary.json")
        return 1
    if a.live_scanners:
        # No download by this runner; use already validated local scanner images.
        summary["preflight"]=check_images({"pmd":PMD,"gitleaks":GITLEAKS})
        if summary["preflight"]["status"]!="ready":
            summary["status"]="scanner_images_unavailable"
            save()
            print(json.dumps(summary,indent=2))
            return 2
        root=out/"synthetic-repo"
        root.mkdir()
        git(root,"init","-q")
        def commit(algorithm,token):
            (root/"Example.java").write_text('class Example { String algorithm = "'+algorithm+'"; }\n')
            (root/"fixture.txt").write_text(token+"\n")
            git(root,"add","Example.java","fixture.txt")
            git(root,"-c","user.name=Fixture","-c","user.email=fixture@example.invalid",
                "-c","commit.gpgsign=false","commit","-qm","fixture")
            return git(root,"rev-parse","HEAD")
        base=commit("SHA-256","ordinary fixture text")
        head=commit("MD5","PENGUIN_TEST_TOKEN_"+"A1"*12)
        try:
            print("Running PMD on both immutable revisions",flush=True)
            pmd=out/"pmd-evidence"
            sides={side:scan(root,rev,pmd,side) for side,rev in (("base",base),("head",head))}
            coverage={}
            tools,rows=compare(pmd,["pmd"],coverage)
            report={"repo":"synthetic/java-fixture","commit":head,"title":"Java scanner fixture",
                    "tools":tools,"findings":rows,"coverage":coverage}
            report_dir=out/"pmd-report"
            write_report(report,report_dir)
            with zipfile.ZipFile(out/"pmd-bundle.zip","w",zipfile.ZIP_DEFLATED) as archive:
                archive.write(report_dir/"report.json","report.json")
                for f in pmd.iterdir():
                    archive.write(f,"evidence/"+f.name)
                verification=verify(archive,report)
            good=tools["pmd"]=="complete" and len(rows)==1 and rows[0]["rule"]=="WeakDigestLiteral" and rows[0]["state"]=="New"
            summary["pmd"]={"status":"verified" if good else "incomplete","sides":sides,"coverage":coverage,
                            "head_observations":len(rows),"base_observations":coverage["pmd"]["base"]["results_read"],
                            "bundle":verification}
        except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:
            summary["pmd"]={"status":"failed_or_blocked","reason":type(e).__name__}
        save()
        try:
            print("Running restricted Gitleaks on both revisions",flush=True)
            folder=out/"secret-report"
            r=selected_pair(root,base,head,["fixture.txt"],folder,"synthetic/secret-fixture",synthetic=True)
            marker=("PENGUIN_TEST_TOKEN_"+"A1"*12).encode()
            for f in folder.rglob("*"):
                if f.is_file() and f.suffix!=".zip":
                    require(marker not in f.read_bytes(),"Unexpected fixture token retention")
            with zipfile.ZipFile(folder/"bundle.zip") as archive:
                require(all(marker not in archive.read(i) for i in archive.namelist()),"Unexpected fixture token retention")
            good=r["status"]=="selected_scope_scanned" and r["sides"]["base"]["observations"]==0 and r["observations"]==1
            summary["secret_pair"]={"status":"verified" if good else "incomplete","result":r,
                                     "fixture_marker_absent_from_report_and_bundle":True}
        except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:
            summary["secret_pair"]={"status":"failed_or_blocked","reason":type(e).__name__}
        save()
    good=not a.live_scanners or all(summary[k]["status"]=="verified" for k in ("pmd","secret_pair"))
    summary["status"]="focused_checks_passed" if good else "incomplete"
    save()
    print(json.dumps(summary,indent=2))
    print("Summary:",out/"summary.json")
    return 0 if good else 1


if __name__=="__main__":
    raise SystemExit(main())
