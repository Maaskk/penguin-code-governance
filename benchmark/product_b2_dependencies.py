"""Consolidated B2 dependency pipeline validation.

Only authored manifests, no installation of packages or target execution.
Explicit public Trivy DB/image acquisition, isolated scans, no model calls.
"""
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
from app.verify_bundle import verify
from app.dependency_inventory import FILES

SUITES=("test_dependency_inventory","test_catalog_api","test_bundle","test_review",
        "test_vulnerability_metadata","test_workspace_api","test_integration_api","test_audit")


def require(ok,message):
    if not ok:
        raise ValueError(message)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--live-trivy",action="store_true")
    a=p.parse_args()
    def git(*args):
        return subprocess.check_output(["git","-C",str(ROOT),*args],text=True).strip()
    require(git("branch","--show-current")=="integration/r1-platform" and not git("status","--porcelain","--untracked-files=no"),"Clean integration branch required")
    os.umask(0o077)
    parent=Path.home()/".penguin-experiments"
    parent.mkdir(mode=0o700,exist_ok=True)
    out=Path(tempfile.mkdtemp(prefix="product-b2-dependencies-",dir=parent))
    print("Results:",out,flush=True)
    summary={"schema":"appsec.product-b2-dependencies.v1","engine_commit":git("rev-parse","HEAD"),
             "tests":[],"live_trivy":{"status":"not_requested"},"model_requests":0,"production_approved":False}
    def save():
        tmp=out/"summary.tmp"
        tmp.write_text(json.dumps(summary,indent=2)+"\n")
        tmp.replace(out/"summary.json")
    save()
    env={k:v for k,v in os.environ.items() if k not in {"GROQ_API_KEY","OPENROUTER_API_KEY",
         "GEMINI_API_KEY","GOOGLE_API_KEY","DASHSCOPE_API_KEY","ALIBABA_API_KEY","OPENAI_API_KEY",
         "ANTHROPIC_API_KEY","APPSEC_DOJO_TOKEN","APPSEC_HOSTED_LEDGER","REVIEW_PUBLISH_PASSWORD"}}
    env.update(PYTHONPATH=str(ROOT),APPSEC_HOSTED_OPT_IN="no",RUNNER_TEMP=str(out))
    for suite in SUITES:
        log=out/(suite+".log")
        with log.open("w") as f:
            rc=subprocess.run([sys.executable,"-m","unittest","discover","-s","tests","-p",suite+".py","-v"],
                 cwd=ROOT,env=env,stdout=f,stderr=subprocess.STDOUT,timeout=180).returncode
        import re
        body=log.read_text(errors="replace")
        counts=re.findall(r"Ran (\d+) tests? in",body)
        ok=rc==0 and bool(counts) and int(counts[-1])>0 and body.rstrip().endswith("OK")
        summary["tests"].append({"suite":suite,"status":"passed" if ok else "failed",
                                 "tests":int(counts[-1]) if counts else 0,"log":log.name})
        save()
        print("PASSED" if ok else "FAILED",suite,flush=True)
    if any(r["status"]!="passed" for r in summary["tests"]):
        summary["status"]="tests_failed"
        save()
        print("Summary:",out/"summary.json")
        return 1
    if a.live_trivy:
        try:
            fixture=out/"fixture"
            fixture.mkdir(mode=0o755)
            fixture.chmod(0o755)
            for side,version in (("base","1.26.5"),("head","1.26.5")):
                d=fixture/side
                d.mkdir(mode=0o755)
                d.chmod(0o755)
                (d/"requirements.txt").write_text("urllib3=="+version+"\n")
                (d/"requirements.txt").chmod(0o444)
            print("Executing real isolated Trivy scans of authored manifests",flush=True)
            with (out/"trivy.log").open("w") as log:
                subprocess.run(["bash",str(ROOT/"app/trivy_pipeline.sh")],cwd=fixture,env=env,
                    stdout=log,stderr=subprocess.STDOUT,timeout=900,check=True)
            input_dir=fixture/"input"
            report_dir=out/"report"
            subprocess.run([sys.executable,str(ROOT/"app/review.py"),"--input",str(input_dir),
                "--output",str(report_dir),"--repo","synthetic/dependency-fixture","--commit","a"*40,
                "--title","Authored dependency fixture","--tools","trivy","trivy-iac","--dependency-inventory"],
                cwd=ROOT,env=env,check=True,timeout=60)
            report=json.loads((report_dir/"report.json").read_text())
            inventory=report["dependency_inventory"]
            with zipfile.ZipFile(out/"bundle.zip","w",zipfile.ZIP_DEFLATED) as z:
                z.write(report_dir/"report.json","report.json")
                for file in input_dir.iterdir():
                    if file.suffix in (".sarif",".exitcode") or file.name in FILES.values():
                        z.write(file,"evidence/"+file.name)
                result=verify(z,report)
            exact=[r for r in inventory["components"] if r["name"]=="urllib3" and r["version"]=="1.26.5"]
            vulns=[r for r in inventory["vulnerabilities"] if r["package"]["name"]=="urllib3"
                and r["package"]["installed_version"]=="1.26.5" and r["vulnerability_id"].startswith("CVE-")]
            summary["live_trivy"]={"status":"verified" if exact and vulns and report["tools"]["trivy"]=="complete" else "incomplete",
                "bundle":result,"artifacts":inventory["artifacts"],"tools":report["tools"],
                "matching_components":len(exact),"matching_cve_observations":len(vulns),
                "candidate_links":len(inventory["candidate_links"]),
                "limitations":["authored_manifest_only","same_base_head_not_fix_verification","no_package_installation",
                               "scanner_reported_not_independently_confirmed"]}
        except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:
            summary["live_trivy"]={"status":"failed_or_blocked","reason":type(e).__name__,"log":"trivy.log"}
    good=not a.live_trivy or summary["live_trivy"]["status"]=="verified"
    summary["status"]="focused_checks_passed" if good else "incomplete"
    save()
    print(json.dumps(summary,indent=2))
    print("Summary:",out/"summary.json")
    return 0 if good else 1

if __name__=="__main__":
    raise SystemExit(main())
