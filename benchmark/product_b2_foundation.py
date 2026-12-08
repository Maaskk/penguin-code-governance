"""B1 full CVE mirror and B2 first expanded scanner-policy acceptance.

One batch, two independent steps, no model calls or VPS modifications.
Only the pinned public CVE archive is downloaded. The scanner uses its
existing local digest-pinned image and synthetic nonexecuted source.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import uuid

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from app.cve_mirror import BASELINE_URL,BASELINE_SHA,BASELINE_SIZE,file_digest,import_archive
from app.vulnerability_catalog import Catalog
from app.review import compare,read_scan
from app.agents import audit
from app.benchmark_preflight import check_images
from benchmark.policy_fixtures import VULNERABLE,FIXED,CWE_BY_RULE

IMAGE="semgrep/semgrep@sha256:6b9720fe4840fd9469f9189ce61a8cfa5ff6200c786e7ef5a822c3ec58f880c8"
SUITES=("test_cve_mirror","test_vulnerability_catalog","test_vulnerability_metadata",
        "test_catalog_api","test_review","test_audit")


def require(ok,msg):
    if not ok:
        raise ValueError(msg)


def acquire(path,env):
    if path.is_file():
        require(not path.is_symlink() and path.stat().st_size==BASELINE_SIZE and file_digest(path)==BASELINE_SHA,
                "Existing CVE archive invalid")
        return
    require(not path.exists() and not path.is_symlink(),"Unexpected archive path")
    require(shutil.disk_usage(path.parent).free>=8*1024**3,"At least 8 GiB free disk required")
    partial=path.with_suffix(".partial")
    require(not partial.exists() and not partial.is_symlink(),"Unexpected partial archive")
    subprocess.run(["curl","-q","--fail","--location","--proto","=https","--proto-redir","=https",
                    "--connect-timeout","20","--max-time","1800","--max-filesize",str(BASELINE_SIZE),
                    "--output",str(partial),BASELINE_URL],check=True,timeout=1810,env=env)
    require(partial.stat().st_size==BASELINE_SIZE and file_digest(partial)==BASELINE_SHA,
            "Downloaded CVE baseline checksum mismatch")
    partial.rename(path)


def scan_policy(out,env):
    preflight=check_images({"semgrep":IMAGE})
    require(preflight["status"]=="ready","Existing pinned Semgrep image unavailable")
    # Temporary synthetic files and copied trusted policy; no repo secrets mounted.
    out.mkdir(mode=0o700)
    policy=out/"policy.yml"
    policy.write_bytes((ROOT/"app/rules.yml").read_bytes())
    policy.chmod(0o444)
    policy_hash=hashlib.sha256(policy.read_bytes()).hexdigest()
    for side,fixture in (("head",VULNERABLE),("base",FIXED)):
        stage=out/side
        stage.mkdir(mode=0o755)
        stage.chmod(0o755)
        for name,value in fixture.items():
            (stage/name).write_text(value)
            (stage/name).chmod(0o444)
        job="penguin-policy-"+uuid.uuid4().hex
        dest=out/(side+"-semgrep.sarif")
        cmd=["docker","run","--name",job,"--rm","--pull=never","--network","none",
             "--memory=900m","--cpus=1","--pids-limit=160","--cap-drop=ALL",
             "--security-opt=no-new-privileges","-v",f"{stage}:/src:ro",
             "-v",f"{policy}:/policy.yml:ro",IMAGE,"semgrep","scan","--metrics=off",
             "--disable-version-check","--no-git-ignore","--strict","--config","/policy.yml","--sarif","/src"]
        with dest.open("wb") as f,(out/(side+".log")).open("wb") as log:
            try:
                rc=subprocess.run(cmd,stdout=f,stderr=log,timeout=240,env=env).returncode
            except subprocess.TimeoutExpired:
                subprocess.run(["docker","rm","-f",job],stdout=log,stderr=log,timeout=20,check=False)
                rc=124
        dest.with_suffix(".exitcode").write_text(str(rc))
        require(rc==0,"Semgrep scan failed; inspect "+side+".log")
    require(hashlib.sha256(policy.read_bytes()).hexdigest()==policy_hash,"Policy changed during scan")
    head,head_receipt=read_scan(out/"head-semgrep.sarif")
    base,base_receipt=read_scan(out/"base-semgrep.sarif")
    require(not head_receipt["issues"] and not base_receipt["issues"],"Incomplete SARIF")
    def names(rows):
        return {r["rule"].rsplit(".",1)[-1] for r in rows}
    expected=set(CWE_BY_RULE)
    require(expected<=names(head),"Missing expected positive rules: "+str(sorted(expected-names(head))))
    require(not expected&names(base),"Unexpected fixed-fixture rules: "+str(sorted(expected&names(base))))
    mapped=set()
    for row in head:
        name=row["rule"].rsplit(".",1)[-1]
        if name in expected:
            require(any(f["kind"]=="cwe" and f["value"]==CWE_BY_RULE[name] for f in row.get("vulnerability_metadata",[])),
                    "Missing SARIF CWE metadata: "+name)
            mapped.add(name)
    require(mapped==expected,"Incomplete rule mapping")
    coverage={}
    status,findings=compare(out,["semgrep"],coverage)
    report=audit({"repo":"synthetic/policy-fixture","commit":"0"*40,
                  "title":"Synthetic policy comparison","tools":status,"findings":findings,"coverage":coverage})
    require(all(r["state"]=="New" for r in findings if r["rule"].rsplit(".",1)[-1] in expected),
            "Expected new observation not retained")
    require(all(r.get("taxonomy",{}).get("status")=="scanner_reported_not_verified"
                for r in report["reviews"] if any(e["rule"].rsplit(".",1)[-1] in expected for e in r["evidence"])),
            "Review taxonomy lost")
    (out/"report.json").write_text(json.dumps(report,indent=2)+"\n")
    return {"status":"passed","image":IMAGE,"policy_sha256":policy_hash,
            "expected_rules":len(expected),"positive_rules_detected":len(expected&names(head)),
            "negative_rules_flagged":len(expected&names(base)),"cwe_mapped_rules":len(mapped),
            "distinct_cwes":len(set(CWE_BY_RULE.values())),"head_observations":len(head),
            "base_observations":len(base),"scanner_runs":2,"coverage":coverage,
            "limitations":["synthetic_structural_fixtures","not_general_recall_or_precision",
                           "scanner_claims_not_confirmed_vulnerabilities"]}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--fetch-public-cve",action="store_true",required=True)
    p.add_argument("--previous",type=Path,default=Path.home()/".penguin-experiments/product-b1-d35v96qr/catalog.sqlite")
    p.add_argument("--archive",type=Path)
    a=p.parse_args()
    def git(*args):
        return subprocess.check_output(["git","-C",str(ROOT),*args],text=True,timeout=20).strip()
    require(git("branch","--show-current")=="integration/r1-platform" and not git("status","--porcelain","--untracked-files=no"),"Clean integration branch required")
    env=os.environ.copy()
    for key in ("GROQ_API_KEY","OPENROUTER_API_KEY","GEMINI_API_KEY","GOOGLE_API_KEY","DASHSCOPE_API_KEY",
                "ALIBABA_API_KEY","OPENAI_API_KEY","ANTHROPIC_API_KEY","APPSEC_HOSTED_LEDGER","APPSEC_DOJO_TOKEN",
                "REVIEW_PUBLISH_PASSWORD"):
        env.pop(key,None)
    env.update(PYTHONPATH=str(ROOT),APPSEC_HOSTED_OPT_IN="no")
    os.umask(0o077)
    out=Path(tempfile.mkdtemp(prefix="product-b2-foundation-",dir=Path.home()/".penguin-experiments"))
    print("Results:",out,flush=True)
    summary={"schema":"appsec.product-b2-foundation.v1","engine_commit":git("rev-parse","HEAD"),
             "tests":[],"mirror":{"status":"not_started"},"policy":{"status":"not_started"},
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
        body=log.read_text(errors="replace")
        m=re.findall(r"Ran (\d+) tests? in",body)
        passed=rc==0 and bool(m) and body.rstrip().endswith("OK")
        summary["tests"].append({"suite":suite,"status":"passed" if passed else "failed",
                                 "tests":int(m[-1]) if m else 0})
        print("PASSED" if passed else "FAILED",suite,flush=True)
        save()
    if any(r["status"]!="passed" for r in summary["tests"]):
        summary["status"]="tests_failed"
        save()
        print("Summary:",out/"summary.json")
        return 1
    # Run the policy independently, so a public-feed outage cannot erase this result.
    try:
        summary["policy"]=scan_policy(out/"policy",env)
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError) as e:
        summary["policy"]={"status":"failed_or_blocked","reason":str(e)[:300]}
    save()
    try:
        require(a.previous.is_file(),"Validated B1 catalog missing")
        archive=(a.archive or out/"cve-baseline.zip").expanduser().resolve()
        require(shutil.disk_usage(out).free>=8*1024**3,"At least 8 GiB free disk required")
        print("CVE baseline: "+BASELINE_URL,flush=True)
        acquire(archive,env)
        r=import_archive(a.previous,archive,out/"catalog.sqlite")
        c=Catalog(out/"catalog.sqlite")
        matches=c.query("advisories",exact="CVE-2021-44228")
        require({"cve-list","nvd:CVE-2021-44228"}<={x["source"] for x in matches["items"]},
                "Cross-source CVE lookup failed")
        require(c.query("weaknesses",exact="CWE-89")["total"]==1,"Prior CWE snapshot lost")
        require(c.query("requirements",exact="v5.0.0-11.4.1")["total"]==1,"Prior ASVS snapshot lost")
        summary["mirror"]=dict(r,status="passed",archive=str(archive),
                               log4shell_sources=sorted(x["source"] for x in matches["items"]))
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError) as e:
        summary["mirror"]={"status":"failed_or_blocked","reason":str(e)[:300],
                           "archive":str(a.archive or out/"cve-baseline.zip")}
    save()
    good=all(summary[k]["status"]=="passed" for k in ("policy","mirror"))
    summary["status"]="foundation_checks_passed" if good else "incomplete"
    summary["remaining"]=["bulk_nvd_enrichment","broader_dependency_intelligence","java_scanner_product_pipeline",
                            "secret_safe_product_integration","unified_agent_dispatch","provider_gateway",
                            "frontend_and_production_acceptance"]
    save()
    print(json.dumps(summary,indent=2))
    print("Summary:",out/"summary.json")
    return 0 if good else 1


if __name__=="__main__":
    raise SystemExit(main())
