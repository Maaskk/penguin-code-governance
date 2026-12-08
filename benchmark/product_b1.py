"""B1 public intelligence snapshot and existing scanner evidence acceptance.

Downloads only documented public catalog data; no credentials, source uploads,
scanner execution or model generation. A new private snapshot per invocation.
"""
import argparse
from collections import Counter
from datetime import datetime,timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from urllib.parse import urlsplit

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from app.vulnerability_catalog import Catalog,CORE,SOURCES,MAX_RAW,build,parse_source,identifier,CVE
from app.vulnerability_metadata import native_semgrep,native_trivy
from app.sqli_audit import read_bound

EXAMPLE="CVE-2021-44228"
EXAMPLE_GHSA="GHSA-jfh8-c2jp-5v3q"
CONFIRMATION_SHA="fc4b7eede97a19cfbf4225955fbe0f3478931cade19f48eb2c2515bcbe7c1c92"
SUITES=("test_provider_preflight","test_vulnerability_catalog","test_vulnerability_metadata",
        "test_catalog_api","test_review","test_severity","test_audit","test_workspace_api","test_integration_api")


def require(ok,msg):
    if not ok:
        raise ValueError(msg)


class CatalogRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        parsed=urlsplit(newurl)
        # Only the release asset CDN is allowed for the fixed ASVS GitHub URL.
        if not (req.full_url==SOURCES["asvs"][1] and parsed.scheme=="https"
                and parsed.hostname in ("release-assets.githubusercontent.com","objects.githubusercontent.com")
                and parsed.port in (None,443) and parsed.username is None and parsed.password is None):
            raise ValueError("Unexpected catalog redirect")
        return super().redirect_request(req,fp,code,msg,headers,newurl)


def download(url):
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),CatalogRedirect())
    req=urllib.request.Request(url,headers={"User-Agent":"Penguin-R1-public-catalog/1",
        "Accept":"*/*"},method="GET")
    with opener.open(req,timeout=45) as r:
        require(r.status==200,"Unexpected source HTTP status")
        raw=r.read(MAX_RAW+1)
        require(0<len(raw)<=MAX_RAW,"Catalog download exceeds size limit")
        return raw


def git(*args):
    return subprocess.check_output(["git","-C",str(ROOT),*args],text=True,timeout=20).strip()


def source_jobs(cves,advisories):
    jobs={name:url for name,(_,url) in SOURCES.items()}
    for cve in cves:
        identifier(cve,CVE)
        jobs["nvd:"+cve]="https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="+cve
        jobs["epss:"+cve]="https://api.first.org/data/v1/epss?cve="+cve
        jobs["osv:"+cve]="https://api.osv.dev/v1/vulns/"+cve
    for ident in advisories:
        identifier(ident,r"[A-Za-z0-9][A-Za-z0-9_.-]{0,159}")
        jobs["osv:"+ident]="https://api.osv.dev/v1/vulns/"+ident
    return jobs


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--fetch-public-catalogs",action="store_true",required=True)
    p.add_argument("--cve",action="append",default=[])
    p.add_argument("--osv",action="append",default=[])
    p.add_argument("--confirmation-artifact",type=Path,default=Path.home()/".penguin-experiments/confirmation-gate.D2j1e5/confirmation/semgrep.json")
    p.add_argument("--trivy-json",type=Path,help="Optional existing trusted local Trivy native JSON; never uploaded")
    a=p.parse_args()
    require(git("branch","--show-current")=="integration/r1-platform" and not git("status","--porcelain","--untracked-files=no"),"Clean integration branch required")
    cves=sorted({EXAMPLE,*a.cve})
    advisories=sorted({EXAMPLE_GHSA,*a.osv})
    require(len(cves)<=3 and len(advisories)<=3,"Bounded public lookups: maximum three CVEs and three OSV IDs")
    jobs=source_jobs(cves,advisories)
    os.umask(0o077)
    parent=Path.home()/".penguin-experiments"
    parent.mkdir(mode=0o700,exist_ok=True)
    out=Path(tempfile.mkdtemp(prefix="product-b1-",dir=parent))
    raw_dir=out/"raw"
    raw_dir.mkdir()
    print("B1 results:",out,flush=True)
    report={"schema":"appsec.product-b1.v1","engine_commit":git("rev-parse","HEAD"),
            "tests":[],"downloads":[],"model_requests":0,"scanner_runs":0,"production_approved":False}
    def save():
        tmp=out/"summary.tmp"
        tmp.write_text(json.dumps(report,indent=2)+"\n")
        tmp.replace(out/"summary.json")
    save()
    env={k:v for k,v in os.environ.items() if k not in {"GROQ_API_KEY","OPENROUTER_API_KEY","GEMINI_API_KEY",
        "GOOGLE_API_KEY","DASHSCOPE_API_KEY","ALIBABA_API_KEY","OPENAI_API_KEY","ANTHROPIC_API_KEY",
        "APPSEC_HOSTED_LEDGER","APPSEC_DOJO_TOKEN","REVIEW_PUBLISH_PASSWORD"}}
    env.update(PYTHONPATH=str(ROOT),APPSEC_HOSTED_OPT_IN="no")
    for suite in SUITES:
        log=out/(suite+".log")
        try:
            with log.open("w") as f:
                code=subprocess.run([sys.executable,"-m","unittest","discover","-s","tests","-p",suite+".py","-v"],
                    cwd=ROOT,env=env,stdout=f,stderr=subprocess.STDOUT,timeout=180).returncode
            import re
            text=log.read_text(errors="replace")
            counts=re.findall(r"Ran (\d+) tests? in",text)
            passed=code==0 and bool(counts) and int(counts[-1])>0 and text.rstrip().endswith("OK")
            r={"suite":suite,"status":"passed" if passed else "failed","tests":int(counts[-1]) if counts else 0,"log":log.name}
        except (OSError,subprocess.SubprocessError):
            r={"suite":suite,"status":"failed","tests":0,"log":log.name}
        report["tests"].append(r)
        save()
        print(r["status"].upper(),suite,r["tests"],flush=True)
    if any(r["status"]!="passed" for r in report["tests"]):
        report["status"]="tests_failed"
        save()
        print("Summary:",out/"summary.json")
        return 1
    inputs={}
    retrieved=datetime.now(timezone.utc).isoformat()
    for name,url in jobs.items():
        r={"name":name,"url":url,"status":"started"}
        report["downloads"].append(r)
        save()
        try:
            raw=download(url)
            path=raw_dir/(name.replace(":","_")+".bin")
            path.write_bytes(raw)
            metadata,_=parse_source(name,raw)
            r.update(metadata,status="parsed",file=path.name)
            inputs[name]=raw
        except (OSError,ValueError,KeyError,TypeError,IndexError,RuntimeError) as e:
            r.update(status="blocked",reason=type(e).__name__)
            if isinstance(e,urllib.error.HTTPError):
                r["http_status"]=e.code
        except Exception as e:
            # A schema mismatch or parse error is a blocked source, not a fake empty catalog.
            r.update(status="blocked",reason=type(e).__name__)
        save()
        print(r["status"].upper(),name,r.get("count",""),flush=True)
    if set(CORE)<=set(inputs):
        try:
            report["catalog"]=build(out/"catalog.sqlite",inputs,retrieved)
            c=Catalog(out/"catalog.sqlite")
            lookups={}
            for kind,ident in (("weaknesses","CWE-89"),("weaknesses","CWE-328"),
                               ("requirements","v5.0.0-11.4.1"),("kev",EXAMPLE),
                               ("advisories",EXAMPLE),("epss",EXAMPLE),("osv",EXAMPLE_GHSA)):
                query=c.query(kind,exact=ident)
                lookups[kind+":"+ident]={"status":query["status"],"records":query["total"]}
            report["lookups"]=lookups
            require(all(lookups[k]["status"]=="found" for k in ("weaknesses:CWE-89","weaknesses:CWE-328",
                "requirements:v5.0.0-11.4.1","kev:"+EXAMPLE)),"Core lookup failed")
            # Record agreement between advisory sources without asserting local applicability.
            osv=c.query("osv",exact=EXAMPLE_GHSA)
            if osv["items"]:
                report["example_osv_alias_matches"]=EXAMPLE in osv["items"][0]["aliases"]
            report["catalog_status"]="built"
        except (OSError,ValueError,TypeError,KeyError,IndexError) as e:
            report["catalog_status"]="failed"
            report["catalog_error"]=type(e).__name__
    else:
        report["catalog_status"]="blocked_core_sources"
    save()
    try:
        raw=read_bound(a.confirmation_artifact,MAX_RAW,CONFIRMATION_SHA)
        rows=native_semgrep(json.loads(raw),CONFIRMATION_SHA)
        require(len(rows)==125,"Unexpected confirmation observation count")
        (out/"archived-semgrep-metadata.json").write_text(json.dumps(rows,indent=2)+"\n")
        report["archived_scanner"]={"status":"normalized","artifact_sha256":CONFIRMATION_SHA,
            "observations":len(rows),"with_explicit_metadata":sum(bool(r["vulnerability_metadata"]) for r in rows),
            "identifiers":dict(Counter(f["kind"] for r in rows for f in r["vulnerability_metadata"])),
            "fresh_scan":False}
    except (OSError,ValueError,KeyError,TypeError) as e:
        report["archived_scanner"]={"status":"blocked","reason":type(e).__name__}
    if a.trivy_json:
        try:
            raw=read_bound(a.trivy_json,MAX_RAW)
            sha=hashlib.sha256(raw).hexdigest()
            rows=native_trivy(json.loads(raw),sha)
            (out/"trivy-package-metadata.json").write_text(json.dumps(rows,indent=2)+"\n")
            report["trivy_json"]={"status":"normalized","observations":len(rows),"artifact_sha256":sha}
        except (OSError,ValueError,KeyError,TypeError) as e:
            report["trivy_json"]={"status":"blocked","reason":type(e).__name__}
    else:
        report["trivy_json"]={"status":"not_requested"}
    good=(report["catalog_status"]=="built" and all(r["status"]=="parsed" for r in report["downloads"])
          and report["archived_scanner"]["status"]=="normalized" and report.get("example_osv_alias_matches") is True
          and report["trivy_json"]["status"]!="blocked")
    report["status"]="b1_foundation_checks_passed" if good else "b1_incomplete"
    report["limitations"]=["targeted_advisories_not_full_cve_database","catalog_not_detection_coverage",
        "native_trivy_fixture_only_unless_provided","api_fixture_in_process_not_deployed",
        "tool_inventory_not_unified_dispatch","no_automatic_compliance_verdict"]
    save()
    print(json.dumps(report,indent=2))
    print("Summary:",out/"summary.json")
    return 0 if good else 1


if __name__=="__main__":
    raise SystemExit(main())
