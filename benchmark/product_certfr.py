"""Extend the accepted bulk snapshot with CERT-FR; optional bounded OSV shards."""
import argparse
from datetime import datetime,timezone
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
import urllib.error

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from app import certfr
from app.bulk_intelligence import import_sources,osv_rows
from app.vulnerability_catalog import Catalog,canonical,digest,require
from benchmark.product_b2_intelligence import acquire

PREVIOUS=Path.home()/".penguin-experiments/product-b2-intelligence-5fegi0fb/catalog.sqlite"
EXPECTED="4b79b79d4c3e046b546b19d4e3e6e305cd663a38ddb82cfb07f0c0bee768014d"
SUITES=("test_certfr","test_bulk_intelligence","test_vulnerability_catalog","test_catalog_api","test_vulnerability_metadata")
ECOSYSTEMS=("PyPI","npm","Maven","Go","crates.io","NuGet","Packagist","RubyGems")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        # Official host may migrate between these two exact public hostnames.
        from urllib.parse import urlsplit
        p=urlsplit(newurl)
        old=urlsplit(req.full_url)
        require(p.scheme=="https" and p.hostname in ("www.cert.cyber.gouv.fr","cert.cyber.gouv.fr")
                and p.port in (None,443) and not p.username and not p.password and
                p.path==old.path and not p.query and not p.fragment,"Unexpected CERT-FR redirect")
        return super().redirect_request(req,fp,code,msg,headers,newurl)


def fetch(url,limit):
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    request=urllib.request.Request(url,headers={"Accept":"application/json","User-Agent":"Penguin-Intel/1.0"})
    with opener.open(request,timeout=25) as r:
        require(r.status==200)
        raw=r.read(limit+1)
    require(0<len(raw)<=limit,"CERT-FR response exceeds limit")
    return raw


def now():
    return datetime.now(timezone.utc).isoformat()


def capture(kind,count,folder):
    raw=fetch(certfr.url(kind),certfr.MAX_INDEX)
    (folder/(kind+"-index.json")).write_bytes(raw)
    rows=certfr.index(raw,kind)
    selected=sorted(rows,key=lambda x:(rows[x]["modified"],x),reverse=True)
    if count:
        selected=selected[:count]
    captured={}
    failed={}
    for i,ident in enumerate(selected,1):
        # Modest rate; no automatic retry, stop remaining requests on rate limit.
        time.sleep(0.35)
        try:
            raw_detail=fetch(certfr.url(kind,ident,detail=True),certfr.MAX_DETAIL)
            certfr.detail(raw_detail,rows[ident])
            (folder/(ident+".json")).write_bytes(raw_detail)
            captured[ident]=digest(raw_detail)
        except (OSError,ValueError,TypeError,KeyError) as e:
            failed[ident]=type(e).__name__
            if isinstance(e,urllib.error.HTTPError) and e.code in (429,503):
                failed.update({x:"not_attempted_after_service_limit" for x in selected[i:]})
                break
        if i%25==0:
            print(kind,"details attempted",i,"/",len(selected),flush=True)
    m={"schema":"appsec.certfr-capture.v1","kind":kind,"retrieved_at":now(),
       "index_sha256":digest(raw),"selected":selected,"captured":captured,"failed":failed}
    path=folder/(kind+"-manifest.json")
    path.write_text(canonical(m))
    return {"name":"certfr:"+kind,"kind":"certfr","path":path,"url":certfr.url(kind),
            "retrieved_at":m["retrieved_at"],"minimum":1,
            "rows":lambda meta,p=path:certfr.manifest_rows(p,meta)}, {
            "kind":kind,"index_records":len(rows),"selected_details":len(selected),
            "captured_details":len(captured),"failed_details":len(failed),
            "detail_scope":"all" if len(selected)==len(rows) else "bounded_recent"}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--fetch-certfr",action="store_true",required=True)
    p.add_argument("--previous",type=Path,default=PREVIOUS)
    p.add_argument("--avis-details",type=int,default=200,help="Recent detail count; 0 = entire index")
    p.add_argument("--alert-details",type=int,default=100,help="Recent detail count; 0 = entire index")
    p.add_argument("--osv-ecosystems",nargs="+",choices=ECOSYSTEMS,default=[])
    a=p.parse_args()
    require(0<=a.avis_details<=10000 and 0<=a.alert_details<=10000)
    require(len(set(a.osv_ecosystems))==len(a.osv_ecosystems))
    def git(*args):
        return subprocess.check_output(["git","-C",str(ROOT),*args],text=True,timeout=20).strip()
    require(git("branch","--show-current")=="integration/r1-platform" and not git("status","--porcelain","--untracked-files=no"),"Clean integration branch required")
    os.umask(0o077)
    prior=Catalog(a.previous).sources()
    require(prior["snapshot"]==EXPECTED,"Use the accepted partial bulk snapshot; no silent replacement")
    require(shutil.disk_usage(a.previous.parent).free>=6*1024**3,"At least 6 GiB free disk required")
    out=Path(tempfile.mkdtemp(prefix="product-certfr-",dir=a.previous.parent.parent))
    folder=out/"raw";folder.mkdir()
    print("Results:",out,flush=True)
    report={"schema":"appsec.certfr-intelligence.v1","engine_commit":git("rev-parse","HEAD"),
            "tests":[],"captures":[],"osv_downloads":[],"model_requests":0,"production_approved":False}
    def save():
        tmp=out/"summary.tmp"
        tmp.write_text(json.dumps(report,indent=2)+"\n")
        tmp.replace(out/"summary.json")
    save()
    # Use minimal environment: no API tokens or shell credentials forwarded.
    env={k:v for k,v in os.environ.items() if k in {"PATH","HOME","LANG","LC_ALL","LC_CTYPE","TMPDIR",
         "SSL_CERT_FILE","SSL_CERT_DIR","CURL_CA_BUNDLE","REQUESTS_CA_BUNDLE","SYSTEMROOT"}}
    env.update(PYTHONPATH=str(ROOT),APPSEC_HOSTED_OPT_IN="no")
    for suite in SUITES:
        log=out/(suite+".log")
        with log.open("w") as f:
            rc=subprocess.run([sys.executable,"-m","unittest","discover","-s","tests","-p",suite+".py","-v"],
                               cwd=ROOT,env=env,stdout=f,stderr=subprocess.STDOUT,timeout=180).returncode
        body=log.read_text(errors="replace")
        m=re.findall(r"Ran (\d+) tests? in",body)
        good=rc==0 and bool(m) and int(m[-1])>0 and body.rstrip().endswith("OK")
        report["tests"].append({"suite":suite,"status":"passed" if good else "failed","tests":int(m[-1]) if m else 0,"log":log.name})
        print("PASSED" if good else "FAILED",suite,flush=True)
        save()
    if any(x["status"]!="passed" for x in report["tests"]):
        report["status"]="tests_failed";save();return 1
    jobs=[]
    for kind,count in (("avis",a.avis_details),("alerte",a.alert_details)):
        try:
            job,status=capture(kind,count,folder)
            jobs.append(job)
            report["captures"].append(dict(status,status="captured"))
        except (OSError,ValueError,KeyError,TypeError) as e:
            report["captures"].append({"kind":kind,"status":"failed","reason":type(e).__name__})
        save()
    for ecosystem in a.osv_ecosystems:
        url="https://storage.googleapis.com/osv-vulnerabilities/"+ecosystem+"/all.zip"
        path=folder/("osv-"+ecosystem+".zip")
        r={"ecosystem":ecosystem}
        try:
            require(shutil.disk_usage(out).free>=4*1024**3,"Insufficient disk for OSV shard")
            acquire(url,path,512*1024**2,env)
            jobs.append({"name":"osv-ecosystem:"+ecosystem,"kind":"osv","url":url,"path":path,"minimum":1,
                         "retrieved_at":now(),"rows":lambda meta,p=path:osv_rows(p,meta)})
            r.update(status="downloaded",bytes=path.stat().st_size)
        except (OSError,ValueError,subprocess.SubprocessError) as e:
            r.update(status="failed",reason=type(e).__name__)
        report["osv_downloads"].append(r);save()
        print(ecosystem,r["status"],flush=True)
    report["catalog"]=import_sources(a.previous,out/"catalog.sqlite",jobs,expected_snapshot=EXPECTED)
    c=Catalog(out/"catalog.sqlite")
    report["lookups"]={"certfr_records":c.query("certfr")["total"],
        "certfr_log4shell_links":c.related("certfr","CVE-2021-44228")["total"],
        "log4shell_sources":[x["source"] for x in c.query("advisories",exact="CVE-2021-44228")["items"]],
        "osv_log4shell_links":c.related("osv","CVE-2021-44228")["total"]}
    imported=report["catalog"]["sources"]
    cert_ok=(len(report["captures"])==2 and all(x["status"]=="captured" and x["captured_details"]>0 and
        x["failed_details"]==0 for x in report["captures"]) and
        sum(x["name"].startswith("certfr:") and x["status"]=="imported" for x in imported)==2)
    osv_ok=(len(report["osv_downloads"])==len(a.osv_ecosystems) and all(x["status"]=="downloaded" for x in report["osv_downloads"])
        and sum(x["name"].startswith("osv-ecosystem:") and x["status"]=="imported" for x in imported)==len(a.osv_ecosystems))
    report["status"]="selected_scope_checks_passed" if cert_ok and osv_ok else "incomplete"
    report["limitations"]=["index_only_for_unfetched_certfr_details","public_cve_relationship_not_local_applicability",
                           "osv_ecosystem_shards_not_full_global_mirror","no_nvd_redownload",
                           "guides_and_recyf_not_imported","no_live_deployment"]
    save();print(json.dumps(report,indent=2));print("Summary:",out/"summary.json")
    return 0 if cert_ok and osv_ok else 1

if __name__=="__main__":
    raise SystemExit(main())
