"""One bulk-intelligence gate: NVD annual feeds, EPSS, CAPEC and global OSV archive."""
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

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from app.bulk_intelligence import NVD,EPSS,CAPEC,OSV,nvd_meta,nvd_rows,epss_rows,capec_rows,osv_rows,import_sources,BASELINE
from app.vulnerability_catalog import Catalog,require

SUITES=("test_bulk_intelligence","test_vulnerability_catalog","test_cve_mirror","test_catalog_api","test_vulnerability_metadata")


def acquire(url,path,limit,env):
    require(not path.exists() and not path.is_symlink(),"New raw download path required")
    tmp=path.with_suffix(path.suffix+".partial")
    subprocess.run(["curl","-q","--fail","--location","--proto","=https","--proto-redir","=https",
                    "--connect-timeout","30","--max-time","1800","--max-filesize",str(limit),
                    "--silent","--show-error","--output",str(tmp),url],env=env,check=True,timeout=1810)
    require(0<tmp.stat().st_size<=limit,"Unexpected raw file size")
    tmp.rename(path)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--fetch-public-feeds",action="store_true",required=True)
    p.add_argument("--previous",type=Path,default=Path.home()/".penguin-experiments/product-b2-foundation-23_whk3k/catalog.sqlite")
    p.add_argument("--raw-cache",type=Path,help="Reuse NVD gzip/META pairs only when new upstream META matches")
    a=p.parse_args()
    def git(*args):
        return subprocess.check_output(["git","-C",str(ROOT),*args],text=True,timeout=20).strip()
    require(git("branch","--show-current")=="integration/r1-platform" and not git("status","--porcelain","--untracked-files=no"),"Clean integration branch required")
    os.umask(0o077)
    parent=Path.home()/".penguin-experiments"
    require(shutil.disk_usage(parent).free>=12*1024**3,"At least 12 GiB free disk required")
    out=Path(tempfile.mkdtemp(prefix="product-b2-intelligence-",dir=parent))
    raw=out/"raw"
    raw.mkdir()
    print("Results:",out,flush=True)
    prior=Catalog(a.previous).sources()
    require(any(s["name"]=="cve-list" and s["count"]==440277 for s in prior["sources"]),"Accepted CVE foundation required")
    summary={"schema":"appsec.product-b2-intelligence.v1","engine_commit":git("rev-parse","HEAD"),
             "tests":[],"downloads":[],"model_requests":0,"production_approved":False}
    def save():
        tmp=out/"summary.tmp"
        tmp.write_text(json.dumps(summary,indent=2)+"\n")
        tmp.replace(out/"summary.json")
    save()
    env={k:v for k,v in os.environ.items() if k not in {"GROQ_API_KEY","OPENROUTER_API_KEY","GEMINI_API_KEY",
        "GOOGLE_API_KEY","DASHSCOPE_API_KEY","ALIBABA_API_KEY","OPENAI_API_KEY","ANTHROPIC_API_KEY",
        "APPSEC_DOJO_TOKEN","APPSEC_HOSTED_LEDGER","REVIEW_PUBLISH_PASSWORD"}}
    env.update(PYTHONPATH=str(ROOT),APPSEC_HOSTED_OPT_IN="no")
    for suite in SUITES:
        log=out/(suite+".log")
        with log.open("w") as f:
            rc=subprocess.run([sys.executable,"-m","unittest","discover","-s","tests","-p",suite+".py","-v"],
                cwd=ROOT,env=env,stdout=f,stderr=subprocess.STDOUT,timeout=180).returncode
        body=log.read_text(errors="replace")
        m=re.findall(r"Ran (\d+) tests? in",body)
        passed=rc==0 and bool(m) and int(m[-1])>0 and body.rstrip().endswith("OK")
        summary["tests"].append({"suite":suite,"status":"passed" if passed else "failed","tests":int(m[-1]) if m else 0,"log":log.name})
        print("PASSED" if passed else "FAILED",suite,flush=True)
        save()
    if any(r["status"]!="passed" for r in summary["tests"]):
        summary["status"]="tests_failed"
        save()
        print("Summary:",out/"summary.json")
        return 1
    jobs=[]
    # Fixed scope through current calendar year; 2002 includes earlier CVE years.
    for year in range(2002,2027):
        name="nvd-bulk:"+str(year)
        url=NVD+str(year)
        path=raw/(str(year)+".json.gz")
        metapath=raw/(str(year)+".meta")
        status={"name":name,"status":"started"}
        summary["downloads"].append(status)
        save()
        try:
            acquire(url+".meta",metapath,16384,env)
            meta=nvd_meta(metapath.read_bytes())
            cache=a.raw_cache/path.name if a.raw_cache else None
            if cache and cache.is_file() and not cache.is_symlink() and (a.raw_cache/metapath.name).is_file() and (a.raw_cache/metapath.name).read_bytes()==metapath.read_bytes():
                shutil.copyfile(cache,path)
            else:
                acquire(url+".json.gz",path,meta["compressed_size"],env)
            jobs.append({"name":name,"kind":"advisories","url":url+".json.gz","path":path,
                         "retrieved_at":datetime.now(timezone.utc).isoformat(),"minimum":1,"meta":meta,
                         "rows":lambda receipt,p=path,m=meta,y=year:nvd_rows(p,m,y)})
            status.update(status="downloaded",compressed_bytes=path.stat().st_size)
        except (OSError,ValueError,subprocess.SubprocessError) as e:
            status.update(status="failed",reason=type(e).__name__)
        print(name,status["status"],flush=True)
        save()
    for name,kind,url,filename,limit,minimum,parser in (
        ("epss-bulk","epss",EPSS,"epss.csv.gz",128*1024**2,200000,epss_rows),
        ("capec","attack_patterns",CAPEC,"capec.zip",32*1024**2,559,capec_rows),
        ("osv-bulk","osv",OSV,"osv-all.zip",4*1024**3,10000,osv_rows)):
        status={"name":name,"status":"started"}
        summary["downloads"].append(status)
        save()
        path=raw/filename
        try:
            acquire(url,path,limit,env)
            jobs.append({"name":name,"kind":kind,"url":url,"path":path,"minimum":minimum,
                         "retrieved_at":datetime.now(timezone.utc).isoformat(),
                         "rows":lambda receipt,p=path,parse=parser:parse(p,receipt)})
            status.update(status="downloaded",compressed_bytes=path.stat().st_size)
        except (OSError,ValueError,subprocess.SubprocessError) as e:
            status.update(status="failed",reason=type(e).__name__)
        print(name,status["status"],flush=True)
        save()
    try:
        summary["catalog"]=import_sources(a.previous,out/"catalog.sqlite",jobs,expected_snapshot=prior["snapshot"])
        c=Catalog(out/"catalog.sqlite")
        exact=c.query("advisories",exact="CVE-2021-44228")
        alias=c.related("osv","CVE-2021-44228")
        capec=c.related("attack_patterns","CWE-89")
        summary["lookups"]={"log4shell_sources":[r["source"] for r in exact["items"]],
                            "osv_alias_count":alias["total"],"sql_injection_related_patterns":capec["total"],
                            "epss_log4shell_sources":[r["source"] for r in c.query("epss",exact="CVE-2021-44228")["items"]]}
        imported=summary["catalog"]["sources"]
        good=(len(imported)==28 and all(r["status"] in ("imported","unchanged") for r in imported) and
              {"cve-list","nvd-bulk:2021"}<=set(summary["lookups"]["log4shell_sources"]) and alias["total"]>0 and capec["total"]>0 and
              "epss-bulk" in summary["lookups"]["epss_log4shell_sources"])
    except (OSError,ValueError,KeyError,TypeError) as e:
        summary["catalog_error"]=type(e).__name__
        good=False
    summary["status"]="bulk_intelligence_checks_passed" if good else "incomplete"
    save()
    print(json.dumps(summary,indent=2))
    print("Summary:",out/"summary.json")
    return 0 if good else 1

if __name__=="__main__":
    raise SystemExit(main())
