"""Public-only CodeQL pilot on the pinned OWASP Java development cohort.

Run on a Linux VPS with an operator-installed official CLI bundle. No target
build or execution, no private repository, no automatic upload. The reduced
source snapshot is deliberately not the complete OWASP application.
"""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
from app.source_evidence import GitEvidence
from app.workspace_recovery import private_dir
from app.review import read_scan
from benchmark.sast_feedback_baseline import load_report,PIN
from benchmark.product_cycle import persist
from app.native_sast_tools import require

def correlate(rows,alerts):
    # Location overlap is an investigation candidate, never semantic equivalence.
    locations={(r["file"],r["line"]) for r in rows}
    overlap=locations & {(a["file"],a["line"]) for a in alerts}
    return {"original_locations":len(locations),"codeql_observations":len(alerts),
            "same_start_location_candidates":len(overlap),"original_locations_without_same_start":len(locations-overlap),
            "codeql_rule_counts":dict(Counter(a["rule"] for a in alerts)),
            "semantic_equivalence":"not_assessed","unmatched_not_false_negatives":True}

def available_memory_mb():
    for line in Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemAvailable:"):
            return int(line.split()[1])//1024
    raise ValueError("Available memory not reported")


def memory_budget(available,ram):
    return ram in (2048,4096) and available>=ram+1024


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("checkout",type=Path)
    p.add_argument("--codeql",type=Path,required=True)
    p.add_argument("--authorize-public-scan",action="store_true",required=True)
    p.add_argument("--ram-mb",type=int,choices=(2048,4096),default=4096)
    p.add_argument("--evidence-root", type=Path)
    a=p.parse_args()
    require(platform.system()=="Linux","Run on Linux VPS")
    codeql=a.codeql.resolve(strict=True)
    require(codeql.is_file() and os.access(codeql,os.X_OK),"Executable CodeQL required")
    os.umask(0o077)
    root=private_dir(a.evidence_root or Path.home()/".penguin-experiments")
    require(shutil.disk_usage(root).free>=15*1024**3,"At least 15 GiB free disk required for this bounded pilot")
    folder=Path(tempfile.mkdtemp(prefix="codeql-public-",dir=root))
    print("Evidence: "+str(folder),flush=True)
    result={"schema":"appsec.codeql-public-pilot.v1","status":"incomplete","commit":PIN,
            "production_approved":False,"automatic_decisions":0,"output":str(folder),"external_publications":0}
    env={k:os.environ[k] for k in ("PATH","HOME","LANG","LC_ALL","TMPDIR","JAVA_HOME") if k in os.environ}
    env.update(GIT_NO_LAZY_FETCH="1",GIT_TERMINAL_PROMPT="0")
    def cmd(name,args):
        with (folder/(name+".log")).open("xb") as log:
            proc=subprocess.run([str(codeql),*args],stdout=log,stderr=subprocess.STDOUT,env=env,timeout=1800)
        require(proc.returncode==0,"CodeQL stage failed: "+name)
    try:
        result["phase"]="resources"
        result["memory_available_mb"]=available_memory_mb()
        result["requested_ram_mb"]=a.ram_mb
        require(memory_budget(result["memory_available_mb"],a.ram_mb),"Insufficient available memory and reserve")
        result["phase"]="source"
        report=load_report()
        source=GitEvidence(a.checkout,PIN)
        snapshot=folder/"source"; snapshot.mkdir(mode=0o700)
        files=[]
        for path in sorted({r["file"] for r in report["findings"]}):
            cite=source.lookup(path,1,1); raw=source._git("cat-file","blob",cite["blob"])
            require(hashlib.sha256(raw).hexdigest()==cite["sha256"],"Source bytes differ")
            target=snapshot/path; target.parent.mkdir(parents=True,exist_ok=True); target.write_bytes(raw)
            files.append({"path":path,"sha256":cite["sha256"]})
        persist(folder,"manifest",{"commit":PIN,"files":files,"scope":"reduced_original_digest_cohort"})
        result["source_files"]=len(files)
        result["phase"]="version"; cmd("version",["version","--format=json"])
        result["phase"]="database"
        cmd("database",["database","create",str(folder/"database"),"--language=java","--build-mode=none",
                        "--source-root="+str(snapshot),"--threads="+str(1 if a.ram_mb==2048 else 2),"--ram="+str(a.ram_mb)])
        result["phase"]="analysis"
        sarif=folder/"codeql.sarif"
        cmd("analysis",["database","analyze",str(folder/"database"),"codeql/java-queries",
                        "--format=sarifv2.1.0","--output="+str(sarif),"--threads="+str(1 if a.ram_mb==2048 else 2),"--ram="+str(a.ram_mb)])
        alerts,receipt=read_scan(sarif)
        # Normalize only paths proved to belong to the exact admitted snapshot.
        known={x["path"] for x in files}; normalized=[]; excluded=0
        from urllib.parse import unquote,urlparse
        for row in alerts:
            uri=row["file"]; parsed=urlparse(uri)
            if parsed.scheme=="file" and not parsed.netloc:
                uri=unquote(parsed.path)
            if uri.startswith(str(snapshot)+"/"):
                uri=uri[len(str(snapshot))+1:]
            if uri in known:
                normalized.append(dict(row,file=uri,tool="codeql"))
            else:
                excluded+=1
        result.update(codeql_artifact=receipt,comparison=correlate(report["findings"],normalized),
                      excluded_outside_cohort=excluded,phase="completed",
                      status="verified_codeql_artifact" if not receipt["issues"] else "codeql_coverage_incomplete")
    except (ValueError,OSError,subprocess.SubprocessError) as exc:
        result["failure_type"]=type(exc).__name__
    result["limitations"]=["reduced_public_cohort_no_full_application_context","no_rule_equivalence_claim",
        "same_line_is_candidate_only","no_independent_accuracy_measure","no_build_mode_may_limit_resolution"]
    persist(folder,"receipt",result); print(json.dumps(result,indent=2))
    return 0 if result["status"]=="verified_codeql_artifact" else 2

if __name__=="__main__":
    raise SystemExit(main())
