"""Accept current opt-in R3 worker against fixtures and sealed scanner bundles.

No scanner invocation, model, DefectDojo request, workspace publication, or
new catalog acquisition. Archived operational inputs are synthetic, not the
private PR; an unknown assessment is not a failed test or a clean result.
"""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from app.trusted_pr import worker_environment
from app.workspace_recovery import private_dir,private_file,file_identity
from benchmark.intelligence_preview import child_dependencies,materialize,verify_archive
from benchmark.next_acceptance import SUITES,failure
from benchmark.product_cycle import persist,read_doc,revision
from benchmark.release_rehearsal import ROOT,git


def require(ok,message):
    if not ok:
        raise ValueError(message)


def replay(folder,operational,catalog,*,aliases=False,osv_archive=None):
    from benchmark.intelligence_bundle_matrix import accepted_reports
    from app.product_runtime import run,hashfile,runtime_hash
    from app.product_receipt import build,validate
    from app.product_intelligence_runtime import POLICY
    folder=private_dir(folder)
    operational=private_dir(operational)
    reports,pipeline=accepted_reports(operational)
    physical=reports["introduced"][1]["catalog_sha256"]
    require(hashfile(catalog)==physical,"Sealed catalog bytes differ")
    roles={}
    for role,(report,old,_) in reports.items():
        path=operational/"job"/("review_"+role)
        result=run(path/"ordinary/bundle.zip",catalog,folder/(role+".sqlite"),
                   report["repo"],report["commit"],secret_bundle=path/"restricted/bundle.zip",
                   intelligence=True,aliases=aliases,osv_archive=osv_archive)
        require(result["status"]=="review_ready" and result["model_requests"]==0
                and result["fresh_scanner_runs"]==0 and result["contract"]["catalog_sha256"]==physical
                and result["contract"]["snapshot"]==old["snapshot"]
                and result["contract"]["runtime_sha256"]==runtime_hash(intelligence=True),
                "R3 worker did not complete")
        out=result["outputs"]
        evidence=out["A3_investigate"]["dependency_intelligence"]
        queue=out["A4_review"]["queue"]
        require(out["A4_review"]["automatic_decisions"]==0 and all(row["decision"] is None for row in queue)
                and {row["case"]:row["dependency_intelligence"] for row in queue if "dependency_intelligence" in row}==evidence
                and all(x["review_required"] is True and x["applicability"]=="not_assessed" for x in evidence.values()),
                "A4 dependency evidence differs")
        new=build(result)
        validate(new,report)
        v2=build(result,intelligence=True)
        validate(v2,report)
        persist(folder,role+"-intelligence",v2)
        require(new["receipt"]["report_binding"]==old["report_binding"],"Original report binding changed")
        completed=[x for x in evidence.values() if x["status"]=="verified_assessment"]
        require(completed and all(x["policy"]==POLICY and x["as_of"] is None for x in completed),
                "No nonempty exact R3 assessments")
        roles[role]={"selected_cases":len(queue),"dependency_cases":len(evidence),
                     "verified_assessments":len(completed),
                     "assessment_status_counts":dict(Counter(x["aggregate"] for x in completed)),
                     "tool_status_counts":dict(Counter(x["status"] for x in evidence.values())),
                     "exact_catalog_records":sum(x.get("selection",{}).get("exact_records",x["catalog_records"]) for x in completed),
                     "accepted_alias_records":sum(x.get("selection",{}).get("accepted_alias_records",0) for x in completed),
                     "source_status_counts":dict(sum((Counter(x.get("selection",{}).get("source_status_counts",{})) for x in completed),Counter())),
                     "archive_proven_absent_withdrawals":sum(x.get("selection",{}).get("withdrawal_recovery",{}).get("verified_absent",0) for x in completed),
                     "withdrawal_archives_unavailable":sum(x.get("selection",{}).get("withdrawal_recovery",{}).get("archive_unavailable",0) for x in completed),
                     "explicit_withdrawals_preserved":sum(x.get("selection",{}).get("withdrawal_recovery",{}).get("explicit_withdrawal_preserved",0) for x in completed),
                     "reason_counts":dict(sum((Counter(x["reason_counts"]) for x in completed),Counter())),
                     "a4_evidence_matched":True,"product_receipt_v1_valid":True,"product_receipt_v2_valid":True,
                     "automatic_decisions":0}
    require(accepted_reports(operational)==(reports,pipeline) and hashfile(catalog)==physical,
            "Historical scanner or catalog evidence changed")
    result={"schema":"appsec.r3-worker-replay.v1","status":"verified_archived_worker_replay",
            "roles":roles,"original_evidence_unchanged":True,"scanner_invocations":0,
            "model_requests":0,"external_writes":0,"automatic_decisions":0,
            "production_approved":False,"limitations":["synthetic_archived_scanner_artifacts",
            "source_declared_one_hop_osv_aliases" if aliases else "exact_advisory_ids_only",
            "no_workspace_r3_publication","no_exploitability_verdict"]}
    persist(folder,"receipt",result)
    return result


BASELINE="06c60c0038c351be79ad1f075db0a5da16cbadbb"


def baseline(folder,operational):
    """Recheck the accepted exact-ID checkpoint, never overwrite it."""
    from benchmark.intelligence_bundle_matrix import accepted_reports
    from app.product_receipt import validate
    folder=private_dir(folder)
    receipt=read_doc(folder/"receipt.json")
    require(receipt["schema"]=="appsec.r3-worker-acceptance.v1"
            and receipt["engine_commit"]==BASELINE and receipt["status"]=="verified_r3_worker_workspace"
            and receipt["tests_total"]==146 and receipt["suites_passed"]==18
            and receipt["failed_suites"]==[] and receipt["production_approved"] is False
            and receipt["archive"]==verify_archive(folder/"source",BASELINE)
            and receipt["replay"]==read_doc(folder/"replay/receipt.json")
            and receipt["workspace"]==read_doc(folder/"workspace/receipt.json"),
            "Exact-ID baseline differs")
    reports,_=accepted_reports(operational)
    docs={}; files={}
    for path in (folder/"receipt.json",folder/"replay/receipt.json",folder/"workspace/receipt.json"):
        files[path]=file_identity(private_file(path))
    for role,(report,old,_) in reports.items():
        path=private_file(folder/"replay"/(role+"-intelligence.json"))
        doc=read_doc(path)
        body,_=validate(doc,report)
        evidence=[r["dependency_intelligence"] for r in body["cases"] if "dependency_intelligence" in r]
        require(body["report_binding"]==old["report_binding"] and body["catalog_sha256"]==old["catalog_sha256"]
                and body["snapshot"]==old["snapshot"] and len(evidence)==10
                and all(x["status"]=="verified_assessment" and x["aggregate"]=="unknown"
                        and x["catalog_records"]==2 and "selection" not in x for x in evidence)
                and receipt["replay"]["roles"][role]["assessment_status_counts"]=={"unknown":10}
                and receipt["workspace"]["roles"][role]["cases"]==10,
                "Historical case evidence differs")
        docs[role]=doc;files[path]=file_identity(path)
    return docs,files


def compare(baseline_docs,receipts,operational):
    from benchmark.intelligence_bundle_matrix import accepted_reports
    from app.product_receipt import validate
    reports,_=accepted_reports(operational)
    result={}
    for role,(report,_,_) in reports.items():
        previous=baseline_docs[role]
        current=read_doc(receipts/(role+"-intelligence.json"))
        validate(current,report)
        old={r["id"]:r["dependency_intelligence"] for r in previous["receipt"]["cases"] if "dependency_intelligence" in r}
        new={r["id"]:r["dependency_intelligence"] for r in current["receipt"]["cases"] if "dependency_intelligence" in r}
        require(set(old)==set(new) and all(previous["receipt"][k]==current["receipt"][k] for k in
                   ("repo","commit","report_binding","catalog_sha256","snapshot","bundle_sha256")),
                "Comparison changed scanner or catalog identity")
        states=Counter()
        source_states=Counter()
        accepted=0
        for key,row in new.items():
            status=row.get("aggregate",row["status"])
            states[status]+=1
            if row["status"]=="verified_assessment":
                selection=row["selection"]
                require(selection["exact_records"]==old[key]["catalog_records"],"Exact evidence lost")
                accepted+=selection["accepted_alias_records"]
                source_states.update(selection["source_status_counts"])
        result[role]={"same_cases":len(old),"before":{"unknown":len(old)},"after":dict(states),
                      "accepted_alias_records":accepted,"source_status_counts":dict(source_states),
                      "unknown_withdrawn_or_conflicting_sources_not_suppressed":True}
    return result


def workspace_replay(folder,operational,receipts,*,baseline_docs=None):
    """In-process authenticated publication of the actual synthetic replay outputs."""
    from unittest.mock import patch
    from benchmark.intelligence_bundle_matrix import accepted_reports
    from app.product_receipt import validate
    sys.path[:0]=[str(ROOT/"app"),str(ROOT/"deploy")]
    from fastapi.testclient import TestClient
    import store
    from accounts import provision
    from server import app
    reports,pipeline=accepted_reports(operational)
    repo=reports["introduced"][0]["repo"]
    password="disposable-r3-workspace-fixture-password"
    summaries={}
    with patch.object(store,"DB",folder/"workspace.sqlite"),patch.dict(os.environ,
            PENGUIN_AUTH="accounts",REVIEW_ENGINE_PUBLISHERS="publisher,reader,other"):
        provision("publisher","reviewer",password,[repo])
        provision("reader","viewer",password,[repo])
        provision("other","reviewer",password,["unrelated/repo"])
        with TestClient(app,base_url="http://localhost") as client:
            for role,(report,old,old_digest) in reports.items():
                previous={"sha256":old_digest,"receipt":old}
                current=read_doc(receipts/(role+"-intelligence.json"))
                validate(previous,report);validate(current,report)
                key=store.publish(report)
                endpoint="/api/workspace/"+key+"/product-reviews"
                def post(value,user="publisher"):
                    return client.post(endpoint,json=value,auth=(user,password))
                require(post(previous).status_code==200 and post(current,"reader").status_code==403
                        and post(current,"other").status_code==404,"Publisher boundary differs")
                if baseline_docs is not None:
                    require(post(baseline_docs[role]).status_code==200,"Historical v2 publication failed")
                first=post(current)
                require(first.status_code==200 and post(current).json()==first.json(),
                        "R3 publication or replay failed")
                response=client.get(endpoint,auth=("reader",password))
                require(response.status_code==200 and client.get(endpoint,auth=("other",password)).status_code==404,
                        "Reader scope boundary differs")
                items=response.json()["items"]
                require(response.json()["total"]==(3 if baseline_docs is not None else 2)
                        and items[0]["receipt_sha256"]==current["sha256"]
                        and items[-1]["receipt_sha256"]==old_digest
                        and all("dependency_intelligence" not in row for row in items[-1]["cases"]),
                        "Historical receipt compatibility differs")
                if baseline_docs is not None:
                    require(items[1]["receipt_sha256"]==baseline_docs[role]["sha256"],"Historical v2 differs")
                expected={row["id"]:row["dependency_intelligence"] for row in current["receipt"]["cases"]
                          if "dependency_intelligence" in row}
                actual={row["id"]:row["dependency_intelligence"] for row in items[0]["cases"]
                        if "dependency_intelligence" in row}
                require(actual==expected and len(actual)>0,"Published intelligence differs")
                summaries[role]={"cases":len(actual),"v1_preserved":True,"v2_readable":True,
                                  "idempotent":True,"cross_scope_denied":True,"viewer_write_denied":True,
                                  "historical_v2_preserved":baseline_docs is not None}
            with store.database() as db:
                require(db.execute("SELECT count(*) FROM events").fetchone()[0]==0,
                        "Receipt publication created human decisions")
    require(accepted_reports(operational)==(reports,pipeline),"Original operational evidence changed")
    return {"status":"verified_in_process_workspace","roles":summaries,"automatic_decisions":0,
            "external_writes":0,"production_approved":False}


def discover_archive(catalog):
    from app.legacy_osv import discover
    from app.vulnerability_catalog import Catalog
    return discover(Catalog(catalog),Path.home()/".penguin-experiments")


def accept(folder,python,operational,catalog,*,alias_baseline=None,osv_archive=None):
    candidate=revision()
    result={"schema":"appsec.r3-worker-acceptance.v1","engine_commit":candidate,
            "status":"incomplete","output":str(folder),"production_approved":False}
    baseline_docs=None; prior_files={}
    if alias_baseline is not None:
        baseline_docs,prior_files=baseline(alias_baseline,operational)
    python=Path(python).absolute()
    require(all(x["matches"] for x in child_dependencies(python).values()),"R3 pins differ")
    stage=folder/"source"
    materialize(git(ROOT,"archive","--format=tar",candidate),stage)
    result["archive"]=verify_archive(stage,candidate)
    temp=folder/"tmp";temp.mkdir(mode=0o700)
    rows=[]
    with worker_environment():
        env=dict(os.environ,PYTHONPATH=str(stage),TMPDIR=str(temp),PYTHONDONTWRITEBYTECODE="1")
        for suite in (*SUITES,"test_admitted_intelligence","test_product_r3_runtime"):
            print("R3 WORKER "+suite,file=sys.stderr,flush=True)
            log=folder/(suite+".log")
            with log.open("xb") as stream:
                try:
                    rc=subprocess.run([str(python),"-m","unittest","discover","-s","tests",
                                       "-p",suite+".py","-v"],cwd=stage,env=env,stdout=stream,
                                       stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL,
                                       timeout=240,check=False).returncode
                except subprocess.TimeoutExpired:
                    rc=124
            require(log.stat().st_size<=4*1024*1024,"Test log exceeds budget")
            body=log.read_text(errors="replace")
            counts=re.findall(r"Ran (\d+) tests? in",body)
            tests=int(counts[-1]) if counts else 0
            rows.append({"suite":suite,"tests":tests,"passed":rc==0 and tests>0 and
                         body.rstrip().endswith("\nOK"),"exit_code":rc})
        result["tests_total"]=sum(x["tests"] for x in rows)
        result["suites_passed"]=sum(x["passed"] for x in rows)
        result["suites_total"]=len(rows)
        result["suites"]=rows
        result["failed_suites"]=[x["suite"] for x in rows if not x["passed"]]
        if result["tests_total"]!=152 or result["failed_suites"]:
            result["replay"]={"status":"blocked"}
            return result
        output=folder/"replay";output.mkdir(mode=0o700)
        log=folder/"replay.log"
        with log.open("xb") as stream:
            rc=subprocess.run([str(python),"-m","benchmark.r3_worker_acceptance",
                               "--replay-output",str(output),"--operational",str(Path(operational).absolute()),
                               "--catalog",str(Path(catalog).absolute()),"--authorize-r3-worker"]+
                              (["--alias-baseline",str(Path(alias_baseline).absolute())] if alias_baseline is not None else [])+
                              ([arg for path in osv_archive for arg in ("--osv-archive",str(Path(path).absolute()))] if osv_archive is not None else []),
                              cwd=stage,env=env,stdout=stream,stderr=subprocess.STDOUT,
                              stdin=subprocess.DEVNULL,timeout=1800,check=False).returncode
        if rc:
            result["replay"]={"status":"incomplete","exit_code":rc,"log":str(log)}
            return result
        value=read_doc(output/"receipt.json")
        require(value["status"]=="verified_archived_worker_replay" and value["production_approved"] is False
                and value["original_evidence_unchanged"] is True
                and all(value[k]==0 for k in ("scanner_invocations","model_requests","external_writes","automatic_decisions")),
                "R3 replay receipt differs")
        result["replay"]=value
    workspace=folder/"workspace";workspace.mkdir(mode=0o700)
    try:
        if baseline_docs is not None:
            result["comparison"]=compare(baseline_docs,output,Path(operational).absolute())
        result["workspace"]=workspace_replay(workspace,Path(operational).absolute(),output,baseline_docs=baseline_docs)
    except Exception as exc:
        result["workspace"]=failure(exc)
        return result
    persist(workspace,"receipt",result["workspace"])
    require(revision()==candidate and all(file_identity(p)==v for p,v in prior_files.items()),
            "Current engine or historical evidence changed")
    result["status"]="verified_r3_worker_workspace"
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--python",type=Path)
    p.add_argument("--operational",type=Path,required=True)
    p.add_argument("--catalog",type=Path,required=True)
    p.add_argument("--replay-output",type=Path)
    archives=p.add_mutually_exclusive_group()
    archives.add_argument("--osv-archive",type=Path,action="append",help="Retained OSV archive; repeat for shards; no downloads")
    archives.add_argument("--discover-osv-archive",action="store_true",help="Locate exact historical global and ecosystem archives by source digest")
    p.add_argument("--alias-baseline",type=Path,help="Accepted exact-ID R3 checkpoint; enables one-hop alias assessment")
    p.add_argument("--authorize-r3-worker",action="store_true",required=True)
    a=p.parse_args()
    os.umask(0o077)
    if a.replay_output:
        try:
            with worker_environment():
                result=replay(a.replay_output,a.operational,a.catalog,aliases=a.alias_baseline is not None,osv_archive=a.osv_archive)
        except Exception as exc:
            result=failure(exc)
        print(json.dumps(result,indent=2))
        return 0 if result["status"]=="verified_archived_worker_replay" else 2
    require(a.python is not None,"Separate pinned interpreter required")
    folder=Path(tempfile.mkdtemp(prefix="r3-worker-acceptance-",
                                 dir=private_dir(Path.home()/".penguin-experiments")))
    print("Evidence: "+str(folder),file=sys.stderr,flush=True)
    try:
        archive=a.osv_archive
        if a.discover_osv_archive:
            print("CHECK retained OSV archive",file=sys.stderr,flush=True)
            try:
                archive,discovery=discover_archive(a.catalog)
                print(json.dumps({"archive_discovery":discovery}),file=sys.stderr,flush=True)
                if not archive:
                    persist(folder,"receipt",{"status":"incomplete","phase":"retained_osv_discovery",
                        "reason":"no_matching_archives","archive_discovery":discovery,"output":str(folder),"production_approved":False})
                    print(json.dumps(read_doc(folder/"receipt.json"),indent=2))
                    return 2
            except Exception as exc:
                persist(folder,"receipt",{"status":"incomplete","phase":"retained_osv_discovery",
                    "reason":type(exc).__name__,"locations":failure(exc)["locations"],"output":str(folder),"production_approved":False})
                print(json.dumps(read_doc(folder/"receipt.json"),indent=2))
                return 2
        require(archive is None or a.alias_baseline is not None,"Retained archive requires alias baseline")
        result=accept(folder,a.python,a.operational,a.catalog,alias_baseline=a.alias_baseline,osv_archive=archive)
    except Exception as exc:
        result=failure(exc)|{"output":str(folder),"production_approved":False}
    persist(folder,"receipt",result)
    print(json.dumps(result,indent=2))
    return 0 if result["status"]=="verified_r3_worker_workspace" else 2


if __name__=="__main__":
    raise SystemExit(main())
