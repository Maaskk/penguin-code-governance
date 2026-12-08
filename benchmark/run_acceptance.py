"""One-command, offline-first Penguin engine acceptance suite.

All outputs are new, private, and local. No installs, deployments, paid fallback,
or automatic external publication. Explicit --hosted/--scan switches are optional.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
PIN="cf1a3e951c25e07dee587d5d6f5474f22f81928c"


def git(*args):
    return subprocess.check_output(["git","-C",str(ROOT),*args],text=True).strip()


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--checkout",type=Path,default=Path.home()/"owasp-benchmark-java")
    p.add_argument("--state",type=Path,default=Path.home()/".penguin-experiments/groq-v2.MeCrhH")
    p.add_argument("--sql-artifact",type=Path,default=Path.home()/"Downloads/sqli-baseline-evidence.zip")
    p.add_argument("--historical-hosted",type=Path)
    p.add_argument("--output-root",type=Path)
    p.add_argument("--scan",action="store_true",help="Use existing pinned Docker image; no pull")
    p.add_argument("--hosted",action="store_true",help="One explicitly confirmed Groq request")
    a=p.parse_args()
    if sys.version_info<(3,11):
        p.error("Python 3.11+ required; use the existing integration environment")
    if git("status","--porcelain","--untracked-files=no"):
        p.error("Tracked working tree is dirty; commit or stash your own changes first")
    state=a.state.expanduser().resolve()
    hosted=(a.historical_hosted or state/"sql-hosted.8Td4wC").expanduser().resolve()
    checkout=a.checkout.expanduser().resolve()
    artifact=a.sql_artifact.expanduser().resolve()
    outroot=(a.output_root or Path.home()/".penguin-experiments").expanduser().resolve()
    outroot.mkdir(mode=0o700,parents=True,exist_ok=True)
    os.umask(0o077)
    out=Path(tempfile.mkdtemp(prefix="acceptance-",dir=outroot))
    print("Acceptance results:",out,flush=True)
    env=os.environ.copy()
    # Remove real provider secrets from every default test/replay child.
    for key in ("GROQ_API_KEY","OPENROUTER_API_KEY","GEMINI_API_KEY","GOOGLE_API_KEY",
                "DASHSCOPE_API_KEY","ALIBABA_API_KEY","APPSEC_DOJO_TOKEN","OPENAI_API_KEY",
                "ANTHROPIC_API_KEY","REVIEW_PUBLISH_PASSWORD","APPSEC_HOSTED_LEDGER"):
        env.pop(key,None)
    env.update(APPSEC_HOSTED_OPT_IN="no",PYTHONPATH=str(ROOT),
               AUDIT_DB=str(out/"isolated-api-tests.sqlite"),PENGUIN_AUTH="accounts")
    records=[]
    summary={"schema":"appsec.acceptance.v1","engine_commit":git("rev-parse","HEAD"),
             "benchmark_commit":PIN,"steps":records,
             "live_provider_requested":a.hosted,"fresh_scanner_requested":a.scan,
             "limitations":["not_production_certification","no_live_defectdojo_publication",
              "public_disjoint_cohort_not_secret_holdout","frontend_requires_team_acceptance",
              "no_autonomous_multi_agent_superiority_claim"]}
    def save():
        summary["counts"]={s:sum(r["status"]==s for r in records) for s in ("passed","failed","blocked","not_requested")}
        summary["status"]="failed" if summary["counts"]["failed"] else "blocked" if summary["counts"]["blocked"] else "offline_checks_passed"
        tmp=out/"summary.tmp"
        tmp.write_text(json.dumps(summary,indent=2)+"\n")
        tmp.replace(out/"summary.json")
    def skip(name,reason,status="blocked"):
        records.append({"step":name,"status":status,"reason":reason})
        print(f"[{status.upper()}] {name}: {reason}",flush=True)
        save()
        return False
    def run(name,argv,*,requires=(),check=None,extra_env=None,timeout=600):
        if any(not Path(f).exists() for f in requires):
            return skip(name,"required artifact missing")
        log=out/(name+".log")
        print(f"[RUN] {name}",flush=True)
        start=time.monotonic()
        code=None
        error=None
        try:
            with log.open("w",encoding="utf-8") as f:
                child=subprocess.run([str(x) for x in argv],cwd=ROOT,
                        env=env| (extra_env or {}),stdout=f,stderr=subprocess.STDOUT,timeout=timeout)
            code=child.returncode
            if code==0 and check:
                check()
        except (OSError,subprocess.TimeoutExpired,ValueError,KeyError,AssertionError,TypeError) as exc:
            error=type(exc).__name__+": "+str(exc)[:400]
        status="passed" if code==0 and error is None else "failed"
        rec={"step":name,"status":status,"exit_code":code,"elapsed_seconds":round(time.monotonic()-start,3),"log":log.name}
        if error:
            rec["reason"]=error
        if name.startswith("test_") and log.exists():
            text=log.read_text(errors="replace")
            matches=re.findall(r"Ran (\d+) tests? in",text)
            rec["tests_run"]=int(matches[-1]) if matches else 0
            rec["skipped_tests"]=len(re.findall(r" \.\.\. skipped ",text))
            if not rec["tests_run"]:
                rec["status"]="failed"
                status="failed"
        records.append(rec)
        print(f"[{status.upper()}] {name} ({rec['elapsed_seconds']}s)",flush=True)
        if status=="failed" and log.exists():
            print("\n".join(log.read_text(errors="replace").splitlines()[-12:]),flush=True)
        save()
        return status=="passed"
    py=sys.executable
    def assert_that(condition,message):
        if not condition:
            raise ValueError(message)
    def completed(path,roles):
        doc=load(path)
        s=doc["state"]
        assert_that(s["status"]=="review_ready" and s["completed"]==roles and s["review_required"] is True,"workflow not review_ready")
        return doc,s["outputs"]
    def replay_check(name):
        data=load(out/(name+".log"))
        assert_that(data["status"]=="review_ready" and data["executed_tools_this_invocation"]==[],"completed replay repeated work")

    # Separate suites avoid import-path contamination between server and engine tests.
    for test in sorted((ROOT/"tests").glob("test_*.py")):
        run(test.stem,[py,"-m","unittest","discover","-s","tests","-p",test.name,"-v"],timeout=900)
    if shutil.which("node") and (ROOT/"node_modules"/"jsdom").exists():
        run("dashboard_dom",["node","--test","tests/dashboard.test.cjs"])
    else:
        skip("dashboard_dom","Node or existing jsdom dependency missing")
    if not shutil.which("java") or not shutil.which("javac"):
        skip("jdk_preflight","Java/Javac missing")
    if not checkout.is_dir():
        skip("benchmark_preflight","Benchmark checkout missing")
    else:
        run("benchmark_preflight",["git","-C",checkout,"cat-file","-t",PIN],
            check=lambda:assert_that((out/"benchmark_preflight.log").read_text().strip()=="commit","wrong Git object"))
    base=state/"sql-role-report.json"
    receipt=hosted/"paired-receipt.json"
    localdb=state/"sql-selection-local.sqlite"
    hosteddb=hosted/"agent.sqlite"
    ledger=hosted/"ledger.sqlite"
    old=[base,receipt,localdb,hosteddb,ledger]
    freshpair=out/"paired-receipt.json"
    run("historical_pair",[py,"-m","app.sql_selection_receipt",base,localdb,hosteddb,ledger,"--output",freshpair],
        requires=old,check=lambda:assert_that(load(freshpair)==load(receipt),"historical receipt differs"))
    memory=out/"memory.sqlite"
    run("memory_import",[py,"-m","app.evidence_memory","import-sql",checkout,memory,receipt,base,localdb,hosteddb,ledger],
        requires=old+[checkout],check=lambda:assert_that(load(out/"memory_import.log")["status"]=="memory_hit","memory import failed"))
    for mode in ("historical","current"):
        name="dispatch_"+mode
        path=out/(name+".json")
        db=out/(name+".sqlite")
        cmd=[py,"benchmark/replay_memory_dispatch.py",checkout,base,receipt,memory,db,"--mode",mode]
        def verify_dispatch(path=path,mode=mode):
            _,o=completed(path,["decision","investigate","review"])
            i=o["investigate"]
            assert_that(i["status"]==("memory_hit" if mode=="historical" else "executed"),"unexpected memory path")
            assert_that(i["tool_executions"]==(0 if mode=="historical" else 1),"tool count mismatch")
            assert_that(i["evidence_sha256"]==load(receipt)["payload"]["local"]["evidence_sha256"],"reference evidence differs")
        if run(name,cmd+["--output",path],requires=[checkout,base,receipt,memory],check=verify_dispatch):
            run(name+"_resume",cmd,check=lambda name=name:replay_check(name+"_resume"))
    digest_path=out/"digest-pilot.json"
    digest_db=out/"digest-pilot.sqlite"
    dcmd=[py,"benchmark/replay_multi_role_control.py",checkout,digest_db]
    if run("digest_roles",dcmd+["--output",digest_path],requires=[checkout],
           check=lambda:completed(digest_path,["A1","A2","A3","A4"])):
        run("digest_roles_resume",dcmd,check=lambda:replay_check("digest_roles_resume"))
    sql=out/"sql-roles.json"
    sqldb=out/"sql-roles.sqlite"
    scmd=[py,"benchmark/replay_sql_role_control.py",checkout,artifact,sqldb]
    if run("sql_roles",scmd+["--output",sql],requires=[checkout,artifact],
           check=lambda:completed(sql,["A1","A2","A3","A4"])):
        run("sql_roles_resume",scmd,check=lambda:replay_check("sql_roles_resume"))
    # Run both distinct capabilities with the same recorded baseline.
    for goal,tool in (("coverage_gap","trace_collection_to_sql"),("argument_shape","inspect_sql_argument")):
        name="delegate_"+goal
        path=out/(name+".json")
        cmd=[py,"benchmark/replay_task_delegation.py",checkout,base,out/(name+".sqlite"),"--goal",goal]
        def verify_delegate(path=path,tool=tool):
            _,o=completed(path,["A2","A3","A4"])
            assert_that(o["A3"]["tool_executions"]==1 and o["A3"]["result"]["tool"]==tool,"incorrect delegated capability")
            assert_that(o["A4"]["status"]=="insufficient_evidence","unexpected review promotion")
        if run(name,cmd+["--output",path],requires=[checkout,base],check=verify_delegate):
            run(name+"_resume",cmd,check=lambda name=name:replay_check(name+"_resume"))
            run(name+"_receipt",[py,"-m","app.delegation_receipt",checkout,base,
                out/(name+".sqlite"),"--output",out/(name+"-receipt.json")],
                check=lambda name=name:assert_that(load(out/(name+"-receipt.json"))["payload"]["review_required"] is True,"invalid receipt"))
    local_receipts=[out/"delegate_coverage_gap-receipt.json",out/"delegate_argument_shape-receipt.json"]
    run("delegation_admission",[py,"benchmark/replay_delegation_admission.py",*local_receipts,
        "--output",out/"delegation-admission.json"],requires=local_receipts,
        check=lambda:assert_that(load(out/"delegation-admission.json")["receipts_admitted"]==2,"receipt admission mismatch"))
    ap=out/"adaptive.json"
    acmd=[py,"benchmark/replay_adaptive_delegation.py",checkout,base,out/"adaptive.sqlite","--goal","coverage_gap"]
    def verify_adaptive():
        _,o=completed(ap,["A2_plan","A3_first","A4_feedback","A3_followup","A4_final"])
        assert_that(o["A4_final"]["tool_executions"]==2,"expected both distinct tools for recorded dependency witness")
        assert_that(o["A4_final"]["review_required"] is True,"review lost")
    if run("adaptive_feedback",acmd+["--output",ap],requires=[checkout,base],check=verify_adaptive):
        run("adaptive_feedback_resume",acmd,check=lambda:replay_check("adaptive_feedback_resume"))
    disjoint=[py,"benchmark/evaluate_sqli_disjoint.py",checkout,out/"disjoint-sql"]
    run("disjoint_sql",disjoint+(["--scan"] if a.scan else []),requires=[checkout])
    if not a.scan:
        skip("fresh_scanner","not requested; no Docker pulls",status="not_requested")
    run("defectdojo_dry_run",[py,"-m","app.defectdojo_adapter",artifact,"--engagement","1",
          "--output",out/"defectdojo-plan.json"],requires=[artifact],
          check=lambda:assert_that(load(out/"defectdojo_dry_run.log")["network_requests"]==0,"dry run performed network"))
    skip("defectdojo_live","requires explicitly provisioned scoped server/test and operator verification",status="not_requested")
    if a.hosted:
        if os.getenv("APPSEC_GROQ_FREE_CONFIRMED")!="yes" or os.getenv("APPSEC_PUBLIC_BENCHMARK_CONSENT")!="yes" or not os.getenv("GROQ_API_KEY"):
            skip("hosted_delegation","explicit free-tier confirmation, consent and key required")
        elif any(r["status"] in ("failed","blocked") for r in records if r["step"] in ("delegate_coverage_gap","delegate_argument_shape")):
            skip("hosted_delegation","local delegation not validated")
        else:
            hd=out/"hosted"
            hd.mkdir(mode=0o700)
            he={"APPSEC_FREE_MODEL":"qwen/qwen3.8-27b","APPSEC_GROQ_FREE_CONFIRMED":"yes",
                "APPSEC_PUBLIC_BENCHMARK_CONSENT":"yes","APPSEC_HOSTED_OPT_IN":"yes",
                "APPSEC_HOSTED_MAX_REQUESTS":"1","APPSEC_HOSTED_LEDGER":str(hd/"ledger.sqlite"),
                "GROQ_API_KEY":os.environ["GROQ_API_KEY"]}
            def verify_hosted():
                import sqlite3
                from contextlib import closing
                _,o=completed(hd/"result.json",["A2","A3","A4"])
                assert_that(o["A2"]["decision"]["accepted_responses"]==1,"hosted decision was not accepted")
                with closing(sqlite3.connect((hd/"ledger.sqlite").as_uri()+"?mode=ro",uri=True)) as db:
                    rows=db.execute("SELECT status,prompt_tokens,completion_tokens FROM requests").fetchall()
                assert_that(len(rows)==1 and rows[0][0]=="completed","one completed reservation required")
                prompt,completion=rows[0][1:]
                assert_that(type(prompt) is int and type(completion) is int and 0<=completion<=50 and 0<=prompt and prompt+completion<=4096,"usage not verified")
                (hd/"usage.json").write_text(json.dumps({"requests":1,"prompt_tokens":prompt,
                   "completion_tokens":completion,"total_tokens":prompt+completion},indent=2))
            if run("hosted_delegation",[py,"benchmark/replay_task_delegation.py",checkout,base,hd/"agent.sqlite",
                "--goal","evidence_gap","--mode","hosted","--output",hd/"result.json"],requires=[checkout,base],
                extra_env=he,check=verify_hosted):
                run("hosted_delegation_receipt",[py,"-m","app.delegation_receipt",checkout,base,hd/"agent.sqlite",
                    "--ledger",hd/"ledger.sqlite","--output",hd/"receipt.json"])
    else:
        skip("hosted_delegation","not requested; existing Groq receipt preserved",status="not_requested")
    skip("production_deployment","not authorized; separate team acceptance",status="not_requested")
    summary["python_tests_run"]=sum(r.get("tests_run",0) for r in records)
    summary["python_tests_skipped"]=sum(r.get("skipped_tests",0) for r in records)
    save()
    print(json.dumps({"status":summary["status"],"counts":summary["counts"],
        "python_tests_run":summary["python_tests_run"],"python_tests_skipped":summary["python_tests_skipped"],
        "summary":str(out/"summary.json")},indent=2),flush=True)
    return 0 if summary["status"]=="offline_checks_passed" else 1

if __name__=="__main__":
    raise SystemExit(main())
