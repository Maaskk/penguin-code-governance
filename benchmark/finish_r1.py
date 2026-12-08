"""Reuse a verified R1 offline checkpoint and test only the release additions.

Default has no generation, scanner invocation, pull, deployment or publication.
Optional local checks are explicit and never bypass prerequisites.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from app.gitleaks_scan import image_ref
from app.local_role_model import model_identity
from app.sqli_benchmark import PIN

BASE="b038c4799f34349062dcb5b2f2eeb7ce07c2b09e"
EXPECTED_CHANGED={"app/defectdojo_adapter.py","app/defectdojo_scope.py","tests/test_defectdojo_scope.py",
                  "benchmark/finish_r1.py","tests/test_finish_r1.py","scripts/finish_r1.sh"}
STATES=("passed","failed","blocked","not_requested")


def require(ok,message="Invalid release evidence"):
    if not ok:
        raise ValueError(message)


def git(*args):
    return subprocess.check_output(["git","-C",str(ROOT),*args],text=True,timeout=30).strip()


def load(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size<=16*1024*1024)
    return json.loads(path.read_bytes())


def check_checkpoint(path):
    s=load(path)
    require(s["schema"]=="appsec.acceptance.v1" and s["engine_commit"]==BASE and s["benchmark_commit"]==PIN)
    require(s["status"]=="offline_checks_passed" and s["python_tests_run"]==347 and s["python_tests_skipped"]==0)
    steps=s["steps"]
    require(len(steps)==90 and len({r["step"] for r in steps})==90)
    counts={state:sum(r["status"]==state for r in steps) for state in STATES}
    require(counts==s["counts"]=={"passed":86,"failed":0,"blocked":0,"not_requested":4})
    require({r["step"] for r in steps if r["status"]=="not_requested"}==
            {"fresh_scanner","defectdojo_live","hosted_delegation","production_deployment"})
    suites=[r for r in steps if r["step"].startswith("test_")]
    require(sum(r["tests_run"] for r in suites)==347 and all(
        r["status"]=="passed" and r["exit_code"]==0 and r["skipped_tests"]==0 for r in suites))
    for r in suites:
        name=r["step"]
        require(re.fullmatch(r"test_[a-z0-9_]+",name) is not None and r["log"]==name+".log")
        log=path.parent/r["log"]
        require(log.is_file() and not log.is_symlink() and log.stat().st_size<=4*1024*1024)
        body=log.read_text(errors="replace")
        match=re.findall(r"Ran (\d+) tests? in",body)
        require(bool(match) and int(match[-1])==r["tests_run"] and body.rstrip().endswith("OK"))
    return {"commit":BASE,"sha256":hashlib.sha256(path.read_bytes()).hexdigest(),
            "tests":347,"acceptance_checks":86,"status":"verified_saved_local_checkpoint"}


def changed_since_checkpoint():
    require(git("branch","--show-current")=="integration/r1-platform","Use integration branch")
    require(not git("status","--porcelain","--untracked-files=no"),"Tracked checkout must be clean")
    subprocess.run(["git","-C",str(ROOT),"merge-base","--is-ancestor",BASE,"HEAD"],check=True,timeout=30)
    paths=set(git("diff","--name-only",BASE,"HEAD").splitlines())
    require(all(p.startswith("docs/") or p in EXPECTED_CHANGED for p in paths),
            "Unvalidated runtime change outside focused scope; run full acceptance instead")
    return sorted(paths)


def available_images():
    # Only inspect local image references; never pull. Exclude tags and unknown registries.
    try:
        out=subprocess.check_output(["docker","image","ls","--digests","--format",
                                     "{{.Repository}}@{{.Digest}}"],text=True,stderr=subprocess.DEVNULL,timeout=15)
        refs=set()
        for line in out.splitlines():
            try:
                refs.add(image_ref(line))
            except ValueError:
                continue
        return sorted(refs)
    except (OSError,subprocess.SubprocessError):
        return []


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--previous",type=Path,default=Path.home()/".penguin-experiments/release-candidate.R1jNC1/acceptance-mf3mc03m/summary.json")
    p.add_argument("--gitleaks",action="store_true")
    p.add_argument("--local-model",action="store_true")
    a=p.parse_args()
    changes=changed_since_checkpoint()
    prior=check_checkpoint(a.previous)
    os.umask(0o077)
    out=Path(tempfile.mkdtemp(prefix="r1-finish-",dir=Path.home()/".penguin-experiments"))
    print("R1 finishing results:",out,flush=True)
    env=os.environ.copy()
    for key in ("GROQ_API_KEY","OPENROUTER_API_KEY","GEMINI_API_KEY","GOOGLE_API_KEY","DASHSCOPE_API_KEY",
                "ALIBABA_API_KEY","OPENAI_API_KEY","ANTHROPIC_API_KEY","APPSEC_DOJO_TOKEN",
                "APPSEC_HOSTED_LEDGER","REVIEW_PUBLISH_PASSWORD"):
        env.pop(key,None)
    env.update(APPSEC_HOSTED_OPT_IN="no",PYTHONPATH=str(ROOT))
    records=[]
    def save():
        data={"schema":"appsec.r1-finishing.v1","engine_commit":git("rev-parse","HEAD"),
              "previous":prior,"changed_paths":changes,"steps":records,
              "status":"failed" if any(r["status"]=="failed" for r in records) else
              "blocked" if any(r["status"]=="blocked" for r in records) else "focused_checks_passed",
              "production_approved":False,
              "limitations":["prior_tests_at_earlier_revision","trusted_local_records_not_attestation",
                            "no_live_defectdojo_acceptance","frontend_and_release_need_team_approval"]}
        (out/"summary.json").write_text(json.dumps(data,indent=2)+"\n")
        return data
    def record(name,status,**fields):
        records.append({"step":name,"status":status,**fields})
        print(f"[{status.upper()}] {name}",flush=True)
        save()
    def run(name,argv,timeout=300,check=None):
        path=out/(name+".log")
        try:
            with path.open("w") as log:
                code=subprocess.run([str(x) for x in argv],cwd=ROOT,env=env,
                                    stdout=log,stderr=subprocess.STDOUT,timeout=timeout).returncode
            require(code==0,"Command failed")
            if check:
                check(path)
            details={}
            if name.startswith("test_"):
                body=path.read_text(errors="replace")
                counts=re.findall(r"Ran (\d+) tests? in",body)
                require(bool(counts) and int(counts[-1])>0 and body.rstrip().endswith("OK"),"No complete test result")
                details={"tests_run":int(counts[-1])}
            record(name,"passed",log=path.name,**details)
            return True
        except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as exc:
            record(name,"failed",log=path.name,reason=type(exc).__name__)
            return False
    py=sys.executable
    for suite in ("test_defectdojo_adapter","test_defectdojo_scope","test_defectdojo_reconcile","test_gitleaks_scan","test_finish_r1"):
        run(suite,[py,"-m","unittest","discover","-s","tests","-p",suite+".py","-v"])
    if run("preflight",[py,"benchmark/release_preflight.py","--inspect-local-models"]):
        pre=load(out/"preflight.log")
    else:
        pre={}
    images=available_images()
    print(json.dumps({"local_gitleaks_images":images,"preflight":pre},indent=2),flush=True)
    if a.gitleaks:
        image=os.getenv("PENGUIN_GITLEAKS_IMAGE")
        if image not in images:
            record("gitleaks_smoke","blocked",reason="explicit trusted installed digest required",available_images=images)
        else:
            def smoke_check(path):
                r=load(path)
                require(r["status"]=="selected_scope_scanned" and r["scanner_runs"]==1 and
                        r["synthetic_positive_detected"] is True and r["synthetic_negative_unflagged"] is True)
            run("gitleaks_smoke",[py,"-m","app.gitleaks_scan","--image",image,"--smoke","--output",out/"gitleaks"],check=smoke_check)
    else:
        record("gitleaks_smoke","not_requested",available_images=images)
    if a.local_model:
        name,checksum=os.getenv("PENGUIN_LOCAL_MODEL"),os.getenv("PENGUIN_LOCAL_MODEL_DIGEST")
        installed=pre.get("local_models",{}).get("models",[])
        if (os.getenv("APPSEC_LOCAL_MODEL_OPT_IN")!="yes" or os.getenv("APPSEC_LOCAL_MODEL_OFFLINE_CONFIRMED")!="yes"
            or {"name":name,"digest":checksum} not in installed):
            record("local_model","blocked",reason="installed model identity and explicit local-only consent required")
        else:
            model_identity(name,checksum)
            checkout=Path(os.getenv("PENGUIN_BENCHMARK_CHECKOUT",str(Path.home()/"owasp-benchmark-java")))
            state=Path(os.getenv("PENGUIN_EXPERIMENT_STATE",str(Path.home()/".penguin-experiments/groq-v2.MeCrhH")))
            cmd=[py,"benchmark/replay_adaptive_delegation.py",checkout,state/"sql-role-report.json",
                 out/"model.sqlite","--local-model",name,"--model-digest",checksum]
            def model_check(path):
                r=load(out/"model.json")
                require(r["state"]["status"]=="review_ready" and r["review_required"] is True)
                review=r["state"]["outputs"]["A4_final"]
                require(review["status"]=="insufficient_evidence" and 0<=review["model_invocations"]<=2)
            if run("local_model",cmd+["--output",out/"model.json"],timeout=360,check=model_check):
                def resume_check(path):
                    r=load(path)
                    require(r["executed_tools_this_invocation"]==[] and r["local_model_invocations_this_invocation"]==[])
                run("local_model_resume",cmd,check=resume_check)
    else:
        record("local_model","not_requested")
    record("defectdojo_live","not_requested",reason="approved disposable instance not configured by this runner")
    record("frontend_release","not_requested",reason="Hamza and team sign-off required")
    summary=save()
    print(json.dumps(summary,indent=2),flush=True)
    print("Summary:",out/"summary.json",flush=True)
    return 0 if summary["status"]=="focused_checks_passed" else 1


if __name__=="__main__":
    raise SystemExit(main())
