"""One acceptance command for course planning, reflection, scoring and parallelism."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import tempfile
from time import monotonic
from unittest.mock import patch
from app.agents import audit
from app.sast_feedback_baseline import run as baseline,case_for,markdown
from app.product_runtime import source_anchor
from app.product_investigation import inspect_case
from app.source_evidence import GitEvidence
from app.course_sast import run,hosted,require,expected,DESC,MODEL_STAGES,MULTI,course_config
from app import provider_gateway as gateway
from app.trusted_pr import worker_environment
from app.workspace_recovery import private_dir,file_identity
from benchmark.sast_feedback_baseline import load_report,PIN
from benchmark.product_cycle import read_doc,persist,revision
from benchmark.next_acceptance import failure

ENV_KEYS=tuple(gateway.KEYS.values())+tuple(gateway.CONFIRM.values())+(
    "APPSEC_HOSTED_OPT_IN","APPSEC_PUBLIC_BENCHMARK_CONSENT","APPSEC_ALIBABA_WORKSPACE_ID","SSL_CERT_FILE","SSL_CERT_DIR")

def scripted(cfg,stage,path,raw):
    body=json.loads(raw)
    ctx=json.loads(body["contents"][0]["parts"][0]["text"] if cfg["provider"]=="Gemini" else body["messages"][-1]["content"])
    if stage=="plan":
        val={"plan":[{"step":i,"description":DESC[t],"tool":t,"args":{"case":"c1"}} for i,t in enumerate(reversed(tuple(DESC)),1)]}
    elif stage=="critic":
        val={"issues":["source_observation","requirement"]}
    else:
        val=expected(ctx["scanner_evidence"],ctx.get("external_feedback"))
    return {"status":"accepted","attempted":False,"request_sha256":None,"value":val}

def parallel_check(rows,probe):
    start=monotonic(); seq=[probe(r) for r in rows]; one=monotonic()-start
    start=monotonic()
    with ThreadPoolExecutor(max_workers=2) as pool:
        par=list(pool.map(probe,rows))
    two=monotonic()-start
    require(seq==par==[r["external_feedback"] for r in rows],"Parallel evidence differs")
    return {"cases":len(rows),"workers":2,"sequential_ms":round(one*1000),"parallel_ms":round(two*1000),
            "speedup":round(one/two,3) if two else None,"identical":True,"single_timing":True}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("checkout",type=Path)
    p.add_argument("--baseline",type=Path,required=True)
    p.add_argument("--authorize-hosted",action="store_true")
    p.add_argument("--multi-provider",action="store_true")
    p.add_argument("--skip-parallel",action="store_true")
    a=p.parse_args()
    if a.multi_provider and not a.authorize_hosted:
        p.error("Multi-provider requires explicit hosted authorization")
    routes=MULTI if a.multi_provider else {s:"Groq" for s in MODEL_STAGES}
    os.umask(0o077)
    folder=Path(tempfile.mkdtemp(prefix="course-sast-",dir=private_dir(Path.home()/".penguin-experiments")))
    print("Evidence: "+str(folder),flush=True)
    result={"schema":"appsec.course-sast-acceptance.v1","status":"incomplete","output":str(folder),
            "model_requests":0,"automatic_decisions":0,"production_approved":False,"new_scans":0}
    try:
        configs={s:course_config(provider) for s,provider in routes.items()}
        result["configured_models"]={s:c["model"] for s,c in configs.items()}
        credentials={k:os.environ[k] for k in ENV_KEYS if k in os.environ} if a.authorize_hosted else {}
        if a.authorize_hosted:
            result["phase"]="provider_preflight"
            result["provider_readiness"]={cfg["provider"]:gateway.readiness(cfg) for cfg in configs.values()}
            require(all(v=="ready" for v in result["provider_readiness"].values()),"Provider preflight incomplete")
        def choose(*args):
            with patch.dict(os.environ,credentials):
                return hosted(*args)
        with worker_environment():
            result["engine_commit"]=revision()
            result["phase"]="baseline"
            path=private_dir(a.baseline)/"receipt.json"; identity=file_identity(path); old=read_doc(path)
            report=load_report(); source=GitEvidence(a.checkout,PIN)
            require(baseline(report,source)==old and old["cases"]==8,"Accepted baseline differs")
            cases={r["id"]:case_for(r) for r in audit(report)["reviews"]}
            row=old["rows"][0]
            def probe(r):
                src=GitEvidence(a.checkout,PIN); case=cases[r["case"]]
                return inspect_case(src,case,source_anchor(src,case,set()))
            def check_source():
                signal=probe(row)
                require(signal==row["external_feedback"],"Source feedback differs")
                return signal
            if not a.skip_parallel:
                result["phase"]="parallel"
                print("CHECK sequential versus two-worker source inspection",flush=True)
                result["parallelism"]=parallel_check(old["rows"],probe)
            result["phase"]="course_workflow"
            args=(folder/"workflow.sqlite",row,check_source)
            opts={"mode":"hosted" if a.authorize_hosted else "scripted_fixture",
                  "configs":configs,"chooser":choose if a.authorize_hosted else scripted}
            if a.authorize_hosted:
                result["model_requests"]=None
            out=run(*args,**opts); persist(folder,"workflow",out)
            require(out["status"]=="review_ready","Course workflow incomplete")
            verified=out["outputs"]["verify"]; result.update(workflow=verified,model_requests=verified["model_requests"])
            def forbidden(*_):
                raise AssertionError("Model replay prohibited")
            require(run(*args,**dict(opts,chooser=forbidden))==out,"Replay differs")
            require(file_identity(path)==identity and revision()==result["engine_commit"],"Historical inputs changed")
            result["durable_replay_verified"]=True; result["historical_evidence_unchanged"]=True
            with (folder/"ASVS-evidence.md").open("x",encoding="utf-8") as f:
                f.write(markdown(row,PIN))
                for name,s in verified.get("scores",{}).items():
                    f.write("\n- "+name+": "+str(s["passed"])+"/"+str(s["total"])+" criteria")
                f.write("\n\nExperimental proposals are non-authoritative; human review required.\n")
            result["phase"]="completed"
            result["status"]=("verified_hosted_course_workflow" if a.authorize_hosted else "verified_scripted_course_workflow") if verified["status"]=="verified_course_workflow" else "model_sequence_incomplete"
    except Exception as exc:
        result["failure"]=failure(exc)
    result["limitations"]=["single_public_development_case","scripted_scores_not_model_evidence",
        "full_audit_requires_two_independent_tools","reflection_and_added_evidence_not_isolated",
        "cross_provider_quality_comparison_not_controlled","free_tier_not_billing_guarantee"]
    persist(folder,"receipt",result); print(json.dumps(result,indent=2))
    return 0 if result["status"] in ("verified_hosted_course_workflow","verified_scripted_course_workflow") else 2

if __name__=="__main__":
    raise SystemExit(main())
