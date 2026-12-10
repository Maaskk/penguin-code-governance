"""One acceptance command for course planning, reflection, scoring and parallelism."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
import shutil
from pathlib import Path
import tempfile
from time import monotonic
from unittest.mock import patch
from app.agents import audit
from app.sast_feedback_baseline import run as baseline,case_for,markdown
from app.product_runtime import source_anchor
from app.product_investigation import inspect_case
from app.source_evidence import GitEvidence
from app.course_sast import run,hosted,require,expected,DESC,MODEL_STAGES,MULTI,course_config,view_for,score
from app import provider_gateway as gateway
from app.trusted_pr import worker_environment
from app.workspace_recovery import private_dir,private_file,file_identity
from benchmark.sast_feedback_baseline import load_report,PIN
from benchmark.product_cycle import read_doc,persist,revision
from benchmark.next_acceptance import failure
from app.product_receipt import digest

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

REUSABLE=("plan","zero_shot","few_shot")

def prior_routes(prior):
    routes=dict(MULTI)
    commit=prior["engine_commit"]
    if commit=="5f6164557f4fc008bde8ab9a8f6b70c5361cd592":
        return routes
    require(commit=="e924bb94935c897d0d7a5074efc0f2b439544b17","Unexpected continuation checkpoint")
    routes["critic"]="Groq"
    return routes


def continuation_prefix(prior,out):
    require(prior["schema"]=="appsec.course-sast-acceptance.v1"
            and prior["status"]=="model_sequence_incomplete"
            and prior["durable_replay_verified"] is True
            and prior["historical_evidence_unchanged"] is True,"Expected accepted prior checkpoint")
    routes=prior_routes(prior)
    second=routes["critic"]=="Groq"
    stages=REUSABLE+("critic",) if second else REUSABLE
    failed="revision" if second else "critic"
    code=403 if second else 429
    require(out["status"]=="review_ready" and out["outputs"]["verify"]==prior["workflow"],
            "Prior workflow summary differs")
    outputs=out["outputs"]; attempts=prior["workflow"]["provider_attempts"]
    require([x["stage"] for x in attempts]==list(stages)+[failed]
            and prior["workflow"]["accepted_model_responses"]==len(stages)
            and all(outputs[s]["status"]=="accepted" and outputs[s]["attempted"] is True for s in stages)
            and outputs["feedback"]["status"]=="executed"
            and outputs[failed]["status"]=="failed_or_uncertain"
            and outputs[failed].get("http_status")==code
            and (second or outputs["revision"]=={"status":"skipped"}),"Expected completed prefix and explicit HTTP rejection")
    if second:
        require(prior["continuation"]["reused_stages"]==list(REUSABLE)
                and prior["continuation"]["critic_provider"]=="Groq"
                and prior["continuation"]["prior_failed_http_status"]==429,
                "Prior continuation binding differs")
    return {s:outputs[s] for s in stages}


def partial_evaluation(row,outputs):
    """Score available proposals even if an external provider blocks revision."""
    view=view_for(row)
    pre=expected(view)
    post=expected(view,outputs["feedback"]["results"]) if outputs["feedback"]["status"]=="executed" else None
    scores={}
    for stage in ("zero_shot","few_shot"):
        if outputs[stage]["status"]=="accepted":
            scores[stage+"_pre"]=score(outputs[stage]["value"],pre)
            if post is not None:
                scores[stage+"_post"]=score(outputs[stage]["value"],post)
    if post is not None and outputs["revision"]["status"]=="accepted":
        scores["revision_post"]=score(outputs["revision"]["value"],post)
    critic=None
    if "zero_shot_post" in scores and outputs["critic"]["status"]=="accepted":
        missed=set(scores["zero_shot_post"]["issues"])
        proposed=set(outputs["critic"]["value"]["issues"])
        critic={"correct":len(missed&proposed),"missed":len(missed-proposed),"extra":len(proposed-missed)}
    return {"scores":scores,"critic":critic,"review_required":True}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("checkout",type=Path)
    p.add_argument("--baseline",type=Path,required=True)
    p.add_argument("--authorize-hosted",action="store_true")
    p.add_argument("--multi-provider",action="store_true")
    p.add_argument("--skip-parallel",action="store_true")
    p.add_argument("--continue-from",type=Path,help="Explicit new job using verified accepted prefix from rate-limited run")
    p.add_argument("--critic-provider",choices=("OpenRouter","Groq"),default="OpenRouter")
    p.add_argument("--revision-provider",choices=("Alibaba","Groq","Gemini"),default="Alibaba")
    a=p.parse_args()
    if a.multi_provider and not a.authorize_hosted:
        p.error("Multi-provider requires explicit hosted authorization")
    if (a.continue_from or a.critic_provider!="OpenRouter" or a.revision_provider!="Alibaba") and not (a.authorize_hosted and a.multi_provider):
        p.error("Continuation and critic override require hosted multi-provider mode")
    routes=dict(MULTI) if a.multi_provider else {s:"Groq" for s in MODEL_STAGES}
    if a.multi_provider:
        routes["critic"]=a.critic_provider
        routes["revision"]=a.revision_provider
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
        prefix={}
        def choose(*args):
            if args[1] in prefix:
                return dict(prefix[args[1]])
            with patch.dict(os.environ,credentials):
                return hosted(*args)
        prior_configs=None
        if a.continue_from:
            previous_receipt=read_doc(private_dir(a.continue_from)/"receipt.json")
            historical_routes=prior_routes(previous_receipt)
            prior_configs={s:course_config(p) for s,p in historical_routes.items()}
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
            prior_files={}
            if a.continue_from:
                result["phase"]="verify_previous_workflow"
                previous=private_dir(a.continue_from)
                for name in ("receipt.json","workflow.json","workflow.sqlite"):
                    p=private_file(previous/name,8*1024*1024)
                    require(p.stat().st_nlink==1,"Independent historical artifact required")
                    prior_files[p]=file_identity(p)
                prior=read_doc(previous/"receipt.json")
                saved=read_doc(previous/"workflow.json")
                require(prior==previous_receipt,"Historical receipt changed before admission")
                prefix=continuation_prefix(prior,saved)
                require(all(configs[s]==prior_configs[s] for s in prefix),"Cannot change provider for accepted prefix")
                copied=folder/"prior-replay.sqlite"
                shutil.copyfile(previous/"workflow.sqlite",copied)
                def deny(*_):
                    raise AssertionError("Historical provider call prohibited")
                require(run(copied,row,check_source,mode="hosted",configs=prior_configs,chooser=deny)==saved,
                        "Historical durable workflow replay differs")
                require(all(file_identity(p)==v for p,v in prior_files.items()),"Historical evidence changed")
                result["continuation"]={"prior_receipt_sha256":digest(prior),"prior_workflow_sha256":digest(saved),
                    "reused_stages":list(prefix),"reused_model_responses":len(prefix),
                    "reused_reported_tokens":sum(v["total_tokens"] for v in prefix.values()),
                    "critic_provider":routes["critic"],"revision_provider":routes["revision"],
                    "prior_failed_http_status":403 if "critic" in prefix else 429}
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
            verified=out["outputs"]["verify"]; result.update(workflow=verified,model_requests=verified["model_requests"]-len(prefix))
            if prefix:
                result["continuation"]["new_reported_tokens"]=verified["reported_tokens"]-sum(v["total_tokens"] for v in prefix.values())
                result["continuation"]["new_provider_attempts"]=[x for x in verified["provider_attempts"] if x["stage"] not in prefix]
                require(0<=result["model_requests"]<=len(MODEL_STAGES)-len(prefix),"Continuation request budget exceeded")
            result["objective_evaluation"]=partial_evaluation(row,out["outputs"])
            def forbidden(*_):
                raise AssertionError("Model replay prohibited")
            require(run(*args,**dict(opts,chooser=forbidden))==out,"Replay differs")
            require(file_identity(path)==identity and revision()==result["engine_commit"]
                    and all(file_identity(p)==v for p,v in prior_files.items()),"Historical inputs changed")
            result["durable_replay_verified"]=True; result["historical_evidence_unchanged"]=True
            with (folder/"ASVS-evidence.md").open("x",encoding="utf-8") as f:
                f.write(markdown(row,PIN))
                for name,s in result["objective_evaluation"]["scores"].items():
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
