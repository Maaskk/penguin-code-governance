"""Revalidate final course experiment and export an offline defense evidence package."""
import argparse
import json
import os
from pathlib import Path
import shutil
import tempfile
from app.agents import audit
from app.course_sast import run,course_config,MULTI,require
from app.course_evidence_report import reconcile,html_report
from app.product_receipt import digest
from app.product_runtime import source_anchor
from app.product_investigation import inspect_case
from app.sast_feedback_baseline import run as baseline,case_for,markdown
from app.source_evidence import GitEvidence
from app.trusted_pr import worker_environment
from app.workspace_recovery import private_dir,private_file,file_identity
from benchmark.course_sast_acceptance import partial_evaluation
from benchmark.sast_feedback_baseline import load_report,PIN
from benchmark.product_cycle import read_doc,persist,revision

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("checkout",type=Path)
    p.add_argument("--baseline",type=Path,required=True)
    p.add_argument("--live",type=Path,required=True)
    p.add_argument("--offline",type=Path,required=True)
    a=p.parse_args()
    os.umask(0o077)
    folder=Path(tempfile.mkdtemp(prefix="course-defense-",dir=private_dir(Path.home()/".penguin-experiments")))
    print("Evidence: "+str(folder),flush=True)
    with worker_environment():
        engine=revision(); paths={}
        for base,names in ((a.baseline,("receipt.json",)),(a.live,("receipt.json","workflow.json","workflow.sqlite")),
                           (a.offline,("receipt.json","workflow.json","workflow.sqlite"))):
            base=private_dir(base)
            for name in names:
                path=private_file(base/name,8*1024*1024)
                require(path.stat().st_nlink==1,"Independent historical artifact required")
                paths[path]=file_identity(path)
        old=read_doc(a.baseline/"receipt.json")
        report=load_report(); src=GitEvidence(a.checkout,PIN)
        require(baseline(report,src)==old and old["cases"]==old["severity_disagreements"]==8,"Baseline replay differs")
        row=old["rows"][0]; case=case_for(next(c for c in audit(report)["reviews"] if c["id"]==row["case"]))
        def check_source():
            result=inspect_case(src,case,source_anchor(src,case,set()))
            require(result==row["external_feedback"],"Source feedback differs")
            return result
        def deny(*_):
            raise AssertionError("No provider calls allowed")
        def replay(path,name,mode,routes):
            receipt=read_doc(path/"receipt.json"); workflow=read_doc(path/"workflow.json")
            required="verified_hosted_course_workflow" if mode=="hosted" else "verified_scripted_course_workflow"
            require(receipt["status"]==required and receipt["durable_replay_verified"] is True
                    and receipt["historical_evidence_unchanged"] is True,"Accepted checkpoint required")
            db=folder/(name+"-replay.sqlite")
            shutil.copyfile(path/"workflow.sqlite",db)
            configs={k:course_config(v) for k,v in routes.items()}
            require(run(db,row,check_source,mode=mode,configs=configs,chooser=deny)==workflow
                    and workflow["outputs"]["verify"]==receipt["workflow"],"Durable replay differs")
            return receipt,workflow
        print("CHECK live and offline durable workflow replay",flush=True)
        routes=dict(MULTI,critic="Groq",revision="Gemini")
        live,workflow=replay(a.live,"live","hosted",routes)
        offline,_=replay(a.offline,"offline","scripted_fixture",{s:"Groq" for s in MULTI})
        require(live["engine_commit"]=="2316c3aef091ac0c4bf21afce4e6b468857880ba"
                and offline["engine_commit"]=="d57b823dd0e91af442c94fa55761fed9941093f4"
                and live["workflow"]["accepted_model_responses"]==5
                and live["workflow"]["tool_executions"]==2,"Unexpected accepted experiments")
        objective=partial_evaluation(row,workflow["outputs"])
        require(objective==live["objective_evaluation"],"Objective evaluation differs")
        record=reconcile(row,workflow["outputs"])
        require(record["original_model_score"]==objective["scores"]["revision_post"],"Original score differs")
        require(all(file_identity(p)==v for p,v in paths.items()) and revision()==engine,"Historical evidence changed")
        summary={"schema":"appsec.course-defense.v1","status":"verified_course_defense_evidence",
                 "engine_commit":engine,"source_commit":PIN,"baseline_sha256":digest(old),
                 "live_receipt_sha256":digest(live),"offline_receipt_sha256":digest(offline),
                 "baseline_cases":old["cases"],"scanner_observations":old["scanner_observations"],
                 "parallelism":offline["parallelism"],"workflow":live["workflow"],"objective_evaluation":objective,
                 "original_revision_score":record["original_model_score"]["passed"],
                 "deterministic_correction_count":len(record["deterministic_corrections"]),
                 "historical_inputs_unchanged":True,"model_requests":0,"new_scans":0,
                 "automatic_decisions":0,"production_approved":False,"review_required":True,
                 "limitations":["single_public_development_case","reflection_and_new_evidence_not_isolated",
                                "offline_defense_view_not_production_workspace","codeql_and_mcp_not_validated_by_this_runner",
                                "two_live_providers_not_four"]}
        persist(folder,"review-record",record);persist(folder,"receipt",summary)
        with (folder/"index.html").open("x",encoding="utf-8") as out:
            out.write(html_report(summary,record))
        with (folder/"ASVS-final.md").open("x",encoding="utf-8") as out:
            out.write(markdown(row,PIN))
            out.write("\n## Model proposal and deterministic corrections\n\n")
            out.write("Original revision: "+str(record["original_model_score"]["passed"])+"/8. Original score preserved.\n")
            for k,v in record["deterministic_corrections"].items():
                out.write("- "+k+": "+str(v["proposed"])+" -> "+str(v["verified"])+" (verified evidence, not model success)\n")
        print(json.dumps(summary,indent=2))
    return 0

if __name__=="__main__":
    raise SystemExit(main())
