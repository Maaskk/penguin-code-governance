"""Four-provider acceptance on the previously validated public fixture.

Offline tests always run. --live-providers permits at most one attempted
generation per provider; no implicit retry or paid fallback.
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from app.product_runtime import run
from app.provider_gateway import PROVIDERS,config,readiness
from app.vulnerability_catalog import Catalog
from benchmark.provider_preflight import inspect,discover_openrouter

STATE=Path.home()/".penguin-experiments"
CATALOG=STATE/"product-certfr-xndwcbb2/catalog.sqlite"
BUNDLE=STATE/"product-b2-dependencies-pgh6ndut/bundle.zip"
SNAPSHOT="42fd4f531ee3d306038389bf2cf39cefd3fe38dd6f56e0edab7af314904f3d6e"
SUITES=("test_provider_gateway","test_product_runtime","test_durable_workflow","test_catalog_api",
        "test_hosted_budget","test_delegation_provider","test_provider_preflight")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--live-providers",action="store_true")
    p.add_argument("--providers",nargs="+",choices=PROVIDERS,default=list(PROVIDERS),
                   help="Explicit subset; do not repeat previously accepted providers")
    p.add_argument("--catalog",type=Path,default=CATALOG)
    p.add_argument("--bundle",type=Path,default=BUNDLE)
    p.add_argument("--openrouter-model",default="google/gemma-4-26b-a4b-it:free")
    a=p.parse_args()
    if len(set(a.providers))!=len(a.providers):
        p.error("Duplicate provider selection")
    def git(*args):
        return subprocess.check_output(["git","-C",str(ROOT),*args],text=True,timeout=20).strip()
    if git("branch","--show-current")!="integration/r1-platform" or git("status","--porcelain","--untracked-files=no"):
        raise ValueError("Clean integration branch required")
    os.umask(0o077)
    out=Path(tempfile.mkdtemp(prefix="product-b3-providers-",dir=STATE))
    print("Results:",out,flush=True)
    summary={"schema":"appsec.product-b3-providers.v1","engine_commit":git("rev-parse","HEAD"),
             "tests":[],"providers":[],"selected_providers":a.providers,"max_generation_attempts":len(a.providers) if a.live_providers else 0,
             "fresh_scanner_runs":0,"production_approved":False}
    def save():
        tmp=out/"summary.tmp";tmp.write_text(json.dumps(summary,indent=2)+"\n");tmp.replace(out/"summary.json")
    save()
    env={k:v for k,v in os.environ.items() if k in ("PATH","HOME","LANG","LC_ALL","LC_CTYPE","TMPDIR","SYSTEMROOT")}
    env.update(PYTHONPATH=str(ROOT),APPSEC_HOSTED_OPT_IN="no")
    for suite in SUITES:
        log=out/(suite+".log")
        with log.open("w") as f:
            rc=subprocess.run([sys.executable,"-m","unittest","discover","-s","tests","-p",suite+".py","-v"],
                              cwd=ROOT,env=env,stdout=f,stderr=subprocess.STDOUT,timeout=180).returncode
        body=log.read_text(errors="replace");m=re.findall(r"Ran (\d+) tests? in",body)
        ok=rc==0 and bool(m) and int(m[-1])>0 and body.rstrip().endswith("OK")
        summary["tests"].append({"suite":suite,"status":"passed" if ok else "failed","tests":int(m[-1]) if m else 0,"log":log.name})
        print("PASSED" if ok else "FAILED",suite,flush=True)
        if not ok:
            print(body[-12000:],flush=True)
        save()
    if any(r["status"]!="passed" for r in summary["tests"]):
        summary["status"]="tests_failed";save();print("Summary:",out/"summary.json");return 1
    if not a.live_providers:
        summary["status"]="offline_checks_passed"
        save();print(json.dumps(summary,indent=2));print("Summary:",out/"summary.json");return 0
    if Catalog(a.catalog).sources()["snapshot"]!=SNAPSHOT:
        raise ValueError("Expected accepted CERT-FR catalog")
    # Explicit live switch authorizes this public fixture, not paid inference.
    os.environ.update(APPSEC_HOSTED_OPT_IN="yes",APPSEC_PUBLIC_BENCHMARK_CONSENT="yes")
    for provider in a.providers:
        row={"provider":provider,"status":"not_attempted","generation_attempts":0}
        summary["providers"].append(row)
        try:
            cfg=config(provider,a.openrouter_model if provider=="OpenRouter" else None)
            row["model"]=cfg["model"]
            metadata=inspect(provider)
            row["metadata_status"]=metadata["status"]
            row["metadata_http_status"]=metadata.get("http_status")
            ready=readiness(cfg)
            if metadata["status"]!="metadata_ok":
                row["reason"]="metadata_not_verified"
            elif ready!="ready":
                row["reason"]=ready
            elif provider=="OpenRouter" and (metadata.get("limit")!=0 or metadata.get("limit_remaining")!=0):
                row["reason"]="zero_key_limit_not_verified"
            else:
                if provider=="OpenRouter":
                    catalog=discover_openrouter()
                    row["free_catalog_status"]=catalog["status"]
                    row["free_model_count"]=catalog.get("free_text_model_count")
                    row["eligible_free_models"]=catalog.get("listed_models",[])
                    if cfg["model"] not in catalog.get("listed_models",[]):
                        row["reason"]="model_not_in_current_zero_price_text_catalog"
                elif cfg["model"] not in metadata.get("listed_models",[]) and "models/"+cfg["model"] not in metadata.get("listed_models",[]):
                    row["reason"]="model_not_in_metadata_page"
                if "reason" not in row:
                    # Write the budget reservation before invoking runtime. The runtime
                    # itself reserves its A3 stage before any network generation.
                    row.update(status="started",generation_attempts=None)
                    save()
                    args=(a.bundle,a.catalog,out/(provider+".sqlite"),"synthetic/dependency-fixture","a"*40)
                    print("Executing A3 provider follow-up:",provider,flush=True)
                    r=run(*args,provider=provider,model=cfg["model"])
                    (out/(provider+".json")).write_text(json.dumps(r,indent=2)+"\n")
                    again=run(*args,provider=provider,model=cfg["model"])
                    result=r["outputs"].get("A3_investigate",{}).get("hosted_followup",{})
                    decision=result.get("decision",{})
                    lookup=result.get("lookup")
                    replay=(not again["executed_stages_this_invocation"] and again["outputs"]==r["outputs"] and
                            again["status"]==r["status"])
                    row.update(status="accepted" if decision.get("status")=="accepted" and replay and r["status"]=="review_ready" else "incomplete",
                               runtime_status=r["status"],generation_attempts=r["model_requests"],
                               decision=decision,lookup=lookup,resume_no_new_stages=replay,
                               automatic_decisions=r["outputs"].get("A4_review",{}).get("automatic_decisions"))
        except Exception as e:
            # Do not emit exception content that might contain credentials or response text.
            row.update(status="failed_or_blocked",reason=type(e).__name__)
        print(json.dumps(row,sort_keys=True),flush=True);save()
    attempts=[r["generation_attempts"] for r in summary["providers"]]
    summary["generation_attempts"]=sum(attempts) if all(type(n) is int for n in attempts) else None
    summary["accepted_responses"]=sum(r["status"]=="accepted" for r in summary["providers"])
    summary["executed_followups"]=sum(r.get("lookup") is not None for r in summary["providers"])
    summary["additional_records"]=sum((r.get("lookup") or {}).get("additional_record_count",0) for r in summary["providers"])
    good=summary["accepted_responses"]==len(a.providers)
    summary["status"]=("all_four_provider_checks_passed" if len(a.providers)==4 else "selected_provider_checks_passed") if good else "partial_or_blocked"
    summary["limitations"]=["public_fixture_only","one_attempt_per_provider","no_paid_fallback",
        "external_free_account_controls_operator_asserted_not_billing_attestation",
        "followup_may_reconfirm_existing_record","no_model_accuracy_or_security_verdict_claim",
        "no_workspace_admission_or_deployment"]
    save();print(json.dumps(summary,indent=2));print("Summary:",out/"summary.json")
    return 0 if good else 1

if __name__=="__main__":
    raise SystemExit(main())
