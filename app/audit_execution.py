"""Trusted local tools for an admitted workspace audit. Target programs never execute."""
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

from . import agents, course_sast, provider_gateway
from .operational_scan import capture, image_id, PMD, SEMGREP, ROOT
from .review import read_scan
from .source_evidence import GitEvidence
from .product_runtime import source_anchor
from .product_investigation import inspect_case
from .sast_feedback_baseline import initial, case_for

PUBLIC = ("OWASP-Benchmark/BenchmarkJava", "cf1a3e951c25e07dee587d5d6f5474f22f81928c")


def public_snapshot(report):
    return ((report["repo"], report["commit"]) == PUBLIC and
            report.get("snapshot_scope") == "public_owasp_digest_cohort")


def live_java(report, checkout, folder, check, *, context=False):
    if not public_snapshot(report):
        raise ValueError("Public snapshot required")
    source = GitEvidence(checkout, report["commit"])
    paths = sorted({r["file"] for r in report["findings"]})
    if not 1 <= len(paths) <= 32:
        raise ValueError("Snapshot size limit")
    # The output directory is private, including partial artifacts on failure.
    details = {}
    new = dict(report, title="Public Java snapshot with fresh Semgrep and PMD results",
               coverage=dict(report["coverage"]),tools=dict(report["tools"]),
               findings=[r for r in report["findings"] if r["tool"] == "codeql"])
    with tempfile.TemporaryDirectory() as temp:
        src = Path(temp)/"src"
        src.mkdir()
        manifest = {}
        for name in paths:
            if not name.endswith(".java"):
                raise ValueError("Unexpected public snapshot path")
            cite = source.lookup(name,1,1)
            raw = source._git("cat-file","blob",cite["blob"])
            if hashlib.sha256(raw).hexdigest() != cite["sha256"]:
                raise ValueError("Source binding changed")
            target = src/name
            target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(raw)
            manifest[name] = cite["sha256"]
        configs = (
            ("semgrep",SEMGREP,"rules.yml",["semgrep","scan","--metrics=off","--disable-version-check",
             "--no-git-ignore","--strict","--config","/policy.yml","--sarif","/src"],"/policy.yml"),
            ("pmd",PMD,"pmd-product.xml",["check","-d","/src","-R","/policy.xml","-f","sarif",
             "--no-progress","--no-cache","--no-fail-on-violation"],"/policy.xml"))
        for tool,image,rule,args,mount in configs:
            check()
            artifact = folder/(tool+".sarif")
            policy = ROOT/rule
            code = None
            try:
                local_image = image_id(image)
                code = capture(artifact,local_image,args,[(src,"/src","ro"),(policy,mount,"ro")],check=check)
            except TimeoutError:
                raise
            except (OSError,ValueError,subprocess.SubprocessError):
                # A failed invocation must not suppress another scanner or hide partial results.
                artifact.with_suffix(".exitcode").write_text("1\n")
            rows,receipt = read_scan(artifact)
            selected = [dict(row,tool=tool,state="Snapshot") for row in rows if row["file"] in manifest]
            if len(rows) != len(selected):
                receipt["issues"] = sorted(set(receipt["issues"])|{"outside_input_scope"})
            new["coverage"][tool] = {"head":receipt}
            new["tools"][tool] = "incomplete" if receipt["issues"] else "complete"
            new["findings"].extend(selected)
            details[tool] = dict(origin="worker_execution",image=image,exit_code=code,argv=args,
                                 policy_sha256=hashlib.sha256(policy.read_bytes()).hexdigest(),artifact=receipt)
    details["codeql"] = dict(origin="admitted_artifact",artifact=new["coverage"]["codeql"]["head"],
                             diagnostics=new["codeql_diagnostics"])
    if context:
        from .audit_codeql import scan
        rows,receipt,notices,details["codeql"] = scan(source,paths,folder/"codeql",check)
        new["findings"] = [r for r in new["findings"] if r["tool"]!="codeql"] + rows
        new["coverage"]["codeql"] = {"head":receipt}
        new["tools"]["codeql"] = "incomplete" if receipt["issues"] else "complete"
        new["codeql_diagnostics"] = notices
    return new,dict(scanners=details,source_manifest=manifest)


def grouping(report):
    groups = agents.audit(dict(report))["reviews"]
    return {"mode":"deterministic","agent":"Déduplicateur","observations":len(report["findings"]),
            "groups":[{"id":g["id"],"relation":g.get("correlation","single_location"),
                       "evidence":[{"tool":r["tool"],"source_ref":r.get("source_ref"),
                                    "location_index":r.get("location_index")} for r in g["evidence"]]}
                      for g in groups]}


def investigate(report, checkout, folder, inference, check, restricted, *, local=None):
    public = public_snapshot(report)
    source = GitEvidence(checkout,report["commit"]) if public and checkout else None
    if local and not public:
        source = GitEvidence(local,report["commit"])
    result = []
    model = {"status":"no_eligible_case","model_requests":0}
    routes = {}
    if public and inference=="hosted":
        for name in ("Groq","Gemini","OpenRouter","Alibaba"):
            try:
                cfg = course_sast.course_config(name)
                routes[name] = provider_gateway.readiness(cfg)
            except ValueError:
                routes[name] = "configuration_unavailable"
    ready = [name for name in routes if routes[name]=="ready"]
    if inference=="offline" or not public or not ready:
        model["status"] = "offline" if inference=="offline" else "private_egress_disabled" if not public else "no_ready_free_route"
    for review in report["reviews"]:
        check()
        case = case_for(review)
        levels = {r["severity"] for r in case["evidence"]}
        entry = {"id":case["id"],"scanner_priority":case["priority"],"disagreement":len(levels)>1,
                 "levels":sorted(levels),"review_required":True}
        def probe():
            return inspect_case(source,case,source_anchor(source,case,restricted))
        signal = probe()
        entry.update(source_status=signal["status"],tool=signal["tool"],
                     citations=[c["id"] for c in signal["citations"]])
        result.append(entry)
        if (model["status"]!="no_eligible_case" or case["family"]!="hash-policy"
            or levels!={"warning","error"} or {r["tool"] for r in case["evidence"]}!={"semgrep","pmd"}
            or signal["status"]!="syntactic_observation" or len(signal["observations"])!=1):
            continue
        preferred = {"plan":"Groq","critic":"Groq","zero_shot":"Gemini","few_shot":"Gemini","revision":"Gemini"}
        configs = {stage:course_sast.course_config(name if name in ready else ready[0])
                   for stage,name in preferred.items()}
        def dispatch(cfg,stage,path,raw):
            check()
            return course_sast.hosted(cfg,stage,path,raw)
        workflow = course_sast.run(folder/"reflection.sqlite",{"V1":initial(review)},probe,
                                   mode="hosted",configs=configs,chooser=dispatch)
        model = {"status":workflow["status"],"case":case["id"],"stages":workflow["outputs"],
                 "model_requests":sum(v.get("attempted") is True for v in workflow["outputs"].values()),
                 "routes":{s:{"provider":c["provider"],"model":c["model"]} for s,c in configs.items()}}
    return {"agent":"Évaluateur-Sévérité","assessments":result,"reflection":model,"readiness":routes}


def write_up(report, investigation):
    return {"agent":"Rédacteur-ASVS","mode":"deterministic_evidence_export",
            "mapped":[{"case":r["id"],"assessment":r["asvs_assessment"]} for r in report["reviews"]
                      if r.get("asvs_assessment")],"human_review_cases":len(report["reviews"]),
            "reflection_status":investigation["reflection"]["status"],
            "source_checks":[{"case":x["id"],"status":x["source_status"],"citations":x["citations"]}
                             for x in investigation["assessments"]],
            "model_proposal":investigation["reflection"].get("stages",{}).get("revision",{}).get("value"),
            "proposal_verification":investigation["reflection"].get("stages",{}).get("verify",{}).get("final_proposal_supported"),
            "automatic_decisions":0,
            "coverage":report["tools"],"review_required":True}
