"""Headless access to an existing, sealed local review session.

Default: quiescent, read-only metadata. No server, browser, model or scanner.
Optional: write one explicitly operator-authored decision through the existing
authenticated, optimistic-version API, in-process, never on the original DB.
"""
import argparse
from collections import Counter
from contextlib import closing
import getpass
import json
import os
from pathlib import Path
import re
import sys
from unittest.mock import patch

from app.durable_workflow import digest,encode
from app.product_receipt import visible
from app.product_governance import GUIDANCE
from app.product_runtime import correlate
from app.product_investigation import route_for,PY_RULES,JAVA_RULES,DOCKER_RULES,dockerfile_path
from app.trusted_pr import worker_environment
from app.workspace_recovery import private_dir,private_file,connect_read,file_identity
from benchmark.local_review import check_session,guarded,require
from benchmark.verify_private_pr import verify_admission
from benchmark.release_rehearsal import ROOT

CASE=re.compile(r"[0-9a-f]{24}|manual-[0-9a-f]{32}")
KINDS={"submitted","decision","assignment","status","comment","evidence_request","evidence_response"}
STATUSES={"open","investigating","awaiting_evidence","reviewed"}


def triage_queue(summaries,receipt):
    """Join product evidence to its actual human decision target.

    Dependency-only product cases need not have a legacy workspace case.
    Never invent a target or promote a scanner observation to a verdict.
    """
    targets={r["id"]:r for r in summaries}
    rows=[]
    matched=set()
    for row in receipt["cases"]:
        legacy=row["legacy_case"]
        target=targets.get(legacy)
        require(legacy is None or target is not None,"Product review references missing workspace case")
        if legacy is not None:
            matched.add(legacy)
        restricted=row["semantic_status"]=="restricted"
        code=row["guidance"]
        require(code in GUIDANCE,"Unknown verification guidance")
        rows.append({"product_case":row["id"],"decision_target":legacy if not restricted else None,
                     "target_version":target["version"] if target is not None and not restricted else None,
                     "human_decision":target["human_decision"] if target is not None and not restricted else "not_assessed",
                     "kind":row["kind"],"scanner_priority":None if restricted else row["priority"],
                     "semantic_status":row["semantic_status"],
                     "observations":[] if restricted else row["observations"],
                     "source_citations":0 if restricted else len(row["citation_ids"]),
                     "catalog_references":0 if restricted else len(row["catalog_receipts"]),
                     "attention":"restricted" if restricted else row["attention"],
                     "guidance_code":code,"verification_guidance":GUIDANCE[code],
                     "applicability":"not_assessed","review_required":True})
    # No product receipt does not imply no vulnerability. Keep manual and
    # budget-deferred scanner cases visible without manufacturing semantic proof.
    for target in summaries:
        if target["id"] in matched:
            continue
        rows.append({"product_case":None,"decision_target":target["id"],
                     "target_version":target["version"],"human_decision":target["human_decision"],
                     "kind":"manual" if target["origin"]=="manual" else "scanner_finding",
                     "scanner_priority":target["scanner_priority"],"semantic_status":"product_evidence_unavailable",
                     "observations":[],"source_citations":0,"catalog_references":0,
                     "attention":"scanner_priority_review","guidance_code":"generic",
                     "verification_guidance":GUIDANCE["generic"],"applicability":"not_assessed",
                     "review_required":True})
    priority={"CRITICAL":0,"HIGH":1,"ERROR":1,"MEDIUM":2,"WARNING":2,
              "LOW":3,"NOTE":3,"INFO":4,"NONE":4,"UNKNOWN":5}
    return sorted(rows,key=lambda r:(r["human_decision"] in ("confirmed","dismissed"),
                 r["attention"]!="known_exploitation_reference",
                 priority.get(str(r["scanner_priority"]).upper(),5),
                 r["product_case"] or r["decision_target"] or ""))


def route_diagnostics(report,receipt,restricted_paths):
    """Describe current routing coverage, not a fresh semantic investigation."""
    known_tools={"semgrep","bandit","pmd","trivy","trivy-iac","trivy-native"}
    sealed={r["id"]:r for r in receipt["cases"]}
    result=[]
    for case in correlate(report):
        row=sealed.get(case["id"])
        status=row["semantic_status"] if row else "product_evidence_unavailable"
        if (status=="restricted" or case["file"] in restricted_paths
                or any(e["tool"]=="gitleaks" or e.get("file") in restricted_paths for e in case["evidence"])):
            result.append({"product_case":case["id"],"reason":"restricted","historical_semantic_status":"restricted",
                           "current_route":None,"review_required":True})
            continue
        tools=sorted({e["tool"] if e["tool"] in known_tools else "other" for e in case["evidence"]})
        path=case["file"]
        file_kind=("python" if path.endswith(".py") else "java" if path.endswith(".java")
                   else "yaml" if path.endswith((".yaml",".yml")) else "json" if path.endswith(".json")
                   else "dockerfile" if dockerfile_path(path) else "other")
        route=route_for(case)
        rules=[]
        for e in case["evidence"]:
            rule=e.get("rule","").rsplit(".",1)[-1]
            tool=e["tool"]
            if tool=="bandit" and re.fullmatch(r"B[0-9]{3}",rule):
                public_id=rule
            elif tool=="trivy-iac" and (rule in DOCKER_RULES or re.fullmatch(r"AVD-[A-Z]{2,12}-[0-9]{4,8}",rule)):
                public_id=rule
            elif ((tool in ("semgrep","bandit") and rule in PY_RULES)
                    or (tool in ("semgrep","pmd") and rule in JAVA_RULES)):
                public_id=rule
            else:
                public_id=None
            rules.append({"tool":tool if tool in known_tools else "other",
                          "known_rule":public_id,"rule_digest":digest(encode([tool,e.get("rule","")]))})
        if case["kind"]=="dependency_observation":
            reason="dependency_assessment_separate"
        elif route:
            reason="supported_route"
        elif not set(tools)&{"semgrep","bandit","pmd"}:
            reason="unsupported_scanner"
        elif file_kind not in ("python","java"):
            reason="unsupported_source_language"
        else:
            candidates=set()
            for e in case["evidence"]:
                single=dict(case,evidence=[e])
                value=route_for(single)
                if value:
                    candidates.add(value)
            reason="ambiguous_route" if len(candidates)>1 else "unmapped_rule"
        result.append({"product_case":case["id"],"historical_semantic_status":status,
                       "reason":reason,"current_route":".".join(route) if route else None,
                       "source_kind":file_kind,"tools":tools,"rules":rules,"review_required":True})
    return {"cases":result,"case_counts":dict(Counter(r["reason"] for r in result)),
            "historical_semantic_status_counts":dict(Counter(r["historical_semantic_status"] for r in result)),
            "source_reads":0,"new_semantic_executions":0,"applicability":"not_assessed"}


def inventory(db,audit,repo,head,actor):
    # Reuse exactly the existing workspace reducer; no parallel lifecycle rules.
    sys.path[:0]=[str(ROOT/"app"),str(ROOT/"deploy")]
    from workspace import cases
    expected=audit["reports"]
    require(set(expected)=={"ordinary","restricted"},"Expected separated report pair")
    keys={r["run_id"] for r in expected.values()}
    require(len(keys)==2 and {r[0] for r in db.execute("SELECT id FROM reports")}==keys,
            "Unexpected session reports")
    events=db.execute("SELECT run,finding,kind,body FROM events ORDER BY seq LIMIT 10001").fetchall()
    require(len(events)<=10000 and len(events)==audit["human_events"],
            "Unexpected event inventory")
    versions={}
    for run,fid,kind,raw in events:
        require(run in keys and isinstance(fid,str) and CASE.fullmatch(fid)
                and kind in KINDS and isinstance(raw,str) and len(raw)<=8192,
                "Unexpected session event")
        body=json.loads(raw)
        key=(run,fid)
        version=versions.get(key,0)+1
        require(body.get("reviewer")==actor and type(body.get("version")) is int
                and body["version"]==version,"Unexpected event actor or version")
        versions[key]=version
    restricted=json.loads(db.execute("SELECT body FROM reports WHERE id=?",
                                     (expected["restricted"]["run_id"],)).fetchone()[0])
    restricted_paths={r["file"] for r in restricted["findings"]}
    result={}
    for label,record in expected.items():
        key=record["run_id"]
        report=json.loads(db.execute("SELECT body FROM reports WHERE id=?",(key,)).fetchone()[0])
        require(report["repo"]==repo and report["commit"]==head,"Report scope differs")
        rows=db.execute("SELECT body FROM product_reviews WHERE run=?",(key,)).fetchall()
        require(len(rows)==1,"Expected exactly one sealed review receipt per report")
        receipt=visible(json.loads(rows[0][0]),report,restricted_paths)
        items=cases(db,key,report)
        require(all(fid in items for run,fid in versions if run==key),"Orphan event")
        require(all(item["version"]==versions.get((key,fid),0) for fid,item in items.items()),
                "Event reducer version differs")
        summaries=[]
        for fid,item in sorted(items.items()):
            status=item["status"]
            require(CASE.fullmatch(fid) and status in STATUSES,"Invalid review state")
            decision=item.get("decision")
            verdict=decision["status"] if decision else "pending"
            require(verdict in ("pending","confirmed","dismissed","deferred"),"Invalid verdict")
            summaries.append({"id":fid,"origin":item["origin"],"version":item["version"],
                "lifecycle":status,"human_decision":verdict,
                "scanner_priority":item.get("priority") if label=="ordinary" else None,
                "tools":sorted({r["tool"] for r in item["evidence"]})})
        result[label]={"run_id":key,"scanner_observations":record["observations"],
            "workspace_scanner_cases":sum(x["origin"]=="scanner" for x in summaries),
            "workspace_manual_cases":sum(x["origin"]=="manual" for x in summaries),
            "product_cases":receipt["total_cases"],"budget_deferred_product_cases":receipt["deferred_cases"],
            "scanner_status":record["tools"],"lifecycle_counts":dict(Counter(x["lifecycle"] for x in summaries)),
            "current_decision_counts":dict(Counter(x["human_decision"] for x in summaries)),
            "semantic_status_counts":dict(Counter(x["semantic_status"] for x in receipt["cases"])),
            "cases":summaries if label=="ordinary" else [],
            "triage_queue":triage_queue(summaries,receipt) if label=="ordinary" else [],
            "routing_diagnostics":route_diagnostics(report,receipt,restricted_paths) if label=="ordinary" else None,
            "product_review_metadata":[{k:r[k] for k in ("id","legacy_case","kind","priority",
                 "semantic_status","guidance","attention","applicability")} for r in receipt["cases"]]
                 if label=="ordinary" else []}
    return result


def snapshot(job,source,session,repo,number,head,review_id):
    source=private_file(source)
    session=private_dir(session)
    target=private_file(session/"workspace.sqlite")
    require(not source.samefile(target),"Independent session required")
    original_identity=file_identity(source)
    target_identity=file_identity(target)
    checked=check_session(job,source,session,repo,number,head,review_id)
    audit=verify_admission(job,target,repo,number,head,review_id)
    require(audit["workspace_table_counts"]["events"]==audit["human_events"]
            and audit["workspace_table_counts"]["reports"]==2
            and audit["workspace_table_counts"]["product_reviews"]==2
            and audit["workspace_table_counts"]["pr_reviews"]==1,
            "Expected dedicated review session")
    with closing(connect_read(target)) as db:
        db.execute("BEGIN")
        accounts=db.execute("SELECT name FROM users").fetchall()
        require(len(accounts)==1,"Expected one scoped reviewer")
        actor=accounts[0][0]
        reports=inventory(db,audit,repo,head,actor)
    require(file_identity(source)==original_identity and file_identity(target)==target_identity,
            "Workspace changed during read-only snapshot")
    require(not any(Path(str(target)+s).exists() for s in ("-wal","-shm","-journal")),
            "Review session is not quiescent")
    return {"schema":"appsec.terminal-review.v1","status":"verified_read_only",
            "workspace_review_id":review_id,"pr":audit["pr"],
            "session_human_events":checked["session_human_events"],
            "decision_event_counts":checked["decision_events"],"reports":reports,
            "selected_secret_execution":audit["selected_secret_execution"],
            "historical_currentness_receipts":audit["historical_currentness_receipts"],
            "snapshot_sha256":digest(encode(reports)),"source_unchanged":True,"session_unchanged":True,
            "scanner_invocations":0,"model_requests":0,"external_writes":0,
            "production_approved":False,"limitations":["local_consistency_not_attestation",
            "historical_not_live_currentness","scanner_claims_not_confirmed_vulnerabilities",
            "product_cases_and_workspace_cases_may_differ","no_automatic_human_decisions",
            "restricted_source_and_raw_messages_omitted"]}


def decision_input(path):
    path=private_file(path,8192)
    require(path.stat().st_nlink==1,"Independent private decision file required")
    raw=path.read_bytes()
    require(len(raw)<=8192,"Decision file exceeds budget")
    doc=json.loads(raw)
    require(isinstance(doc,dict) and set(doc)=={"case","expected_version","status","priority","reason"}
            and isinstance(doc["case"],str) and CASE.fullmatch(doc["case"]),
            "Expected explicit case and decision fields")
    return doc


def record(job,source,session,repo,number,head,review_id,document,username,password,*,consent=False):
    require(consent is True,"Explicit operator-authored decision consent required")
    before=snapshot(job,source,session,repo,number,head,review_id)
    source=private_file(source)
    target=private_file(private_dir(session)/"workspace.sqlite")
    original=file_identity(source)
    key=before["reports"]["ordinary"]["run_id"]
    fid=document["case"]
    require(any(row["id"]==fid for row in before["reports"]["ordinary"]["cases"]),
            "Only an ordinary investigation may be decided")
    sys.path[:0]=[str(ROOT/"app"),str(ROOT/"deploy")]
    import store
    from workspace import Decision
    from server import app
    from fastapi.testclient import TestClient
    payload=Decision.model_validate({k:v for k,v in document.items() if k!="case"}).model_dump()
    # The existing API performs authentication, repository scope, role and
    # expected-version checks; never insert an event directly.
    with worker_environment(),patch.object(store,"DB",target),patch.dict(os.environ,
            {"PENGUIN_AUTH":"accounts","REVIEW_SOURCE_CHECKOUTS":"{}",
             "REVIEW_ENGINE_PUBLISHERS":"","PENGUIN_CATALOG_DB":str(target.parent/"unavailable.sqlite")}):
        with TestClient(guarded(app),base_url="http://localhost") as client:
            response=client.post(f"/api/runs/{key}/findings/{fid}/decision",
                                 auth=(username,password),json=payload)
            status=response.status_code
            require(status==200,"Decision not accepted (authentication, scope or stale version)")
            saved=response.json()
            require(saved["version"]==payload["expected_version"]+1
                    and saved["reviewer"]==username and saved["status"]==payload["status"],
                    "Decision acknowledgement differs")
    after=snapshot(job,source,session,repo,number,head,review_id)
    require(file_identity(source)==original and after["session_human_events"]==before["session_human_events"]+1,
            "Unexpected session mutation")
    return {"schema":"appsec.terminal-review-decision.v1","status":"operator_decision_recorded",
            "case":fid,"version":saved["version"],"human_decision":saved["status"],
            "source_unchanged":True,"review_required":True,"production_approved":False,
            "model_requests":0,"external_writes":0}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--job",type=Path,required=True)
    p.add_argument("--database",type=Path,required=True)
    p.add_argument("--session",type=Path,required=True)
    p.add_argument("--repo",required=True)
    p.add_argument("--number",type=int,required=True)
    p.add_argument("--head",required=True)
    p.add_argument("--review-id",required=True)
    p.add_argument("--authorize-local-human-review",action="store_true",required=True)
    p.add_argument("--enrichment",type=Path,help="Read verified enriched evidence alongside original human session")
    p.add_argument("--decision-file",type=Path)
    p.add_argument("--reviewer")
    p.add_argument("--authorize-operator-decision",action="store_true")
    a=p.parse_args()
    os.umask(0o077)
    args=(a.job,a.database,a.session,a.repo,a.number,a.head,a.review_id)
    try:
        require(bool(a.decision_file)==bool(a.authorize_operator_decision)==bool(a.reviewer),
                "Decision file, reviewer and separate explicit consent must be supplied together")
        require(not (a.enrichment and a.decision_file),"Evidence overlay is read-only; decisions use original session")
        if a.decision_file:
            require(sys.stdin.isatty(),"Interactive terminal required")
            doc=decision_input(a.decision_file)
            result=record(*args,doc,a.reviewer,getpass.getpass("Existing reviewer password: "),
                          consent=a.authorize_operator_decision)
        elif a.enrichment:
            from benchmark.enriched_review import overlay
            result=overlay(a.enrichment,*args,consent=True)
        else:
            result=snapshot(*args)
    except KeyboardInterrupt:
        result={"status":"cancelled","production_approved":False}
    except Exception as exc:
        result={"status":"incomplete","reason":type(exc).__name__,
                "production_approved":False,"automatic_retry_authorized":False}
    print(json.dumps(result,indent=2))
    return 0 if result["status"] in ("verified_read_only","verified_read_only_overlay","operator_decision_recorded") else 2


if __name__=="__main__":
    raise SystemExit(main())
