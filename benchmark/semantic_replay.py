"""Read-only source-bound semantic replay for an already admitted PR."""
import argparse
from collections import Counter
from contextlib import closing
import json
import os
from pathlib import Path

from app.durable_workflow import digest,encode
from app.product_pr import load_completed
from app.product_receipt import validate
from app.product_runtime import correlate,source_anchor,MAX_CASES
from app.product_investigation import inspect_case,route_for,MAX_SEMANTIC_CASES
from app.product_governance import guidance
from app.source_evidence import GitEvidence
from app.trusted_pr import worker_environment
from app.workspace_recovery import private_dir,private_file,file_identity,connect_read
from benchmark.local_review import source_binding
from benchmark.terminal_review import snapshot


def require(ok,message):
    if not ok:
        raise ValueError(message)


def investigate(report,receipt,source,selected,restricted,*,anchor=source_anchor,inspect=inspect_case):
    old={r["id"]:r for r in receipt["cases"]}
    cases=correlate(report)
    require(len(cases)<=MAX_CASES,"Case budget exceeded")
    rows=[]
    attempts=0
    for case in sorted(cases,key=lambda r:r["id"]):
        historic=old.get(case["id"])
        row={"case":case["id"],"historical_status":historic["semantic_status"] if historic else
             "product_evidence_unavailable","review_required":True,"applicability":"not_assessed",
             "route":None,"observations":[],"verified_citations":0,"selected_blob_verified":False}
        if (case["file"] in restricted or any(e["tool"]=="gitleaks" or e.get("file") in restricted for e in case["evidence"])
                or (historic and historic["semantic_status"]=="restricted")):
            row["current_status"]="restricted"
        elif not route_for(case):
            row["current_status"]="not_routed"
        elif case["file"] not in selected:
            row["current_status"]="outside_selected_source"
        elif attempts>=MAX_SEMANTIC_CASES:
            row["current_status"]="budget_deferred"
        else:
            attempts+=1
            anchored=anchor(source,case,restricted)
            if anchored["status"]!="verified_location_not_semantics":
                row["current_status"]="insufficient_evidence"
            else:
                expected=selected[case["file"]]
                require(anchored["citation"]["sha256"]==expected and anchored["citation"]["commit"]==report["commit"],
                        "Source differs from sealed scanner selection")
                row["selected_blob_verified"]=True
                r=inspect(source,case,anchored)
                require(r["review_required"] is True and all(
                        c["sha256"]==expected and c["commit"]==report["commit"] and c["path"]==case["file"]
                        for c in r["citations"]),"Semantic citation identity differs")
                row.update(current_status=r["status"],route=r["tool"],observations=r["observations"],
                           verified_citations=len(r["citations"]),verification_guidance=guidance(case,r)["text"])
        rows.append(row)
    return {"cases":rows,"attempted_routes":attempts,
            "historical_counts":dict(Counter(r["historical_status"] for r in rows)),
            "current_counts":dict(Counter(r["current_status"] for r in rows)),
            "newly_observed_cases":sum(r["historical_status"]!="syntactic_observation" and
                                      r["current_status"]=="syntactic_observation" for r in rows)}


def replay(job,database,session,repo,number,head,review_id,*,consent=False):
    require(consent is True,"Explicit immutable source replay consent required")
    job=private_dir(job)
    database=private_file(database)
    session=private_dir(session)
    target=private_file(session/"workspace.sqlite")
    jobdb=private_file(job/"pr.sqlite")
    scan=private_file(job/"head/scan.json",2*1024*1024)
    identities={p:file_identity(p) for p in (database,target,jobdb,scan)}
    with worker_environment():
        before=snapshot(job,database,session,repo,number,head,review_id)
        dossier,reports=load_completed(job,repo,number,head)
        with closing(connect_read(jobdb)) as db:
            db.execute("BEGIN")
            contract=json.loads(db.execute("SELECT contract FROM job WHERE id=1").fetchone()[0])["execution_contract"]
        require(digest(encode(contract))==dossier["contract_sha256"],"Sealed contract differs")
        mapping,run=source_binding(job,database,Path(contract["checkout"]),repo,number,head,review_id)
        require(run==before["reports"]["ordinary"]["run_id"],"Source and session run differ")
        source=GitEvidence(mapping[repo],head)
        selected=json.loads(scan.read_bytes())
        require(selected["commit"]==head and set(selected["selected"]).isdisjoint(contract["secret_paths"]),
                "Ordinary source selection differs")
        report,envelope=reports["ordinary"]
        receipt,_=validate(envelope,report)
        result=investigate(report,receipt,source,selected["selected"],set(contract["secret_paths"]))
        require(load_completed(job,repo,number,head)==(dossier,reports)
                and snapshot(job,database,session,repo,number,head,review_id)==before
                and all(file_identity(p)==v for p,v in identities.items()),
                "Historical source evidence or workspace changed")
    result.update(schema="appsec.semantic-replay.v1",status="verified_read_only_replay",
                  workspace_review_id=review_id,head=head,original_receipt_sha256=envelope["sha256"],
                  original_evidence_unchanged=True,session_unchanged=True,
                  scanner_invocations=0,model_requests=0,external_writes=0,automatic_decisions=0,
                  production_approved=False,limitations=["syntax_not_exploitability",
                  "docker_image_inheritance_and_runtime_not_assessed","no_credential_validity_claim",
                  "no_raw_source_or_literal_output","not_published_to_workspace","historical_not_live_currentness"])
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("job","database","session"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--repo",required=True)
    p.add_argument("--number",type=int,required=True)
    p.add_argument("--head",required=True)
    p.add_argument("--review-id",required=True)
    p.add_argument("--authorize-source-replay",action="store_true",required=True)
    a=p.parse_args()
    os.umask(0o077)
    try:
        r=replay(a.job,a.database,a.session,a.repo,a.number,a.head,a.review_id,
                 consent=a.authorize_source_replay)
    except Exception as exc:
        r={"status":"incomplete","reason":type(exc).__name__,"production_approved":False}
    print(json.dumps(r,indent=2))
    return 0 if r["status"]=="verified_read_only_replay" else 2


if __name__=="__main__":
    raise SystemExit(main())
