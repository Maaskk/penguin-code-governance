"""Create a new private review workspace with an independently rerun worker receipt.

The source admission, original review session, scanner bundles, catalog and
human events are never modified. No source excerpts, credential values, network,
scanner execution, hosted inference or automatic decisions. This is an explicit
trusted local publication onto a new copy, not a human-authenticated verdict.
"""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import tempfile

from app.durable_workflow import digest,encode
from app.product_pr import load_completed
from app.product_receipt import build,validate,visible,encode as receipt_encode
from app.product_runtime import run,hashfile,runtime_hash
from app.trusted_pr import worker_environment
from app.workspace_recovery import (backup,restore,verify,private_dir,private_file,
                                    file_identity,connect_read,inspect,sync_file)
from benchmark.local_review import source_binding
from benchmark.semantic_replay import replay
from benchmark.terminal_review import snapshot,triage_queue
from benchmark.verify_private_pr import verify_admission
from benchmark.product_cycle import persist,read_doc

PUBLISHER="local-semantic-replay-operator"
TABLES={"reports","events","users","scopes","product_reviews","pr_reviews",
        "pr_currentness","pipelines","submissions","engine_receipts",
        "pipeline_attempts","hosted_claim_receipts","delegation_receipts"}
MAX_CATALOG=8*1024**3


def require(ok,message):
    if not ok:
        raise ValueError(message)


def quiet(path):
    require(path.stat().st_nlink==1 and not any(
        Path(str(path)+s).exists() or Path(str(path)+s).is_symlink()
        for s in ("-wal","-shm","-journal")),"Independent quiescent workspace required")


def inventory(db):
    """Exact private table contents; never serialize these rows to a receipt."""
    tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND substr(name,1,7) != 'sqlite_'")}
    require({"reports","events","users","scopes","product_reviews","pr_reviews","pr_currentness"}<=tables<=TABLES,
            "Unexpected workspace schema")
    return {t:db.execute('SELECT * FROM "'+t+'" ORDER BY rowid LIMIT 10001').fetchall()
            for t in sorted(tables)}


def compare_rows(before,after,run_id,envelope):
    require(set(before)==set(after) and all(len(rows)<=10000 for rows in (*before.values(),*after.values())),
            "Workspace inventory exceeds budget")
    require(all(before[t]==after[t] for t in before if t!="product_reviews"),
            "Non-receipt workspace rows changed")
    original=before["product_reviews"]
    new=after["product_reviews"]
    require(len(original)==2 and len(new)==3 and new[:2]==original,
            "Historical receipt rows changed")
    require(new[-1][:4]==(run_id,envelope["sha256"],receipt_encode(envelope).decode(),PUBLISHER),
            "New receipt row differs")


def append_receipt(path,run_id,report,envelope,restricted):
    """Only called on a newly restored disposable copy by the trusted runner."""
    path=private_file(path)
    quiet(path)
    body,cases=validate(envelope,report)
    require(all(not (cases[r["id"]]["paths"]&restricted) or r["semantic_status"]=="restricted"
                for r in body["cases"]),"Restricted semantic evidence")
    with closing(sqlite3.connect(path,timeout=5)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        before=inventory(db)
        stored=db.execute("SELECT body FROM reports WHERE id=?",(run_id,)).fetchone()
        require(stored is not None,"Bound report missing")
        validate(envelope,json.loads(stored[0]))
        require(len(before["product_reviews"])==2,"Expected original two receipts")
        require(not any(r[1]==envelope["sha256"] for r in before["product_reviews"]),
                "New worker receipt must differ from original")
        db.execute("INSERT INTO product_reviews(run,digest,body,publisher) VALUES(?,?,?,?)",
                   (run_id,envelope["sha256"],receipt_encode(envelope).decode(),PUBLISHER))
        compare_rows(before,inventory(db),run_id,envelope)
    quiet(path)
    sync_file(path)


def compare_replay(envelope,report,observed,selected,runtime,restricted):
    body,cases=validate(envelope,report)
    old={r["case"]:r for r in observed["cases"]}
    investigations={r["case"]:r["semantic"] for r in runtime["outputs"]["A3_investigate"]["investigations"]}
    require(set(old)==set(investigations)=={r["id"] for r in body["cases"]}
            and body["deferred_cases"]==0,"Worker and replay case inventory differs")
    for row in body["cases"]:
        ident=row["id"]; prior=old[ident]; semantic=investigations[ident]
        require(row["semantic_status"]==prior["current_status"]==semantic["status"]
                and row["observations"]==prior["observations"]==semantic["observations"]
                and len(row["citation_ids"])==prior["verified_citations"],"Worker and replay observations differ")
        for citation in semantic["citations"]:
            path=citation["path"]
            require(path in cases[ident]["paths"] and path in selected and path not in restricted
                    and citation["sha256"]==selected[path] and citation["commit"]==report["commit"],
                    "Worker citation not bound to selected scanner source")
    return len(old)


def enrich(folder,job,database,session,repo,number,head,review_id,*,consent=False):
    require(consent is True,"Explicit local copy publication consent required")
    folder=private_dir(folder); job=private_dir(job)
    require(not any(folder.iterdir()),"New empty output directory required")
    database=private_file(database); session=private_dir(session)
    target=private_file(session/"workspace.sqlite")
    require(folder not in (job,session,database.parent) and job not in folder.parents and session not in folder.parents,
            "Independent output directory required")
    jobdb=private_file(job/"pr.sqlite"); scan=private_file(job/"head/scan.json",2*1024*1024)
    paths=(database,target,jobdb,scan)
    for p in paths:
        quiet(p)
    original={p:file_identity(p) for p in paths}
    with worker_environment():
        initial=snapshot(job,database,session,repo,number,head,review_id)
        observed=replay(job,database,session,repo,number,head,review_id,consent=True)
        dossier,reports=load_completed(job,repo,number,head)
        with closing(connect_read(jobdb)) as db:
            contract=json.loads(db.execute("SELECT contract FROM job WHERE id=1").fetchone()[0])["execution_contract"]
        require(digest(encode(contract))==dossier["contract_sha256"],"Sealed PR contract differs")
        mapping,run_id=source_binding(job,database,Path(contract["checkout"]),repo,number,head,review_id)
        require(run_id==initial["reports"]["ordinary"]["run_id"],"Ordinary run differs")
        selected=json.loads(scan.read_bytes())["selected"]
        restricted=set(contract["secret_paths"])
        require(not set(selected)&restricted,"Selected restricted source")
        catalog=Path(contract["catalog"]).absolute()
        private_dir(catalog.parent)
        require(catalog.is_file() and not catalog.is_symlink() and catalog.stat().st_nlink==1
                and 0<catalog.stat().st_size<=MAX_CATALOG,"Independent catalog required")
        quiet(catalog)
        require(hashfile(catalog)==contract["catalog_sha256"],"Original catalog bytes differ")
        bundle=private_file(job/"review_pr/ordinary/bundle.zip",256*1024*1024)
        secret=private_file(job/"review_pr/restricted/bundle.zip",256*1024*1024)
        runtime=run(bundle,catalog,folder/"runtime.sqlite",repo,head,
                    checkout=Path(mapping[repo]),secret_bundle=secret)
        require(runtime["status"]=="review_ready" and runtime["fresh_scanner_runs"]==runtime["model_requests"]==0
                and runtime["outputs"]["A4_review"]["automatic_decisions"]==0,"Current worker incomplete")
        report,old=reports["ordinary"]
        new=build(runtime)
        require(all(new["receipt"][k]==old["receipt"][k] for k in
                    ("repo","commit","report_binding","bundle_sha256","catalog_sha256","snapshot","total_cases","deferred_cases")),
                "New worker changed sealed report scope")
        require(new["receipt"]["runtime_sha256"]!=old["receipt"]["runtime_sha256"],
                "Expected updated runtime implementation")
        matched=compare_replay(new,report,observed,selected,runtime,restricted)
        persist(folder,"worker-receipt",new)
        # Copy the reviewer session, not the unreviewed admission: all genuine
        # human events and existing scoped account records must be preserved.
        checkpoint=folder/"session-backup"
        manifest=backup(target,checkpoint)
        require(verify(checkpoint)==manifest,"Session backup differs")
        copy=folder/"workspace.sqlite"
        restore(checkpoint,copy)
        append_receipt(copy,run_id,report,new,restricted)
        accepted=verify_admission(job,copy,repo,number,head,review_id)
        require(accepted["reports"]==verify_admission(job,target,repo,number,head,review_id)["reports"]
                and accepted["human_events"]==initial["session_human_events"]
                and accepted["workspace_table_counts"]["product_reviews"]==3,
                "Enriched copy admission differs")
        with closing(connect_read(target)) as a,closing(connect_read(copy)) as b:
            a.execute("BEGIN"); b.execute("BEGIN")
            compare_rows(inventory(a),inventory(b),run_id,new)
        view=visible(new,report,restricted)
        queue=triage_queue(initial["reports"]["ordinary"]["cases"],view)
        require(snapshot(job,database,session,repo,number,head,review_id)==initial
                and load_completed(job,repo,number,head)==(dossier,reports)
                and all(file_identity(p)==v for p,v in original.items())
                and hashfile(catalog)==contract["catalog_sha256"]
                and verify(checkpoint)==manifest,"Original evidence changed")
        quiet(catalog)
    result={"schema":"appsec.enriched-review.v1","status":"verified_local_copy",
            "workspace_review_id":review_id,"head":head,"output":str(folder),
            "workspace":str(copy),"original_receipt_sha256":old["sha256"],
            "new_receipt_sha256":new["sha256"],"workspace_sha256":file_identity(copy)["sha256"],
            "worker_runtime_sha256":new["receipt"]["runtime_sha256"],
            "matched_replay_cases":matched,"semantic_observations":sum(r["semantic_status"]=="syntactic_observation" for r in view["cases"]),
            "historical_receipts_preserved":2,"new_receipts":1,
            "human_events_preserved":initial["session_human_events"],
            "current_decision_counts":initial["reports"]["ordinary"]["current_decision_counts"],
            "triage_queue":queue,"source_unchanged":True,"session_unchanged":True,
            "catalog_unchanged":True,"scanner_invocations":0,"model_requests":0,
            "external_writes":0,"automatic_decisions":0,"production_approved":False,
            "limitations":["local_copy_not_active_session","trusted_local_publisher_not_attestation",
                           "syntax_not_exploitability","historical_not_live_currentness","no_automatic_closure"]}
    persist(folder,"receipt",result)
    return result


def overlay(folder,job,database,session,repo,number,head,review_id,*,consent=False):
    """Join a verified immutable enriched receipt to the *current* human session.

    The enriched copy is frozen; the original session remains the decision
    target. Later human events in that session are deliberately not discarded.
    No source replay or worker execution on this read-only path.
    """
    require(consent is True,"Explicit local evidence overlay consent required")
    folder=private_dir(folder)
    summary_path=private_file(folder/"receipt.json",2*1024*1024)
    worker_path=private_file(folder/"worker-receipt.json",256*1024)
    copy=private_file(folder/"workspace.sqlite")
    target=private_file(private_dir(session)/"workspace.sqlite")
    database=private_file(database)
    require(not copy.samefile(target) and not copy.samefile(database),"Independent enriched copy required")
    for p in (copy,target,database):
        quiet(p)
    identities={p:file_identity(p) for p in (summary_path,worker_path,copy,target,database)}
    doc=read_doc(summary_path)
    require(doc["schema"]=="appsec.enriched-review.v1" and doc["status"]=="verified_local_copy"
            and doc["workspace_review_id"]==review_id and doc["head"]==head
            and doc["workspace_sha256"]==identities[copy]["sha256"]
            and doc["production_approved"] is False and doc["new_receipts"]==1
            and doc["historical_receipts_preserved"]==2
            and all(doc[k] is True for k in ("source_unchanged","session_unchanged","catalog_unchanged")),
            "Enriched copy identity differs")
    checkpoint=folder/"session-backup"
    sealed=verify(checkpoint)
    envelope=read_doc(worker_path)
    require(envelope["sha256"]==doc["new_receipt_sha256"]
            and envelope["receipt"]["runtime_sha256"]==doc["worker_runtime_sha256"]==runtime_hash(),
            "Current worker receipt identity differs; new enrichment required")
    with worker_environment():
        live=snapshot(job,database,session,repo,number,head,review_id)
        _,reports=load_completed(job,repo,number,head)
        report,old=reports["ordinary"]
        require(old["sha256"]==doc["original_receipt_sha256"]
                and all(envelope["receipt"][k]==old["receipt"][k] for k in
                        ("repo","commit","report_binding","bundle_sha256","catalog_sha256","snapshot","total_cases","deferred_cases")),
                "Original and enriched report scope differs")
        validate(envelope,report)
        audit=verify_admission(job,copy,repo,number,head,review_id)
        run_id=live["reports"]["ordinary"]["run_id"]
        require(audit["reports"]["ordinary"]["run_id"]==run_id and
                audit["human_events"]==doc["human_events_preserved"],"Frozen copy scope differs")
        with closing(connect_read(checkpoint/"workspace.sqlite")) as a,closing(connect_read(copy)) as b:
            a.execute("BEGIN");b.execute("BEGIN")
            compare_rows(inventory(a),inventory(b),run_id,envelope)
        restricted={r["file"] for r in reports["restricted"][0]["findings"]}
        view=visible(envelope,report,restricted)
        queue=triage_queue(live["reports"]["ordinary"]["cases"],view)
        require(verify(checkpoint)==sealed and
                snapshot(job,database,session,repo,number,head,review_id)==live and
                all(file_identity(p)==v for p,v in identities.items()),"Overlay inputs changed")
    return {"schema":"appsec.enriched-review-overlay.v1","status":"verified_read_only_overlay",
            "workspace_review_id":review_id,"head":head,"original_receipt_sha256":old["sha256"],
            "new_receipt_sha256":envelope["sha256"],"human_events_at_enrichment":doc["human_events_preserved"],
            "current_session_human_events":live["session_human_events"],
            "current_decision_counts":live["reports"]["ordinary"]["current_decision_counts"],
            "triage_queue":queue,"decision_target_session":"original_review_session",
            "source_unchanged":True,"session_unchanged":True,"enriched_copy_unchanged":True,
            "scanner_invocations":0,"model_requests":0,"external_writes":0,"automatic_decisions":0,
            "production_approved":False,"limitations":["local_consistency_not_attestation",
            "syntax_not_exploitability","historical_not_live_currentness","no_automatic_decisions"]}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("job","database","session"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--repo",required=True)
    p.add_argument("--number",type=int,required=True)
    p.add_argument("--head",required=True)
    p.add_argument("--review-id",required=True)
    p.add_argument("--authorize-local-copy-publication",action="store_true",required=True)
    a=p.parse_args()
    os.umask(0o077)
    try:
        folder=Path(tempfile.mkdtemp(prefix="enriched-review-",dir=private_dir(a.session.absolute().parent)))
        result=enrich(folder,a.job,a.database,a.session,a.repo,a.number,a.head,a.review_id,
                      consent=a.authorize_local_copy_publication)
    except Exception as exc:
        result={"status":"incomplete","reason":type(exc).__name__,"production_approved":False}
    print(json.dumps(result,indent=2))
    return 0 if result["status"]=="verified_local_copy" else 2


if __name__=="__main__":
    raise SystemExit(main())
