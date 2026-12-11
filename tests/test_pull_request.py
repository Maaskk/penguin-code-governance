import copy
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import unittest
from unittest.mock import patch

from app.pr_intake import normalize,bind
from app.product_pr import run,load_completed,STAGES,bind_review_artifacts
from app.durable_workflow import encode,digest
from app.product_runtime import hashfile
from app.operational_scan import selected_tree,tree
from test_operational_pipeline import OperationalPipelineTest as Fixture,REPO,SECRET_PATH
from test_product_scanners import commit

ROOT=Path(__file__).resolve().parents[1]


def metadata(repo,base,head,number=7):
    r={"full_name":repo,"id":21}
    return {"id":111,"number":number,"state":"open","draft":False,
            "base":{"repo":dict(r),"sha":base},"head":{"repo":dict(r),"sha":head},
            "title":"PRIVATE_TITLE","body":"PRIVATE_BODY"}


class PullRequestTest(unittest.TestCase):
    setUp=Fixture.setUp
    fake_scan=Fixture.fake_scan

    def doc(self):
        return metadata(REPO,self.revisions["baseline"],self.revisions["introduced"])

    def invoke(self,doc=None):
        def capture(checkout,rev,paths,out,policy,cache,*,allow_absent,synthetic=False):
            self.assertTrue(allow_absent)
            r=self.fake_scan(checkout,rev,paths,out,policy,cache,synthetic=True)
            r["secret_present_count"]=1
            (out/"scan.json").write_bytes(encode(r))
            return r
        with patch("app.product_pr.policy_binding",return_value=self.policy),patch("app.product_pr.scan_revision",side_effect=capture):
            return run(self.job,self.checkout,doc or self.doc(),REPO,7,[SECRET_PATH],self.catalog,
                       "sha256:"+"b"*64,self.root)

    def test_pr_identity_strict_and_metadata_not_retained(self):
        r=normalize(self.doc(),REPO,7)
        self.assertNotIn("PRIVATE",str(r))
        for field,value in (("state","closed"),("number",8),("id",True),("draft",None)):
            with self.assertRaises(ValueError):
                normalize(dict(self.doc(),**{field:value}),REPO,7)
        for bad in (None,{"full_name":"other/repo","id":22},{"full_name":REPO,"id":22}):
            d=self.doc();d["head"]["repo"]=bad
            with self.assertRaises(ValueError):
                normalize(d,REPO,7)
        d=self.doc();d["head"]["sha"]="main"
        with self.assertRaises(ValueError):
            normalize(d,REPO,7)

    def test_diverged_base_uses_actual_merge_base(self):
        subprocess.run(["git","-C",str(self.checkout),"checkout","--detach",self.revisions["baseline"]],
                       check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        tip=commit(self.checkout,{"base-only.txt":"independent base change\n"})
        doc=metadata(REPO,tip,self.revisions["introduced"])
        bound=bind(self.checkout,normalize(doc,REPO,7),[SECRET_PATH])
        self.assertEqual(bound["base_tip"],tip)
        self.assertEqual(bound["merge_base"],self.revisions["baseline"])
        self.assertEqual(bound["comparison"],"merge_base_to_head")
        result=self.invoke(doc)
        self.assertEqual(result["status"],"review_ready")
        self.assertEqual(self.calls,[self.revisions["baseline"],self.revisions["introduced"]])

    def test_new_selected_secret_file_scope_and_missing_path(self):
        p="new-secret.txt"
        head=commit(self.checkout,{p:"synthetic file\n"})
        doc=metadata(REPO,self.revisions["introduced"],head)
        r=bind(self.checkout,normalize(doc,REPO,7),[p])
        self.assertEqual(r["merge_base"],self.revisions["introduced"])
        _,before=tree(self.checkout,r["merge_base"])
        _,after=tree(self.checkout,head)
        self.assertNotIn(p,before)
        self.assertNotIn(p,selected_tree(after,{p})[0])
        with self.assertRaises(ValueError):
            bind(self.checkout,normalize(doc,REPO,7),["absent.txt"])

    def test_private_completed_receipts_replay_and_tamper(self):
        first=self.invoke()
        self.assertEqual(first["status"],"review_ready",
            (self.job/"failure.json").read_text() if (self.job/"failure.json").exists() else first["completed"])
        self.assertEqual(first["completed"],list(STAGES))
        self.assertEqual(first["new_scanner_invocations"],16)
        again=self.invoke()
        self.assertEqual(again["executed_stages"],[])
        self.assertEqual(again["new_scanner_invocations"],0)
        self.assertEqual(len(self.calls),2)
        d,reports=load_completed(self.job,REPO,7,self.revisions["introduced"])
        self.assertEqual(d["reports"]["ordinary"]["cases"],1)
        self.assertEqual(d["reports"]["restricted"]["cases"],1)
        self.assertEqual(d["selected_secret_execution"]["common_selected_paths"],1)
        self.assertEqual(d["selected_secret_execution"]["head"]["reported_observations"],1)
        self.assertFalse(d["selected_secret_execution"]["automatic_closure"])
        self.assertNotIn("PRIVATE",str(d))
        self.assertFalse(d["production_approved"])
        scans={s:copy.deepcopy(first["outputs"]["scan_"+s]) for s in ("base","head")}
        bind_review_artifacts(self.job,scans,reports)
        scans["base"]["artifacts"]["semgrep.exitcode"]="0"*64
        with self.assertRaisesRegex(ValueError,"differs from scan stage"):
            bind_review_artifacts(self.job,scans,reports)
        with self.assertRaises(ValueError):
            load_completed(self.job,REPO,8,self.revisions["introduced"])
        with self.assertRaises(ValueError):
            load_completed(self.job,REPO,7,self.revisions["corrected"])
        p=self.job/"review_pr/ordinary/receipt.json"
        p.write_bytes(p.read_bytes()+b" ")
        with self.assertRaises(ValueError):
            load_completed(self.job,REPO,7,self.revisions["introduced"])

    def test_failed_stage_does_not_retry(self):
        args=(self.job,self.checkout,self.doc(),REPO,7,[SECRET_PATH],self.catalog,"sha256:"+"b"*64,self.root)
        with patch("app.product_pr.policy_binding",return_value=self.policy),patch("app.product_pr.scan_revision",side_effect=OSError) as scan:
            a=run(*args);b=run(*args)
        self.assertEqual(a["status"],"failed")
        self.assertEqual(b["status"],"failed")
        self.assertIsNone(a["new_scanner_invocations"])
        scan.assert_called_once()
        with self.assertRaises(ValueError):
            load_completed(self.job,REPO,7,self.revisions["introduced"])

    def test_currentness_receipt_atomic_historical_and_scoped(self):
        from datetime import datetime,timezone,timedelta
        from app.pr_remote import currentness_receipt,scope
        from app.trusted_pr import minimal_metadata
        self.assertEqual(self.invoke()["status"],"review_ready")
        dossier,reports=load_completed(self.job,REPO,7,self.revisions["introduced"])
        expected=scope(dossier["pr"])
        receipt=currentness_receipt(expected,minimal_metadata(expected))
        sys.path[:0]=[str(ROOT/"app"),str(ROOT/"deploy")]
        import store
        import pr_store
        from accounts import provision
        from server import app
        from fastapi.testclient import TestClient
        password="disposable-pr-fixture-password"
        with patch.object(store,"DB",self.root/"currentness.sqlite"),patch.dict(os.environ,PENGUIN_AUTH="accounts"):
            provision("reader","viewer",password,[REPO])
            provision("other","reviewer",password,["unrelated/repo"])
            expired=dict(receipt,checked_at=(datetime.now(timezone.utc)-timedelta(minutes=5)).isoformat())
            mismatched=dict(receipt,pr=dict(expected,head="f"*40))
            for invalid in (expired,mismatched,dict(receipt,remote_attestation=True),dict(receipt,private="not allowed")):
                with self.assertRaises(ValueError):
                    pr_store.admit(dossier,reports,currentness=invalid)
            with store.database() as db:
                self.assertEqual(db.execute("SELECT count(*) FROM reports").fetchone()[0],0)
            first=pr_store.admit(dossier,reports,currentness=receipt)
            self.assertTrue(first["currentness_digest"])
            self.assertEqual(pr_store.admit(dossier,reports,currentness=receipt)["currentness_digest"],first["currentness_digest"])
            self.assertIsNone(pr_store.admit(dossier,reports)["currentness_digest"])
            # New currentness observations do not rewrite historical dossier identity.
            later=dict(receipt,checked_at=datetime.now(timezone.utc).isoformat())
            second=pr_store.admit(dossier,reports,currentness=later)
            self.assertEqual(first["id"],second["id"])
            self.assertNotEqual(first["currentness_digest"],second["currentness_digest"])
            with TestClient(app,base_url="http://localhost") as client:
                path="/api/workspace/pr-reviews/"+first["id"]
                reader=("reader",password)
                response=client.get(path+"/currentness",auth=reader)
                self.assertEqual(response.status_code,200)
                body=response.json()
                self.assertEqual(body["total"],2)
                self.assertFalse(body["remote_attestation"])
                self.assertEqual(client.get(path,auth=reader).json()["remote_currentness"],"not_checked")
                self.assertEqual(client.get(path+"/currentness",auth=("other",password)).status_code,404)
                self.assertEqual(client.get(path+"/currentness").status_code,401)
            with patch.object(pr_store,"currentness_table",side_effect=RuntimeError("fixture failure")):
                with self.assertRaises(RuntimeError):
                    pr_store.admit(dossier,reports,currentness=receipt)
            with store.database() as db:
                self.assertEqual(db.execute("SELECT count(*) FROM pr_currentness").fetchone()[0],2)

    def test_concurrent_private_admission_has_one_durable_review(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        from app.pr_remote import scope,currentness_receipt
        from app.product_runtime import private_db
        from app.trusted_pr import minimal_metadata
        self.assertEqual(self.invoke()["status"],"review_ready")
        dossier,reports=load_completed(self.job,REPO,7,self.revisions["introduced"])
        expected=scope(dossier["pr"])
        current=currentness_receipt(expected,minimal_metadata(expected))
        sys.path[:0]=[str(ROOT/"app"),str(ROOT/"deploy")]
        import store
        import pr_store
        target=self.root/"concurrent.sqlite"
        ready=Barrier(2)
        def publish():
            ready.wait(timeout=5)
            private_db(target)
            return pr_store.admit(dossier,reports,currentness=current)
        with patch.object(store,"DB",target):
            with ThreadPoolExecutor(max_workers=2) as pool:
                first,second=[future.result(timeout=20) for future in (pool.submit(publish),pool.submit(publish))]
            self.assertEqual(first["id"],second["id"])
            self.assertEqual({first["replayed"],second["replayed"]},{True,False})
            with store.database() as db:
                self.assertEqual(db.execute("SELECT count(*) FROM pr_reviews").fetchone()[0],1)
                self.assertEqual(db.execute("SELECT count(*) FROM reports").fetchone()[0],2)
                self.assertEqual(db.execute("SELECT count(*) FROM pr_currentness").fetchone()[0],1)

    def test_private_admission_audit_detects_tampering_without_rescan(self):
        from app.pr_remote import scope,currentness_receipt
        from app.trusted_pr import minimal_metadata
        from benchmark.verify_private_pr import verify_admission
        from app.workspace_recovery import file_identity
        self.assertEqual(self.invoke()["status"],"review_ready")
        head=self.revisions["introduced"]
        dossier,reports=load_completed(self.job,REPO,7,head)
        expected=scope(dossier["pr"])
        receipt=currentness_receipt(expected,minimal_metadata(expected))
        sys.path[:0]=[str(ROOT/"app"),str(ROOT/"deploy")]
        import store
        import pr_store
        path=self.root/"admission-audit.sqlite"
        with patch.object(store,"DB",path):
            result=pr_store.admit(dossier,reports,currentness=receipt)
            path.chmod(0o600)
            before=file_identity(path)
            audit=verify_admission(self.job,path,REPO,7,head,result["id"])
            self.assertEqual(audit["status"],"verified")
            self.assertEqual(audit["historical_currentness_receipts"],1)
            self.assertEqual(audit["new_scanner_invocations"],0)
            self.assertEqual(file_identity(path),before)
            with self.assertRaises(ValueError):
                verify_admission(self.job,path,REPO,7,head,"f"*64)
            with store.database() as db:
                db.execute("UPDATE pr_currentness SET digest=?",("f"*64,))
            with self.assertRaises(ValueError):
                verify_admission(self.job,path,REPO,7,head,result["id"])

    def test_real_report_review_rehearsal_preserves_original(self):
        from app.pr_remote import scope,currentness_receipt
        from app.trusted_pr import minimal_metadata
        from benchmark.real_pr_review import drill
        from app.workspace_recovery import file_identity
        self.assertEqual(self.invoke()["status"],"review_ready")
        head=self.revisions["introduced"]
        dossier,reports=load_completed(self.job,REPO,7,head)
        expected=scope(dossier["pr"])
        receipt=currentness_receipt(expected,minimal_metadata(expected))
        sys.path[:0]=[str(ROOT/"app"),str(ROOT/"deploy")]
        import store
        import pr_store
        path=self.root/"review-rehearsal.sqlite"
        with patch.object(store,"DB",path):
            result=pr_store.admit(dossier,reports,currentness=receipt)
            path.chmod(0o600)
        before=file_identity(path)
        with self.assertRaises(ValueError):
            drill(self.job,path,REPO,7,head,result["id"])
        r=drill(self.job,path,REPO,7,head,result["id"],consent=True)
        self.assertEqual(r["status"],"verified")
        self.assertEqual(r["events_after"],5)
        self.assertEqual(r["actual_human_decisions_recorded"],0)
        self.assertEqual(file_identity(path),before)

    def test_local_session_audit_and_resume_preserve_source(self):
        from app.pr_remote import scope,currentness_receipt
        from app.trusted_pr import minimal_metadata
        from benchmark.local_review import prepare,check_session
        from app.workspace_recovery import file_identity
        self.assertEqual(self.invoke()["status"],"review_ready")
        head=self.revisions["introduced"]
        dossier,reports=load_completed(self.job,REPO,7,head)
        expected=scope(dossier["pr"])
        receipt=currentness_receipt(expected,minimal_metadata(expected))
        sys.path[:0]=[str(ROOT/"app"),str(ROOT/"deploy")]
        import store
        import pr_store
        path=self.root/"local-review-source.sqlite"
        with patch.object(store,"DB",path):
            result=pr_store.admit(dossier,reports,currentness=receipt)
            path.chmod(0o600)
        before=file_identity(path)
        session=self.root/"local-session"
        args=(self.job,path,session,REPO,7,head,result["id"])
        with patch.object(store,"DB",path),patch.dict(os.environ,{}):
            target,_=prepare(*args,"reviewer","long-local-password-123")
            self.assertEqual(target,(session/"workspace.sqlite").resolve(strict=True))
            audit=check_session(*args)
            self.assertEqual(audit["status"],"verified")
            self.assertEqual(audit["session_human_events"],0)
            self.assertEqual(audit["decision_events"],{})
            prepare(*args,"reviewer","new-local-password-456",resume=True)
            self.assertTrue(check_session(*args)["scoped_reviewer_verified"])
            from benchmark.terminal_review import snapshot,record
            initial=snapshot(*args)
            self.assertEqual(initial["status"],"verified_read_only")
            self.assertEqual(initial["session_human_events"],0)
            self.assertTrue(initial["reports"]["ordinary"]["triage_queue"])
            self.assertTrue(all(r["applicability"]=="not_assessed" for r in initial["reports"]["ordinary"]["triage_queue"]))
            fid=initial["reports"]["ordinary"]["cases"][0]["id"]
            doc={"case":fid,"expected_version":0,"status":"deferred","priority":"warning",
                 "reason":"SYNTHETIC FIXTURE: exercise terminal decision only"}
            target_before=file_identity(target)
            with self.assertRaises(ValueError):
                record(*args,doc,"reviewer","new-local-password-456")
            self.assertEqual(file_identity(target),target_before)
            result=record(*args,doc,"reviewer","new-local-password-456",consent=True)
            self.assertEqual(result["status"],"operator_decision_recorded")
            reviewed=snapshot(*args)
            self.assertEqual(reviewed["session_human_events"],1)
            self.assertEqual(reviewed["decision_event_counts"],{"deferred":1})
            self.assertNotIn(doc["reason"],str(reviewed))
            self.assertEqual(reviewed["reports"]["ordinary"]["current_decision_counts"]["deferred"],1)
            self.assertTrue(any(r["decision_target"]==fid and r["human_decision"]=="deferred"
                                and r["target_version"]==1 for r in reviewed["reports"]["ordinary"]["triage_queue"]))
            after=file_identity(target)
            with self.assertRaises(ValueError):
                record(*args,doc,"reviewer","new-local-password-456",consent=True)
            self.assertEqual(file_identity(target),after)
        self.assertEqual(file_identity(path),before)

    def test_local_source_binding_requires_original_sealed_checkout(self):
        from app.pr_remote import scope,currentness_receipt
        from app.trusted_pr import minimal_metadata
        from benchmark.local_review import source_binding
        self.assertEqual(self.invoke()["status"],"review_ready")
        head=self.revisions["introduced"]
        dossier,reports=load_completed(self.job,REPO,7,head)
        expected=scope(dossier["pr"])
        receipt=currentness_receipt(expected,minimal_metadata(expected))
        sys.path[:0]=[str(ROOT/"app"),str(ROOT/"deploy")]
        import store
        import pr_store
        path=self.root/"source-binding.sqlite"
        with patch.object(store,"DB",path):
            result=pr_store.admit(dossier,reports,currentness=receipt)
            path.chmod(0o600)
        mapping,run=source_binding(self.job,path,self.checkout,REPO,7,head,result["id"])
        self.assertEqual(mapping,{REPO:str(self.checkout.resolve())})
        self.assertEqual(run,result["run_ids"]["ordinary"])
        with self.assertRaises(ValueError):
            source_binding(self.job,path,self.root,REPO,7,head,result["id"])

    def test_atomic_admission_scoped_api_and_no_partial_rows(self):
        self.assertEqual(self.invoke()["status"],"review_ready")
        dossier,reports=load_completed(self.job,REPO,7,self.revisions["introduced"])
        sys.path[:0]=[str(ROOT/"app"),str(ROOT/"deploy")]
        import store
        import pr_store
        from accounts import provision
        from server import app
        from fastapi.testclient import TestClient
        password="disposable-pr-fixture-password"
        with patch.object(store,"DB",self.root/"workspace.sqlite"),patch.dict(os.environ,PENGUIN_AUTH="accounts"):
            provision("reader","viewer",password,[REPO])
            provision("other","reviewer",password,["unrelated/repo"])
            real=pr_store.publish
            def fail_second(report,**kw):
                if "gitleaks" not in report["tools"]:
                    raise ValueError("fixture second insert failure")
                return real(report,**kw)
            with patch.object(pr_store,"publish",side_effect=fail_second):
                with self.assertRaises(ValueError):
                    pr_store.admit(dossier,reports)
            with store.database() as db:
                self.assertEqual(db.execute("SELECT count(*) FROM reports").fetchone()[0],0)
                pr_store.table(db)
                self.assertEqual(db.execute("SELECT count(*) FROM pr_reviews").fetchone()[0],0)
            r=pr_store.admit(dossier,reports)
            self.assertFalse(r["replayed"])
            repeated=pr_store.admit(dossier,reports)
            self.assertTrue(repeated["replayed"])
            self.assertEqual(r["id"],repeated["id"])
            with store.database() as db:
                self.assertEqual(db.execute("SELECT count(*) FROM reports").fetchone()[0],2)
                self.assertEqual(db.execute("SELECT count(*) FROM product_reviews").fetchone()[0],2)
                self.assertEqual(db.execute("SELECT count(*) FROM pr_reviews").fetchone()[0],1)
            with TestClient(app,base_url="http://localhost") as c:
                reader=("reader",password);other=("other",password)
                endpoint="/api/workspace/pr-reviews/"
                a=c.get(endpoint+"list",auth=reader)
                self.assertEqual(a.status_code,200,a.text)
                self.assertEqual(a.json()["total"],1)
                self.assertEqual(a.json()["items"][0]["run_ids"],r["run_ids"])
                self.assertEqual(c.get(endpoint+"list",auth=other).json()["total"],0)
                self.assertEqual(c.get(endpoint+r["id"],auth=other).status_code,404)
                self.assertEqual(c.get(endpoint+r["id"],auth=reader).status_code,200)
                self.assertEqual(c.get(endpoint+r["id"]).status_code,401)
                self.assertEqual(c.get(endpoint+"list?number=8",auth=reader).json()["total"],0)
                for key in r["run_ids"].values():
                    self.assertEqual(c.get(f"/api/workspace/{key}/product-reviews",auth=reader).json()["total"],1)
            with patch.dict(os.environ,PENGUIN_AUTH="tunnel"),TestClient(app,base_url="http://localhost") as c:
                self.assertEqual(c.get("/api/workspace/pr-reviews/list").status_code,403)


    def test_trusted_publication_verifies_sealed_fixture_then_admits_atomically(self):
        from app.trusted_pr import publish_sealed
        from app.pr_remote import scope
        from benchmark.verify_private_pr import verify_admission, verify_named_readback
        from fastapi.testclient import TestClient

        self.assertEqual(self.invoke()["status"],"review_ready")
        head=self.revisions["introduced"]
        dossier,_=load_completed(self.job,REPO,7,head)
        approved=dict(scope(dossier["pr"]),merge_base=dossier["pr"]["merge_base"],
                      worker_sha256=dossier["worker_sha256"])
        destination=self.root/"trusted-publication.sqlite"

        def publish(expected=approved, reads=None):
            metadata=iter(reads if reads is not None else (self.doc(),self.doc()))
            return publish_sealed(expected,self.job,destination,consent=True,
                                  read=lambda *args: next(metadata))

        fork=self.doc()
        fork["head"]["repo"]={"id":22,"full_name":"synthetic/fork"}
        moved=self.doc()
        moved["head"]["sha"]="0"*40
        artifact=self.job/"review_pr/ordinary/bundle.zip"
        original=artifact.read_bytes()

        invalid=(
            (dict(approved,merge_base="f"*40),None,"sealed_evidence"),
            (dict(approved,worker_sha256="a"*64),None,"sealed_evidence"),
            (approved,[fork],"pre_verification_currentness"),
            (approved,[self.doc(),moved],"pre_admission_currentness"),
        )
        for identity,reads,phase in invalid:
            with self.subTest(phase=phase):
                result=publish(identity,reads)
                self.assertEqual((result["status"],result["phase"]),("incomplete",phase))
                self.assertFalse(destination.exists())

        artifact.unlink()
        self.assertEqual(publish()["phase"],"sealed_evidence")
        artifact.write_bytes(original+b"tamper")
        self.assertEqual(publish()["phase"],"sealed_evidence")
        with artifact.open("wb") as out:
            out.truncate(256*1024*1024+1)
        self.assertEqual(publish()["phase"],"sealed_evidence")
        self.assertFalse(destination.exists())
        artifact.write_bytes(original)

        first=publish()
        replay=publish()
        self.assertEqual(first["status"],"admitted_current_at_check")
        self.assertEqual(first["remote_reads_attempted"],2)
        self.assertEqual(first["scanner_invocations"],0)
        self.assertFalse(first["admission_replayed"])
        self.assertTrue(replay["admission_replayed"])
        self.assertEqual(first["workspace_review_id"],replay["workspace_review_id"])
        self.assertEqual(len(self.calls),2)  # Only fixture setup, never publication.

        import store
        from accounts import provision
        from server import app
        password="disposable-publication-fixture-password"
        with patch.object(store,"DB",destination),patch.dict(os.environ,PENGUIN_AUTH="accounts"):
            provision("viewer","viewer",password,[REPO])
            provision("owner","reviewer",password,[REPO])
            provision("other","reviewer",password,["different/repo"])
            with store.database() as db:
                self.assertEqual(db.execute("SELECT count(*) FROM pr_reviews").fetchone()[0],1)
                self.assertEqual(db.execute("SELECT count(*) FROM reports").fetchone()[0],2)
            with TestClient(app,base_url="http://localhost") as client:
                path="/api/workspace/pr-reviews/"+first["workspace_review_id"]
                viewer=("viewer",password)
                detail=client.get(path,auth=viewer).raise_for_status().json()
                self.assertEqual(client.get(path,auth=("other",password)).status_code,404)
                self.assertEqual(client.get(path+"/currentness",auth=viewer).json()["total"],2)
                job_url="/api/workspace/"+detail["run_ids"]["ordinary"]+"/audit-jobs"
                self.assertEqual(client.post(job_url,auth=viewer,json={}).status_code,403)
                audit=verify_admission(self.job,destination,REPO,7,head,first["workspace_review_id"])
                result=verify_named_readback(client,audit,("owner",password),viewer,("other",password))
                self.assertEqual(result["status"],"verified_named_loopback_readback")
                with self.assertRaises(ValueError):
                    verify_named_readback(client,audit,viewer,("owner",password),("other",password))


    def test_enrichment_preserves_actual_session_events_and_later_decisions(self):
        from app.pr_remote import scope,currentness_receipt
        from app.trusted_pr import minimal_metadata
        from benchmark.local_review import prepare
        from benchmark.terminal_review import snapshot,record
        from benchmark.enriched_review import enrich,overlay
        from app.workspace_recovery import file_identity
        previous_umask=os.umask(0o077)
        try:
            # Simulate a historical runtime identity without rewriting any
            # already sealed artifact. Actual scanner processes are fixtures.
            with patch("app.product_runtime.runtime_hash",return_value="a"*64):
                self.assertEqual(self.invoke()["status"],"review_ready")
            head=self.revisions["introduced"]
            dossier,reports=load_completed(self.job,REPO,7,head)
            expected=scope(dossier["pr"])
            receipt=currentness_receipt(expected,minimal_metadata(expected))
            sys.path[:0]=[str(ROOT/"app"),str(ROOT/"deploy")]
            import store,pr_store
            source=self.root/"enrichment-source.sqlite"
            with patch.object(store,"DB",source):
                result=pr_store.admit(dossier,reports,currentness=receipt)
                source.chmod(0o600)
            session=self.root/"enrichment-session"
            args=(self.job,source,session,REPO,7,head,result["id"])
            original=file_identity(source)
            with patch.object(store,"DB",source),patch.dict(os.environ,{}):
                target,_=prepare(*args,"reviewer","long-fixture-password-123")
                # The real browser inbox can lazily initialize these tables.
                # Preserve them even if no receipt has yet been submitted.
                import integration
                from contextlib import closing
                import sqlite3
                with closing(sqlite3.connect(target)) as db,db:
                    for create in (integration.execution_table,integration.pipeline_table,
                                   integration.hosted_table,integration.delegation_table):
                        create(db)
                initial=snapshot(*args)
                fid=initial["reports"]["ordinary"]["cases"][0]["id"]
                decision={"case":fid,"expected_version":0,"status":"deferred","priority":"warning",
                          "reason":"SYNTHETIC FIXTURE: first review"}
                record(*args,decision,"reviewer","long-fixture-password-123",consent=True)
                before=file_identity(target)
                output=self.root/"enriched";output.mkdir(mode=0o700)
                enriched=enrich(output,*args,consent=True)
                self.assertEqual(enriched["status"],"verified_local_copy")
                self.assertEqual(enriched["human_events_preserved"],1)
                self.assertEqual(enriched["matched_replay_cases"],1)
                self.assertEqual(file_identity(target),before)
                self.assertEqual(enriched["current_decision_counts"],{"deferred":1})
                frozen=file_identity(output/"workspace.sqlite")
                decision.update(expected_version=1,reason="SYNTHETIC FIXTURE: second review")
                record(*args,decision,"reviewer","long-fixture-password-123",consent=True)
                view=overlay(output,*args,consent=True)
                self.assertEqual(view["human_events_at_enrichment"],1)
                self.assertEqual(view["current_session_human_events"],2)
                self.assertEqual(view["triage_queue"][0]["target_version"],2)
                self.assertEqual(view["decision_target_session"],"original_review_session")
                self.assertEqual(file_identity(output/"workspace.sqlite"),frozen)
                self.assertEqual(file_identity(source),original)
                self.assertEqual(len(self.calls),2)
                self.assertNotIn("SYNTHETIC FIXTURE",str(view))
                with self.assertRaises(ValueError):
                    enrich(output,*args,consent=True)
                with self.assertRaises(ValueError):
                    overlay(output,*args[:-1],"f"*64,consent=True)
        finally:
            os.umask(previous_umask)


# Avoid unittest discovering the imported fixture class as another suite.
del Fixture
