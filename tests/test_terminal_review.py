import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock,patch

from benchmark.terminal_review import decision_input,record


class TerminalReviewTest(unittest.TestCase):
    def test_decision_file_is_private_and_exact(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"decision.json"
            payload={"case":"a"*24,"expected_version":0,"status":"deferred",
                     "priority":"warning","reason":"Manual fixture only"}
            p.write_text(json.dumps(payload))
            p.chmod(0o600)
            self.assertEqual(decision_input(p),payload)
            p.write_text(json.dumps(dict(payload,unexpected=True)))
            with self.assertRaises(ValueError):
                decision_input(p)
            p.write_text(json.dumps(payload))
            p.chmod(0o644)
            with self.assertRaises(ValueError):
                decision_input(p)

    def test_no_write_without_explicit_consent(self):
        with patch("benchmark.terminal_review.snapshot") as audit:
            with self.assertRaises(ValueError):
                record(None,None,None,None,None,None,None,{},"user","password")
            audit.assert_not_called()


    def test_triage_joins_real_target_and_keeps_dependency_only_unassessed(self):
        from benchmark.terminal_review import triage_queue
        a={"id":"a"*24,"origin":"scanner","version":2,"human_decision":"deferred",
           "scanner_priority":"warning"}
        b={"id":"b"*24,"origin":"manual","version":1,"human_decision":"pending",
           "scanner_priority":None}
        row={"id":"c"*24,"legacy_case":a["id"],"semantic_status":"syntactic_observation",
             "kind":"scanner_finding","priority":"warning","guidance":"digest",
             "observations":["weak_digest_named_call"],"citation_ids":["fixture-citation"],
             "catalog_receipts":[],"attention":"scanner_priority_review"}
        dep=dict(row,id="d"*24,legacy_case=None,semantic_status="insufficient_evidence",
                 kind="dependency_observation",priority="HIGH",guidance="dependency",
                 observations=[],citation_ids=[],attention="known_exploitation_reference")
        result=triage_queue([a,b],{"cases":[row,dep]})
        self.assertEqual(result[0]["product_case"],dep["id"])
        self.assertIsNone(result[0]["decision_target"])
        self.assertEqual(result[0]["human_decision"],"not_assessed")
        mapped=next(r for r in result if r["decision_target"]==a["id"])
        self.assertEqual(mapped["target_version"],2)
        self.assertEqual(mapped["human_decision"],"deferred")
        self.assertEqual(mapped["source_citations"],1)
        self.assertEqual(mapped["applicability"],"not_assessed")
        self.assertTrue(all(r["review_required"] for r in result))
        self.assertEqual(next(r for r in result if r["decision_target"]==b["id"])["kind"],"manual")

    def test_triage_restricted_evidence_redacted_and_orphan_target_denied(self):
        from benchmark.terminal_review import triage_queue
        target={"id":"a"*24,"origin":"scanner","version":0,"human_decision":"pending",
                "scanner_priority":"error"}
        row={"id":"b"*24,"legacy_case":target["id"],"semantic_status":"restricted",
             "kind":"scanner_finding","priority":"error","guidance":"secret",
             "observations":["PRIVATE"],"citation_ids":["PRIVATE"],"catalog_receipts":["PRIVATE"],
             "attention":"known_exploitation_reference"}
        r=triage_queue([target],{"cases":[row]})
        self.assertEqual(len(r),1)
        self.assertIsNone(r[0]["decision_target"])
        self.assertEqual(r[0]["source_citations"],0)
        self.assertNotIn("PRIVATE",str(r))
        with self.assertRaises(ValueError):
            triage_queue([],{"cases":[row]})


    def test_route_diagnostics_distinguishes_unsupported_and_restricted(self):
        from benchmark.terminal_review import route_diagnostics
        def case(ident,path,tool,rule):
            return {"id":ident,"kind":"scanner_finding","file":path,
                    "evidence":[{"tool":tool,"rule":rule,"file":path}]}
        cases=[case("a","private-file.py","bandit","B101"),
               case("b","private-file.py","bandit","B999"),
               case("c","private-compose.yml","trivy-iac","AVD-DS-0001"),
               case("d","restricted.py","bandit","B101"),
               case("e","private-file.js","semgrep","PRIVATE_RULE")]
        receipt={"cases":[{"id":r["id"],"semantic_status":"not_routed"} for r in cases]}
        with patch("benchmark.terminal_review.correlate",return_value=cases):
            r=route_diagnostics({},receipt,{"restricted.py"})
        self.assertEqual(r["case_counts"],{"supported_route":1,"unmapped_rule":1,
            "unsupported_scanner":1,"restricted":1,"unsupported_source_language":1})
        self.assertEqual(r["cases"][0]["current_route"],"python.assert")
        self.assertEqual(r["cases"][2]["rules"][0]["known_rule"],"AVD-DS-0001")
        self.assertNotIn("PRIVATE_RULE",str(r))
        self.assertNotIn("private-file",str(r))
        self.assertNotIn("restricted.py",str(r))
        self.assertNotIn("rules",r["cases"][3])
        self.assertEqual(r["source_reads"],0)

    def test_route_diagnostics_detects_ambiguous_rule_dispatch(self):
        from benchmark.terminal_review import route_diagnostics
        case={"id":"a","kind":"scanner_finding","file":"fixture.py","evidence":[
            {"tool":"bandit","rule":"B101"},{"tool":"bandit","rule":"B324"}]}
        with patch("benchmark.terminal_review.correlate",return_value=[case]):
            result=route_diagnostics({},{"cases":[]},set())
        self.assertEqual(result["case_counts"],{"ambiguous_route":1})
        self.assertEqual(result["cases"][0]["historical_semantic_status"],"product_evidence_unavailable")
        self.assertIsNone(result["cases"][0]["current_route"])


    def test_semantic_replay_checks_selected_blob_before_investigation(self):
        from benchmark.semantic_replay import investigate
        case={"id":"a","kind":"scanner_finding","file":"fixture.py","line":1,
              "evidence":[{"tool":"bandit","rule":"B105","file":"fixture.py"}]}
        report={"commit":"b"*40}
        receipt={"cases":[{"id":"a","semantic_status":"not_routed"}]}
        anchor=Mock(return_value={"status":"verified_location_not_semantics",
                                  "citation":{"sha256":"c"*64,"commit":report["commit"]}})
        verifier=Mock()
        with patch("benchmark.semantic_replay.correlate",return_value=[case]):
            with self.assertRaises(ValueError):
                investigate(report,receipt,None,{"fixture.py":"d"*64},set(),anchor=anchor,inspect=verifier)
            verifier.assert_not_called()
            r=investigate(report,receipt,None,{},set(),anchor=anchor,inspect=verifier)
            self.assertEqual(r["current_counts"],{"outside_selected_source":1})
            r=investigate(report,receipt,None,{"fixture.py":"c"*64},{"fixture.py"},anchor=anchor,inspect=verifier)
            self.assertEqual(r["current_counts"],{"restricted":1})
            self.assertEqual(r["attempted_routes"],0)
        self.assertEqual(anchor.call_count,1)
        verifier.assert_not_called()

    def test_semantic_replay_no_consent_no_workspace_read(self):
        from benchmark.semantic_replay import replay
        with patch("benchmark.semantic_replay.snapshot") as read:
            with self.assertRaises(ValueError):
                replay(None,None,None,None,None,None,None)
            read.assert_not_called()


    def test_semantic_acceptance_replay_independent_of_failed_gate(self):
        from benchmark.semantic_acceptance import run
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            replay=Mock(return_value={"status":"verified_read_only_replay"})
            runtime=Mock()
            r=run(root,"a"*40,root,root,root,(),build=True,
                historical_check=Mock(return_value={"status":"verified_historical_resolution"}),
                post_check=Mock(return_value={"status":"verified_historical_post_integration"}),
                preview_check=Mock(return_value={"status":"verified_historical_preview"}),
                gate_check=Mock(return_value={"status":"incomplete"}),replay_check=replay,runtime_check=runtime)
            replay.assert_called_once_with(consent=True)
            runtime.assert_not_called()
            self.assertEqual(r["runtime"]["status"],"blocked")
            self.assertEqual(r["status"],"incomplete")


    def test_enriched_review_preserves_all_non_receipt_rows(self):
        from benchmark.enriched_review import compare_rows,PUBLISHER
        from app.product_receipt import encode
        envelope={"sha256":"c"*64,"receipt":{}}
        before={"events":[("event",)],"reports":[("report",)],"product_reviews":[
                ("ordinary","a","original","local-pr-operator","date"),
                ("restricted","b","original","local-pr-operator","date")]}
        after=dict(before,product_reviews=before["product_reviews"]+[
              ("ordinary",envelope["sha256"],encode(envelope).decode(),PUBLISHER,"date")])
        compare_rows(before,after,"ordinary",envelope)
        with self.assertRaises(ValueError):
            compare_rows(before,dict(after,events=[]),"ordinary",envelope)
        with self.assertRaises(ValueError):
            compare_rows(before,dict(after,product_reviews=after["product_reviews"][1:]),"ordinary",envelope)

    def test_enrichment_consent_precedes_reads(self):
        from benchmark.enriched_review import enrich
        with patch("benchmark.enriched_review.private_dir") as read:
            with self.assertRaises(ValueError):
                enrich(None,None,None,None,None,None,None,None)
            read.assert_not_called()


    def test_enrichment_acceptance_blocks_copy_on_failed_gate(self):
        from benchmark.enrichment_acceptance import run
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            publish=Mock()
            doc=run(root,"a"*40,root,(),
                    historical_check=Mock(return_value={"status":"verified_unchanged_deployment_payload"}),
                    gate_check=Mock(return_value={"status":"incomplete"}),enrich_check=publish)
            self.assertEqual(doc["review"]["status"],"blocked")
            self.assertEqual(doc["status"],"incomplete")
            publish.assert_not_called()

    def test_enrichment_acceptance_blocks_wrong_review_identity(self):
        from benchmark.enrichment_acceptance import run
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            publish=Mock()
            doc=run(root,"a"*40,root,("head","other"),
                    historical_check=Mock(return_value={"status":"verified_unchanged_deployment_payload",
                        "workspace_review_id":"expected","head":"head"}),
                    gate_check=Mock(return_value={"status":"verified"}),enrich_check=publish)
            self.assertEqual(doc["review"]["status"],"incomplete")
            publish.assert_not_called()


    def test_enrichment_inventory_preserves_known_integration_tables(self):
        import sqlite3
        from contextlib import closing
        from benchmark.enriched_review import inventory,compare_rows,PUBLISHER
        from app.product_receipt import encode
        # Exercise every currently recognized optional receipt table. No
        # private data or scanner execution is needed for this contract.
        with closing(sqlite3.connect(":memory:")) as db:
            for name in ("reports","events","users","scopes","pr_reviews","pr_currentness",
                         "engine_receipts","pipeline_attempts","hosted_claim_receipts",
                         "delegation_receipts","pipelines","submissions"):
                db.execute('CREATE TABLE "'+name+'" (value TEXT)')
                db.execute('INSERT INTO "'+name+'" VALUES (?)',("fixture",))
            db.execute("CREATE TABLE product_reviews(run,digest,body,publisher,recorded_at)")
            db.executemany("INSERT INTO product_reviews VALUES (?,?,?,?,?)",
                           [("ordinary","a","old","local-pr-operator","date"),
                            ("restricted","b","old","local-pr-operator","date")])
            before=inventory(db)
            envelope={"sha256":"c"*64,"receipt":{}}
            db.execute("INSERT INTO product_reviews VALUES (?,?,?,?,?)",
                       ("ordinary",envelope["sha256"],encode(envelope).decode(),PUBLISHER,"date"))
            compare_rows(before,inventory(db),"ordinary",envelope)
            for name in ("engine_receipts","pipeline_attempts","hosted_claim_receipts","delegation_receipts"):
                db.execute("SAVEPOINT fixture")
                db.execute('UPDATE "'+name+'" SET value=?',("changed",))
                with self.assertRaises(ValueError):
                    compare_rows(before,inventory(db),"ordinary",envelope)
                db.execute("ROLLBACK TO fixture")
                db.execute("RELEASE fixture")

    def test_enrichment_inventory_rejects_unknown_and_missing_tables(self):
        import sqlite3
        from contextlib import closing
        from benchmark.enriched_review import inventory
        with closing(sqlite3.connect(":memory:")) as db:
            for name in ("reports","events","users","scopes","pr_reviews","pr_currentness","product_reviews"):
                db.execute('CREATE TABLE "'+name+'" (value TEXT)')
            inventory(db)
            # The old LIKE 'sqlite_%' filter also hid sqliteX names.
            for name in ("unknown_receipts","sqliteXunknown"):
                db.execute('CREATE TABLE "'+name+'" (value TEXT)')
                with self.assertRaises(ValueError):
                    inventory(db)
                db.execute('DROP TABLE "'+name+'"')
            db.execute("DROP TABLE product_reviews")
            with self.assertRaises(ValueError):
                inventory(db)
