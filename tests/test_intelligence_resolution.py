import json
import sqlite3
from types import SimpleNamespace
import unittest

from benchmark.intelligence_resolution import retrieve,evidence_summary

CVE="CVE-2020-1234"


class Batch:
    def __init__(self):
        self.session=SimpleNamespace(db=sqlite3.connect(":memory:"))
        self.session.db.executescript("""
          CREATE TABLE entries(kind TEXT,id TEXT,source TEXT,body TEXT,PRIMARY KEY(kind,id,source));
          CREATE TABLE catalog_links(kind TEXT,target TEXT,id TEXT,source TEXT,PRIMARY KEY(kind,target,id,source));
        """)

    def add(self,kind,ident,body,*,link=False):
        source="fixture:"+kind
        self.session.db.execute("INSERT INTO entries VALUES(?,?,?,?)",
                                (kind,ident,source,json.dumps(dict(body,id=ident))))
        if link:
            self.session.db.execute("INSERT INTO catalog_links VALUES(?,?,?,?)",(kind,CVE,ident,source))

    def records(self,selectors):
        return [dict(s,record=json.loads(self.session.db.execute(
            "SELECT body FROM entries WHERE kind=? AND id=? AND source=?",
            (s["kind"],s["id"],s["source"])).fetchone()[0])) for s in selectors]


class ResolutionTest(unittest.TestCase):
    def setUp(self):
        self.batch=Batch()
        self.addCleanup(self.batch.session.db.close)

    def test_exact_and_one_hop_source_declared_alias(self):
        self.batch.add("advisories",CVE,{})
        self.batch.add("osv","GHSA-fixture-1",{"aliases":[CVE]},link=True)
        self.batch.add("osv","GHSA-unlinked",{"aliases":[CVE]})
        direct,linked,receipt=retrieve(self.batch,CVE)
        self.assertEqual(len(direct),1)
        self.assertEqual([r["id"] for r in linked],["GHSA-fixture-1"])
        self.assertEqual(receipt["accepted_alias_records"],1)

    def test_index_alone_and_multi_cve_alias_never_establish_identity(self):
        self.batch.add("osv","GHSA-stale",{"aliases":[]},link=True)
        self.batch.add("osv","GHSA-ambiguous",{"aliases":[CVE,"CVE-2021-2345"]},link=True)
        direct,linked,receipt=retrieve(self.batch,CVE)
        self.assertEqual((direct,linked),([],[]))
        self.assertEqual(receipt["rejected_alias_records"],
                         {"index_not_confirmed_by_record":1,"ambiguous_cve_identity":1})

    def test_dangling_index_rejected(self):
        self.batch.session.db.execute("INSERT INTO catalog_links VALUES(?,?,?,?)",
                                     ("osv",CVE,"GHSA-missing","fixture:osv"))
        with self.assertRaises(ValueError):
            retrieve(self.batch,CVE)

    def test_no_relation_index_preserves_exact_lookup(self):
        self.batch.add("osv",CVE,{})
        self.batch.session.db.execute("DROP TABLE catalog_links")
        direct,linked,receipt=retrieve(self.batch,CVE)
        self.assertEqual(len(direct),1)
        self.assertFalse(linked)
        self.assertEqual(receipt["index_status"],"index_unavailable")

    def test_evidence_status_does_not_hide_unknowns_or_conflict(self):
        def row(status,reason):
            return {"format":"osv","status":status,"reason_codes":[reason]}
        self.assertEqual(evidence_summary([])["evidence_status"],"unresolved")
        match=row("affected_range_match","supported_osv_evidence")
        unknown=row("unknown","PRIVATE VALUE")
        nonmatch=row("evaluated_nonmatch","supported_osv_evidence")
        r=evidence_summary([match,unknown])
        self.assertEqual(r["evidence_status"],"affected_range_evidence_with_unknowns")
        self.assertNotIn("PRIVATE VALUE",str(r))
        self.assertEqual(evidence_summary([match,nonmatch,unknown])["evidence_status"],"conflicting_source_ranges")
        self.assertEqual(evidence_summary([nonmatch])["evidence_status"],"evaluated_nonmatch_evidence_only")
        self.assertTrue(r["review_required"])


    def test_resolution_runner_keeps_unresolved_evidence_distinct(self):
        from pathlib import Path
        import tempfile
        from unittest.mock import Mock
        from benchmark.resolution_acceptance import run
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)
            intel=Mock(return_value={"status":"verified_resolution_experiment",
                                    "evidence_status_counts":{"unresolved":20}})
            r=run(folder,"a"*40,folder,folder,folder,folder,"python",(),
                  history_check=Mock(return_value={"status":"verified_historical_post_integration"}),
                  gate_check=Mock(return_value={"status":"verified"}),
                  preview_check=Mock(return_value={"status":"verified_historical_preview"}),
                  runtime_check=Mock(return_value={"status":"verified_unchanged_deployment_payload"}),
                  experiment_check=intel)
            self.assertEqual(r["status"],"verified_experiment")
            self.assertEqual(r["intelligence"]["evidence_status_counts"],{"unresolved":20})
            self.assertFalse(r["production_approved"])
            self.assertEqual(r["new_dojo_requests"],0)
            intel.assert_called_once()

    def test_resolution_runner_invalid_history_blocks_experiment_only(self):
        from pathlib import Path
        import tempfile
        from unittest.mock import Mock
        from benchmark.resolution_acceptance import run
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)
            intel=Mock()
            gate=Mock(return_value={"status":"verified"})
            r=run(folder,"a"*40,folder,folder,folder,folder,"python",(),
                  history_check=Mock(side_effect=ValueError("private")),
                  gate_check=gate,preview_check=Mock(return_value={"status":"verified_historical_preview"}),
                  runtime_check=Mock(return_value={"status":"verified_unchanged_deployment_payload"}),
                  experiment_check=intel)
            self.assertEqual(r["intelligence"]["status"],"blocked")
            self.assertEqual(r["status"],"incomplete")
            gate.assert_called_once()
            intel.assert_not_called()
