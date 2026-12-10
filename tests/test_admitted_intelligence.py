from contextlib import closing
import copy
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from app.dependency_inventory import project
from app.intelligence_cli import CatalogBatch
from benchmark.admitted_intelligence import candidates,selectors,assessed,run
from test_dependency_inventory import fixture_payloads

SNAPSHOT="a"*64
ID="CVE-2020-1234"


class AdmittedIntelligenceTest(unittest.TestCase):
    def setUp(self):
        self.inventory=project(fixture_payloads())
        self.report={"repo":"fixture/repo","commit":"b"*40,
                     "dependency_inventory":self.inventory}
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.catalog=self.root/"catalog.sqlite"
        with closing(sqlite3.connect(self.catalog)) as db:
            db.execute("CREATE TABLE metadata(snapshot TEXT)")
            db.execute("INSERT INTO metadata VALUES(?)",(SNAPSHOT,))
            db.execute("CREATE TABLE entries(kind TEXT,id TEXT,source TEXT,body TEXT)")
            body={"id":ID,"affected_retained":True,"affected_packages":[
                {"package":{"ecosystem":"PyPI","name":"urllib3"},
                 "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.26.6"}]}]}]}
            db.execute("INSERT INTO entries VALUES(?,?,?,?)",
                       ("osv",ID,"osv:pypi",json.dumps(body)))
            db.execute("INSERT INTO entries VALUES(?,?,?,?)",
                       ("osv","OTHER-1234","osv:pypi",json.dumps({"id":"OTHER-1234"})))
            db.commit()
        self.catalog.chmod(0o600)

    def test_exact_candidate_only_and_version_conflict(self):
        rows,skipped=candidates(self.inventory)
        self.assertEqual(len(rows),1)
        self.assertEqual(skipped,{})
        changed=copy.deepcopy(self.inventory)
        changed["vulnerabilities"][0]["package"]["installed_version"]="2.0"
        rows,skipped=candidates(changed)
        self.assertEqual(rows,[])
        self.assertEqual(skipped,{"version_identity_mismatch":1})
        changed=copy.deepcopy(self.inventory)
        changed["candidate_links"]=[]
        self.assertEqual(candidates(changed),( [],{} ))

    def test_bound_catalog_positive_and_no_source_rewrite(self):
        before=copy.deepcopy(self.report)
        physical=hashlib.sha256(self.catalog.read_bytes()).hexdigest()
        component,rows=candidates(self.inventory)[0][0]
        with CatalogBatch(self.catalog,SNAPSHOT,expected_sha256=physical) as batch:
            result,receipt=assessed(self.report,batch,component,rows,SNAPSHOT)
            self.assertEqual(result["status"],"verified_assessment")
            self.assertEqual(result["catalog_records"],1)
            self.assertEqual(result["aggregate"],"affected_range_match")
            self.assertEqual(receipt["assessment"]["catalog_database_sha256"],physical)
            self.assertIsNone(receipt["assessment"]["as_of"])
            self.assertTrue(receipt["assessment"]["review_required"])
        self.assertEqual(self.report,before)
        self.assertEqual(hashlib.sha256(self.catalog.read_bytes()).hexdigest(),physical)

    def test_missing_record_unknown_and_selector_limit(self):
        component,rows=candidates(self.inventory)[0][0]
        missing=[dict(rows[0],vulnerability_id="NOT-IN-CATALOG")]
        with CatalogBatch(self.catalog,SNAPSHOT) as batch:
            result,_=assessed(self.report,batch,component,missing,SNAPSHOT)
            self.assertEqual(result["aggregate"],"unknown")
            self.assertEqual(result["missing_exact_advisory_ids"],1)
            self.assertIsNone(selectors(batch.session.db,[f"CVE-2020-{i+1000}" for i in range(101)]))

    def test_no_private_read_without_consent(self):
        with patch("benchmark.admitted_intelligence.bound_report") as read:
            with self.assertRaises(ValueError):
                run(None,None,None,None,None,None,None,None)
            read.assert_not_called()


    def test_cutoff_bound_and_invalid_cutoff_rejected(self):
        component,rows=candidates(self.inventory)[0][0]
        with CatalogBatch(self.catalog,SNAPSHOT) as batch:
            _,first=assessed(self.report,batch,component,rows,SNAPSHOT,
                             as_of="2026-12-10T00:00:00Z")
            _,second=assessed(self.report,batch,component,rows,SNAPSHOT,
                              as_of="2026-12-11T00:00:00Z")
            self.assertNotEqual(first["sha256"],second["sha256"])
            self.assertEqual(first["assessment"]["as_of"],"2026-12-10T00:00:00Z")
            with self.assertRaises(ValueError):
                assessed(self.report,batch,component,rows,SNAPSHOT,as_of="2026-12-10")

    def test_catalog_exit_failure_never_publishes_provisional_receipts(self):
        from unittest.mock import Mock
        from contextlib import contextmanager
        folder=self.root/"out"
        folder.mkdir(mode=0o700)
        db=self.root/"workspace.sqlite"
        db.write_bytes(b"fixture")
        db.chmod(0o600)
        job=self.root/"job"
        job.mkdir(mode=0o700)
        jobdb=job/"pr.sqlite"
        jobdb.write_bytes(b"fixture")
        jobdb.chmod(0o600)
        receipt={"snapshot":SNAPSHOT,"catalog_sha256":"a"*64}
        @contextmanager
        def broken(*args,**kwargs):
            yield Mock()
            raise ValueError("fixture exit validation")
        with patch("benchmark.admitted_intelligence.bound_report",return_value=({},self.report,receipt)), \
             patch("benchmark.admitted_intelligence.CatalogBatch",side_effect=broken), \
             patch("benchmark.admitted_intelligence.assessed",return_value=({"status":"verified_assessment"},{"sha256":"f"*64})):
            with self.assertRaises(ValueError):
                run(job,db,self.catalog,folder,"fixture/repo",1,"b"*40,"c"*64,consent=True)
        self.assertEqual(list(folder.iterdir()),[])
