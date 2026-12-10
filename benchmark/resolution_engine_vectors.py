"""Only executed inside the exact, separately pinned intelligence preview."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from app.dependency_inventory import project
from app.intelligence_cli import CatalogBatch
from benchmark.admitted_intelligence import candidates,assessed
from benchmark.intelligence_resolution import retrieve,evaluate,evidence_summary
from test_dependency_inventory import fixture_payloads

CVE="CVE-2020-1234"
SNAPSHOT="a"*64


class ResolutionEngineTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.catalog=Path(tmp.name)/"catalog.sqlite"
        self.report={"repo":"fixture/repo","commit":"b"*40,
                     "dependency_inventory":project(fixture_payloads())}
        self.component,self.vulns=candidates(self.report["dependency_inventory"])[0][0]
        with closing(sqlite3.connect(self.catalog)) as db,db:
            db.executescript("""
              CREATE TABLE metadata(snapshot TEXT);
              CREATE TABLE entries(kind TEXT,id TEXT,source TEXT,body TEXT,PRIMARY KEY(kind,id,source));
              CREATE TABLE catalog_links(kind TEXT,target TEXT,id TEXT,source TEXT,PRIMARY KEY(kind,target,id,source));
            """)
            db.execute("INSERT INTO metadata VALUES(?)",(SNAPSHOT,))
            db.execute("INSERT INTO entries VALUES(?,?,?,?)",
                       ("advisories",CVE,"nvd",json.dumps({"id":CVE,"configurations_retained":False})))
        self.catalog.chmod(0o600)

    def alias(self,name,package="urllib3",fixed="1.26.6",withdrawn=""):
        body={"id":name,"aliases":[CVE],"affected_retained":True,"withdrawn":withdrawn,
              "affected_packages":[{"package":{"ecosystem":"PyPI","name":package},
              "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":fixed}]}]}]}
        with closing(sqlite3.connect(self.catalog)) as db,db:
            db.execute("INSERT INTO entries VALUES(?,?,?,?)",("osv",name,"osv:pypi",json.dumps(body)))
            db.execute("INSERT INTO catalog_links VALUES(?,?,?,?)",("osv",CVE,name,"osv:pypi"))

    def inspect(self):
        with CatalogBatch(self.catalog,SNAPSHOT) as batch:
            baseline,_=assessed(self.report,batch,self.component,self.vulns,SNAPSHOT)
            direct,linked,selection=retrieve(batch,CVE)
            envelope=evaluate(self.report,batch,self.component,direct+linked)
            return baseline,evidence_summary(envelope["assessment"]["advisory_results"]),selection

    def test_actual_range_match_preserves_unknown_nvd(self):
        self.alias("GHSA-fixture-match")
        base,r,selection=self.inspect()
        self.assertEqual(base["aggregate"],"unknown")
        self.assertEqual(r["evidence_status"],"affected_range_evidence_with_unknowns")
        self.assertEqual(r["source_status_counts"],{"unknown":1,"affected_range_match":1})
        self.assertEqual(selection["accepted_alias_records"],1)
        self.assertTrue(r["review_required"])

    def test_different_package_does_not_establish_affected_range(self):
        self.alias("GHSA-fixture-other",package="other-package")
        _,r,_=self.inspect()
        self.assertEqual(r["evidence_status"],"unresolved")
        self.assertEqual(r["source_status_counts"],{"unknown":2})

    def test_conflicting_advisory_ranges_stay_conflict(self):
        self.alias("GHSA-fixture-match")
        self.alias("GHSA-fixture-nonmatch",fixed="1.26.4")
        _,r,_=self.inspect()
        self.assertEqual(r["evidence_status"],"conflicting_source_ranges")
        self.assertEqual(r["source_status_counts"],{"unknown":1,"affected_range_match":1,"evaluated_nonmatch":1})

    def test_withdrawn_alias_does_not_establish_affected_range(self):
        self.alias("GHSA-fixture-withdrawn",withdrawn="2024-01-01T00:00:00Z")
        _,r,_=self.inspect()
        self.assertEqual(r["evidence_status"],"unresolved")
        self.assertEqual(r["source_status_counts"],{"unknown":1,"inactive_record":1})
