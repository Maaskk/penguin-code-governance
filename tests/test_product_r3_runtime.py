"""R3 is opt-in and evaluated inside durable A3, not a post-run assertion."""
from contextlib import closing
import json
import sqlite3
import unittest
from unittest.mock import patch

from app.product_runtime import run,load_bundle
from app.product_receipt import build,validate
import test_product_runtime as fixture


class ProductR3RuntimeTest(unittest.TestCase):
    def setUp(self):
        self.f=fixture.ProductRuntimeTest("test_native_observation_separate_and_certfr_link")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.f.bundle=self.f.make_bundle("trivy",native=True)
        with closing(sqlite3.connect(self.f.catalog)) as db,db:
            db.execute("UPDATE metadata SET snapshot=?",("a"*64,))
            row={"id":"CVE-2020-1234","affected_retained":True,"affected_packages":[
                {"package":{"ecosystem":"PyPI","name":"urllib3"},
                 "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.26.6"}]}]}]}
            db.execute("INSERT INTO entries VALUES(?,?,?,?,?)",("osv","CVE-2020-1234","osv:pypi","Fixture",json.dumps(row)))

    def native(self,result):
        return next(x for x in result["outputs"]["A2_correlate"]["selected_cases"] if x["kind"]=="dependency_observation")

    def test_r3_in_a3_and_a4_resume_and_old_receipt(self):
        result=self.f.invoke(intelligence=True,as_of="2026-12-10T00:00:00Z")
        self.assertEqual(result["status"],"review_ready")
        key=self.native(result)["id"]
        evidence=result["outputs"]["A3_investigate"]["dependency_intelligence"][key]
        self.assertEqual(evidence["status"],"verified_assessment")
        self.assertEqual(evidence["aggregate"],"affected_range_match")
        queue=next(x for x in result["outputs"]["A4_review"]["queue"] if x["case"]==key)
        self.assertEqual(queue["dependency_intelligence"],evidence)
        self.assertIsNone(queue["decision"])
        self.assertEqual(evidence["applicability"],"not_assessed")
        self.assertEqual(result["model_requests"],0)
        report=load_bundle(self.f.bundle,"fixture/repo",self.f.commit)
        validate(build(result),report)
        v2=build(result,intelligence=True)
        validate(v2,report)
        self.assertEqual(next(r for r in v2["receipt"]["cases"] if r["id"]==key)["dependency_intelligence"],evidence)
        self.assertIn("supported_osv_evidence",evidence["reason_counts"])
        self.assertIn("reviewed_mapping_missing",evidence["reason_counts"])
        with patch("app.product_intelligence_runtime.assess_cases",side_effect=AssertionError("no repeat")):
            again=self.f.invoke(intelligence=True,as_of="2026-12-10T00:00:00Z")
        self.assertEqual(again["executed_stages_this_invocation"],[])
        self.assertEqual(again["outputs"],result["outputs"])
        with self.assertRaises(ValueError):
            self.f.invoke(intelligence=True,as_of="2026-12-11T00:00:00Z")

    def test_default_and_consent_boundary(self):
        with patch("app.product_intelligence_runtime.assess_cases",side_effect=AssertionError("not authorized")):
            result=self.f.invoke()
        self.assertEqual(result["status"],"review_ready")
        self.assertNotIn("dependency_intelligence",result["outputs"]["A3_investigate"])
        with self.assertRaises(ValueError):
            self.f.invoke(as_of="2026-12-10T00:00:00Z")
        with self.assertRaises(ValueError):
            self.f.invoke(intelligence=True,provider="Groq")

    def test_restricted_native_case_no_catalog_open(self):
        from app.product_intelligence_runtime import assess_cases,configuration
        from app.product_runtime import correlate,hashfile
        report=load_bundle(self.f.bundle,"fixture/repo",self.f.commit)
        case=next(x for x in correlate(report) if x["kind"]=="dependency_observation")
        with patch("app.product_intelligence_runtime.CatalogBatch",side_effect=AssertionError("restricted")):
            rows=assess_cases(report,[case],{case["file"]},self.f.catalog,"a"*64,
                              hashfile(self.f.catalog),configuration(None))
        self.assertEqual(rows[case["id"]]["status"],"restricted")
        self.assertNotIn("assessment_sha256",rows[case["id"]])


    def test_v2_reason_allowlist_and_scope(self):
        from copy import deepcopy
        from app.product_receipt import digest,visible
        result=self.f.invoke(intelligence=True)
        report=load_bundle(self.f.bundle,"fixture/repo",self.f.commit)
        key=self.native(result)["id"]
        envelope=build(result,intelligence=True)
        for change in ({"reason_counts":{"raw private prose":1}},{"applicability":"confirmed"},
                       {"catalog_records":True},{"assessment_sha256":"bad"}):
            bad=deepcopy(envelope)
            row=next(r for r in bad["receipt"]["cases"] if r["id"]==key)
            row["dependency_intelligence"].update(change)
            bad["sha256"]=digest(bad["receipt"])
            with self.assertRaises(ValueError):
                validate(bad,report)
        view=visible(envelope,report,{self.native(result)["file"]})
        row=next(r for r in view["cases"] if r["id"]==key)
        self.assertEqual(row["dependency_intelligence"],{"status":"restricted","applicability":"not_assessed","review_required":True})


    def test_alias_worker_recovers_range_without_hiding_unknown(self):
        from app.product_receipt import digest
        from copy import deepcopy
        with closing(sqlite3.connect(self.f.catalog)) as db,db:
            db.execute("UPDATE entries SET id='GHSA-fixture' WHERE kind='osv'")
            row=json.loads(db.execute("SELECT body FROM entries WHERE kind='osv'").fetchone()[0])
            row.update(id="GHSA-fixture",aliases=["CVE-2020-1234"])
            db.execute("UPDATE entries SET body=? WHERE kind='osv'",(json.dumps(row),))
            db.execute("INSERT INTO catalog_links VALUES(?,?,?,?)",("osv","CVE-2020-1234","GHSA-fixture","osv:pypi"))
            for ident,aliases in (("GHSA-ambiguous",["CVE-2020-1234","CVE-2021-2345"]),
                                  ("GHSA-stale",[])):
                db.execute("INSERT INTO entries VALUES(?,?,?,?,?)",("osv",ident,"osv:pypi","Fixture",
                           json.dumps(dict(row,id=ident,aliases=aliases))))
                db.execute("INSERT INTO catalog_links VALUES(?,?,?,?)",("osv","CVE-2020-1234",ident,"osv:pypi"))
        exact=self.f.invoke(intelligence=True)
        self.assertEqual(exact["status"],"review_ready")
        key=self.native(exact)["id"]
        self.assertEqual(exact["outputs"]["A3_investigate"]["dependency_intelligence"][key]["aggregate"],"unknown")
        with self.assertRaises(ValueError):
            self.f.invoke(intelligence=True,aliases=True)
        self.f.db=self.f.root/"alias.sqlite"
        result=self.f.invoke(intelligence=True,aliases=True)
        self.assertEqual(result["status"],"review_ready")
        evidence=result["outputs"]["A3_investigate"]["dependency_intelligence"][key]
        self.assertEqual(evidence["aggregate"],"affected_range_match")
        self.assertEqual(evidence["selection"]["accepted_alias_records"],1)
        self.assertEqual(evidence["selection"]["rejected_alias_records"],
                         {"ambiguous_cve_identity":1,"index_not_confirmed_by_record":1})
        self.assertEqual(evidence["selection"]["source_status_counts"],{"unknown":1,"affected_range_match":1})
        report=load_bundle(self.f.bundle,"fixture/repo",self.f.commit)
        v2=build(result,intelligence=True)
        validate(v2,report)
        bad=deepcopy(v2)
        next(row for row in bad["receipt"]["cases"] if row["id"]==key)["dependency_intelligence"]["selection"]["accepted_alias_records"]=2
        bad["sha256"]=digest(bad["receipt"])
        with self.assertRaises(ValueError):
            validate(bad,report)
        self.assertEqual(result["outputs"]["A4_review"]["automatic_decisions"],0)
        with self.assertRaises(ValueError):
            self.f.invoke(aliases=True)

    def test_alias_index_missing_and_dangling_are_not_evidence(self):
        from app.advisory_selection import select,SelectionBudget
        from app.intelligence_cli import CatalogBatch
        with closing(sqlite3.connect(self.f.catalog)) as db,db:
            db.execute("DROP TABLE catalog_links")
        with CatalogBatch(self.f.catalog,"a"*64) as batch:
            rows,selection=select(batch,"CVE-2020-1234")
            self.assertEqual(len(rows),2)
            self.assertEqual(selection["index_status"],"index_unavailable")
        with closing(sqlite3.connect(self.f.catalog)) as db,db:
            db.execute("CREATE TABLE catalog_links(kind,target,id,source)")
            db.execute("INSERT INTO catalog_links VALUES(?,?,?,?)",("osv","CVE-2020-1234","missing","osv:pypi"))
        with CatalogBatch(self.f.catalog,"a"*64) as batch:
            rows,selection=select(batch,"CVE-2020-1234")
            self.assertEqual(len(rows),2)
            self.assertEqual(selection["rejected_alias_records"],{"dangling_index":1})
        with closing(sqlite3.connect(self.f.catalog)) as db,db:
            db.executemany("INSERT INTO catalog_links VALUES(?,?,?,?)",
                           [("osv","CVE-2020-1234","missing-"+str(i),"osv:pypi") for i in range(101)])
        with CatalogBatch(self.f.catalog,"a"*64) as batch:
            with self.assertRaises(SelectionBudget):
                select(batch,"CVE-2020-1234")


    def test_retained_archive_proves_absence_but_not_explicit_empty(self):
        import hashlib
        import zipfile
        from app.vulnerability_catalog import canonical
        from app.legacy_osv import RetainedArchive,SOURCE,URL
        from app.product_runtime import hashfile
        archive=self.f.root/"osv-all.zip"
        ident="GHSA-fixture"
        affected=[{"package":{"ecosystem":"PyPI","name":"urllib3"},
                   "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.26.6"}]}]}]
        raw={"id":ident,"aliases":["CVE-2020-1234"],"modified":"2026-01-01T00:00:00Z","affected":affected}
        for explicit in (False,True):
            original=dict(raw)
            if explicit:
                original["withdrawn"]=""
            with zipfile.ZipFile(archive,"w") as z:
                z.writestr(ident+".json",json.dumps(original))
            sha=hashfile(archive)
            body={"id":ident,"withdrawn":"","affected_retained":True,"affected_packages":affected,
                  "aliases":raw["aliases"],"modified":raw["modified"],
                  "record_sha256":hashlib.sha256(canonical(original).encode()).hexdigest()}
            with closing(sqlite3.connect(self.f.catalog)) as db,db:
                db.execute("DELETE FROM entries WHERE kind='osv'")
                db.execute("DELETE FROM catalog_links WHERE kind='osv'")
                db.execute("INSERT INTO entries VALUES(?,?,?,?,?)",("osv",ident,SOURCE,"Fixture",json.dumps(body)))
                db.execute("INSERT INTO catalog_links VALUES(?,?,?,?)",("osv","CVE-2020-1234",ident,SOURCE))
                db.execute("INSERT OR REPLACE INTO sources VALUES(?,?)",(SOURCE,json.dumps(
                    {"name":SOURCE,"kind":"osv","url":URL,"sha256":sha,"version":"archive_sha256:"+sha})))
            self.f.db=self.f.root/("raw-"+str(explicit)+".sqlite")
            result=self.f.invoke(intelligence=True,aliases=True,osv_archive=archive)
            self.assertEqual(result["status"],"review_ready")
            key=self.native(result)["id"]
            row=result["outputs"]["A3_investigate"]["dependency_intelligence"][key]
            self.assertEqual(row["aggregate"],"unknown" if explicit else "affected_range_match")
            self.assertEqual(row["selection"]["withdrawal_recovery"]["verified_absent"],int(not explicit))
            self.assertEqual(row["selection"]["withdrawal_recovery"]["explicit_withdrawal_preserved"],int(explicit))
            report=load_bundle(self.f.bundle,"fixture/repo",self.f.commit)
            validate(build(result,intelligence=True),report)
            self.assertEqual(result["outputs"]["A4_review"]["automatic_decisions"],0)
        with self.assertRaises(ValueError):
            with RetainedArchive(archive,"0"*64):
                pass

    def test_retained_archive_rejects_projection_or_record_mismatch(self):
        import hashlib
        import zipfile
        from app.vulnerability_catalog import canonical
        from app.legacy_osv import RetainedArchive,SOURCE
        from app.product_runtime import hashfile
        path=self.f.root/"raw.zip"
        raw={"id":"GHSA-fixture","affected":[],"aliases":[],"modified":"2026-01-01T00:00:00Z"}
        with zipfile.ZipFile(path,"w") as z:
            z.writestr("GHSA-fixture.json",json.dumps(raw))
        row={"id":raw["id"],"source":SOURCE,"format":"osv","record":{
            "withdrawn":"","record_sha256":"0"*64},"provenance":{}}
        with RetainedArchive(path,hashfile(path)) as archive:
            with self.assertRaises(ValueError):
                archive.recover(row)
            row["record"]["record_sha256"]=hashlib.sha256(canonical(raw).encode()).hexdigest()
            with self.assertRaises(ValueError):
                archive.recover(row)
            self.assertEqual(archive.recover(dict(row,source="osv:other"))[1],"not_candidate")


    def test_discover_and_bind_global_and_ecosystem_archives(self):
        import hashlib
        import zipfile
        from app.legacy_osv import discover,bind_archives,SOURCE,URL
        from app.vulnerability_catalog import Catalog
        # macOS temporary paths use /var, while discovery returns /private/var.
        root = self.f.root.resolve()
        global_dir=root/"product-b2-intelligence-fixture/raw"
        shard_dir=root/"product-certfr-fixture/raw"
        global_dir.mkdir(parents=True);shard_dir.mkdir(parents=True)
        paths=[global_dir/"osv-all.zip",shard_dir/"osv-PyPI.zip"]
        shard="osv-ecosystem:PyPI"
        urls=[URL,"https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip"]
        with closing(sqlite3.connect(self.f.catalog)) as db,db:
            for path,name,url in zip(paths,(SOURCE,shard),urls):
                with zipfile.ZipFile(path,"w") as z:
                    z.writestr("GHSA-fixture.json",json.dumps({"id":"GHSA-fixture","source":name}))
                sha=hashlib.sha256(path.read_bytes()).hexdigest()
                db.execute("INSERT INTO sources VALUES(?,?)",(name,json.dumps(
                    {"name":name,"kind":"osv","url":url,"sha256":sha,"version":"archive_sha256:"+sha})))
        catalog=Catalog(self.f.catalog)
        found,summary=discover(catalog,root)
        self.assertEqual(set(found),set(paths))
        self.assertEqual(set(summary["matched_sources"]),{SOURCE,shard})
        self.assertEqual(summary["missing_sources"],[])
        self.assertEqual(set(bind_archives(catalog,found)),{SOURCE,shard})
        paths[0].unlink()
        found,summary=discover(catalog,root)
        self.assertEqual(found,[paths[1]])
        self.assertEqual(summary["missing_sources"],[SOURCE])
        self.assertEqual(set(bind_archives(catalog,found)),{shard})
        paths[1].write_bytes(b"changed")
        found,summary=discover(catalog,root)
        self.assertEqual(found,[])
        self.assertEqual(summary["matched_sources"],[])
        with self.assertRaises(ValueError):
            bind_archives(catalog,[paths[1]])

    def test_shard_archive_recovery_requires_matching_source(self):
        import hashlib
        import zipfile
        from app.legacy_osv import RetainedArchive
        from app.vulnerability_catalog import canonical
        source="osv-ecosystem:PyPI"
        raw={"id":"GHSA-fixture","affected":[{"package":{"ecosystem":"PyPI","name":"urllib3"}}],
             "aliases":["CVE-2020-1234"],"modified":"2026-01-01T00:00:00Z"}
        path=self.f.root/"shard.zip"
        with zipfile.ZipFile(path,"w") as z:
            z.writestr(raw["id"]+".json",json.dumps(raw))
        body=dict(id=raw["id"],withdrawn="",affected_retained=True,affected=raw["affected"],
                  affected_packages=raw["affected"],aliases=raw["aliases"],modified=raw["modified"],
                  record_sha256=hashlib.sha256(canonical(raw).encode()).hexdigest())
        row={"id":raw["id"],"source":source,"format":"osv","record":body,"provenance":{}}
        with RetainedArchive(path,hashlib.sha256(path.read_bytes()).hexdigest(),source=source) as archive:
            recovered,status=archive.recover(row)
            self.assertEqual(status,"verified_absent")
            self.assertNotIn("withdrawn",recovered["record"])
            self.assertIn("withdrawn",row["record"])
            self.assertEqual(archive.recover(dict(row,source="osv-ecosystem:npm"))[1],"not_candidate")
