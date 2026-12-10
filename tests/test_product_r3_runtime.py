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
