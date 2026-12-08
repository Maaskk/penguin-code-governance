import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from app.product_runtime import run,load_bundle
from app.review import compare
from app.vulnerability_catalog import canonical
from test_product_scanners import init,commit,limited_sarif
from test_dependency_inventory import fixture_payloads
from app.dependency_inventory import FILES,project


class ProductRuntimeTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.root.chmod(0o700)
        self.checkout=self.root/"repo"
        init(self.checkout)
        self.commit=commit(self.checkout,{"Example.java":"class Example {}\n"})
        self.catalog=self.root/"catalog.sqlite"
        with sqlite3.connect(self.catalog) as db:
            db.execute("CREATE TABLE metadata(snapshot TEXT PRIMARY KEY)")
            db.execute("INSERT INTO metadata VALUES('fixture')")
            db.execute("CREATE TABLE sources(name TEXT PRIMARY KEY,body TEXT)")
            db.execute("CREATE TABLE entries(kind TEXT,id TEXT,source TEXT,title TEXT,body TEXT,PRIMARY KEY(kind,id,source))")
            db.execute("CREATE TABLE catalog_links(kind TEXT,target TEXT,id TEXT,source TEXT,PRIMARY KEY(kind,target,id,source))")
            for kind,ident,source in (("weaknesses","CWE-89","cwe"),("advisories","CVE-2020-1234","nvd"),
                                     ("certfr","CERTFR-2020-AVI-001","certfr:avis")):
                row={"id":ident,"title":"Fixture","description":"not exported"}
                db.execute("INSERT INTO entries VALUES(?,?,?,?,?)",(kind,ident,source,row["title"],canonical(row)))
            db.execute("INSERT INTO catalog_links VALUES('certfr','CVE-2020-1234','CERTFR-2020-AVI-001','certfr:avis')")
        self.bundle=self.make_bundle("semgrep")
        self.db=self.root/"job.sqlite"

    def make_bundle(self,tool,*,native=False):
        d=self.root/(tool+"-evidence");d.mkdir()
        loc={"physicalLocation":{"artifactLocation":{"uri":"Example.java"},"region":{"startLine":1}}}
        row={"ruleId":"CWE-89","message":{"text":"untrusted source text"},"level":"warning","locations":[loc]}
        for side in ("base","head"):
            if tool=="gitleaks":
                doc=limited_sarif([] if side=="base" else [{"File":"Example.java","StartLine":1,"EndLine":1}])
            else:
                doc={"runs":[{"results":[] if side=="base" else [row]}]}
            p=d/f"{side}-{tool}.sarif";p.write_text(json.dumps(doc));p.with_suffix(".exitcode").write_text("0")
        coverage={}
        tools,findings=compare(d,[tool],coverage)
        report={"repo":"fixture/repo","commit":self.commit,"title":"Fixture",
                "tools":tools,"findings":findings,"coverage":coverage,
                "reviews":[{"id":"fake","decision":"confirmed"}]}
        if native:
            payload=fixture_payloads()
            report["dependency_inventory"]=project(payload)
            for kind,name in FILES.items():
                p=d/name;p.write_bytes(payload[kind][0]);p.with_suffix(".exitcode").write_text("0")
        path=self.root/(tool+".zip")
        with zipfile.ZipFile(path,"w") as z:
            z.writestr("report.json",json.dumps(report))
            for p in d.iterdir():
                z.write(p,"evidence/"+p.name)
        return path

    def invoke(self,**kwargs):
        return run(self.bundle,self.catalog,self.db,"fixture/repo",self.commit,checkout=self.checkout,**kwargs)

    def test_real_stages_source_catalog_and_resume(self):
        r=self.invoke()
        self.assertEqual(r["status"],"review_ready")
        self.assertEqual(len(r["executed_stages_this_invocation"]),4)
        a=r["outputs"]["A2_correlate"]
        self.assertEqual(a["total_cases"],1)
        self.assertEqual(next(iter(a["anchors"].values()))["status"],"verified_location_not_semantics")
        self.assertEqual(r["outputs"]["A3_investigate"]["actual_queries"],2)
        self.assertIsNone(r["outputs"]["A4_review"]["queue"][0]["decision"])
        self.assertNotIn("untrusted source text",json.dumps(r))
        self.assertNotIn("not exported",json.dumps(r))
        with patch("app.product_runtime.correlate",side_effect=AssertionError("must not rerun")):
            replay=self.invoke()
        self.assertEqual(replay["executed_stages_this_invocation"],[])
        self.assertEqual(replay["outputs"],r["outputs"])

    def test_changed_scope_catalog_or_limit_rejected(self):
        self.invoke()
        with self.assertRaises(ValueError):
            self.invoke(max_cases=1)
        with self.assertRaises(ValueError):
            load_bundle(self.bundle,"other/repo",self.commit)
        with sqlite3.connect(self.catalog) as db:
            db.execute("UPDATE metadata SET snapshot='changed'")
        with self.assertRaises(ValueError):
            self.invoke()

    def test_secret_companion_blocks_source(self):
        companion=self.make_bundle("gitleaks")
        with patch("app.product_runtime.GitEvidence.lookup",side_effect=AssertionError("restricted")):
            r=self.invoke(secret_bundle=companion)
        self.assertEqual(r["status"],"review_ready")
        self.assertEqual(next(iter(r["outputs"]["A2_correlate"]["anchors"].values()))["status"],"restricted")

    def test_native_observation_separate_and_certfr_link(self):
        self.bundle=self.make_bundle("trivy",native=True)
        r=self.invoke()
        self.assertEqual(r["status"],"review_ready")
        rows=r["outputs"]["A2_correlate"]["selected_cases"]
        self.assertEqual(len(rows),2)
        native=next(x for x in rows if x["kind"]=="dependency_observation")
        self.assertEqual(native["relationship"],"native_observation_not_sarif_linked")
        self.assertTrue(native["component_ref"])
        results=r["outputs"]["A3_investigate"]["lookups"]
        self.assertTrue(any(x["tool"]=="catalog.certfr" and x["total"]==1 for x in results))
        self.assertEqual(r["outputs"]["A4_review"]["automatic_decisions"],0)

    def test_hosted_followup_real_runtime_and_no_repeat(self):
        from test_provider_gateway import ENV,response
        from app.durable_workflow import encode
        bundle=self.make_bundle("trivy",native=True)
        public=self.root/"public.zip"
        with zipfile.ZipFile(bundle) as src,zipfile.ZipFile(public,"w") as dst:
            for name in src.namelist():
                raw=src.read(name)
                if name=="report.json":
                    report=json.loads(raw)
                    report.update(repo="synthetic/dependency-fixture",commit="a"*40)
                    raw=encode(report)
                dst.writestr(name,raw)
        for provider in ("Groq","OpenRouter","Gemini","Alibaba"):
            with self.subTest(provider=provider),patch.dict(os.environ,ENV,clear=True),patch("app.provider_gateway.http.client.HTTPSConnection") as conn:
                conn.return_value.getresponse.return_value.status=200
                conn.return_value.getresponse.return_value.read.return_value=encode(response(provider))
                db=self.root/(provider+".sqlite")
                args=(public,self.catalog,db,"synthetic/dependency-fixture","a"*40)
                r=run(*args,provider=provider)
                self.assertEqual(r["status"],"review_ready")
                self.assertEqual(r["model_requests"],1)
                a3=r["outputs"]["A3_investigate"]["hosted_followup"]
                self.assertEqual(a3["decision"]["status"],"accepted")
                self.assertEqual(a3["lookup"]["kind"],"certfr")
                self.assertEqual(a3["lookup"]["id"],"CERTFR-2020-AVI-001")
                self.assertEqual(a3["lookup"]["additional_record_count"],0)
                self.assertEqual(r["outputs"]["A4_review"]["hosted_followup_receipt"],a3)
                self.assertEqual(r["outputs"]["A4_review"]["automatic_decisions"],0)
                again=run(*args,provider=provider)
                self.assertEqual(again["executed_stages_this_invocation"],[])
                self.assertEqual(again["outputs"],r["outputs"])
                conn.return_value.request.assert_called_once()

    def test_hosted_rejected_for_private_scope(self):
        with patch("app.provider_gateway.http.client.HTTPSConnection") as conn:
            with self.assertRaises(ValueError):
                self.invoke(provider="Groq")
            conn.assert_not_called()
