import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"app"),str(ROOT/"deploy")]
from fastapi.testclient import TestClient
from app.vulnerability_catalog import build
from test_vulnerability_catalog import fixture_inputs
from accounts import provision
import store
from server import app


class CatalogApiTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        folder=Path(tmp.name)
        catalog=folder/"catalog.sqlite"
        build(catalog,fixture_inputs(),"2026-01-01")
        self.enterContext(patch.object(store,"DB",folder/"workspace.sqlite"))
        self.enterContext(patch.dict(os.environ,PENGUIN_AUTH="accounts",PENGUIN_CATALOG_DB=str(catalog)))
        self.password="fixture-password-123"
        provision("reader","viewer",self.password,["team/repo"])
        provision("other","viewer",self.password,["team/other"])
        self.client=self.enterContext(TestClient(app,base_url="http://localhost"))
        self.key=store.publish({"title":"Fixture","repo":"team/repo","commit":"a"*40,
            "tools":{"semgrep":"complete"},"findings":[{"tool":"semgrep","rule":"fixture","file":"Example.java",
             "line":1,"message":"Fixture","severity":"warning","state":"New",
             "vulnerability_metadata":[{"kind":"cwe","value":"CWE-89","origin":"rule_tags"}]}]})
        self.fid=store.read(self.key)["reviews"][0]["id"]

    def get(self,path,user="reader"):
        return self.client.get(path,auth=(user,self.password))

    def test_catalog_read_and_unavailable(self):
        self.assertEqual(self.client.get("/api/catalog/weaknesses").status_code,401)
        self.assertEqual(self.get("/api/catalog/weaknesses/CWE-89").json()["total"],1)
        self.assertEqual(self.get("/api/catalog/weaknesses?limit=101").status_code,422)
        self.assertEqual(self.get("/api/catalog/unknown").status_code,404)
        with patch.dict(os.environ,PENGUIN_CATALOG_DB="/not-present/catalog.sqlite"):
            self.assertEqual(self.get("/api/catalog/sources").status_code,503)

    def test_finding_scope_and_no_verdict(self):
        path=f"/api/runs/{self.key}/findings/{self.fid}/intelligence"
        self.assertEqual(self.get(path,"other").status_code,404)
        result=self.get(path).json()
        self.assertEqual(result["applicability"],"not_assessed")
        self.assertTrue(result["review_required"])
        self.assertEqual(result["catalog_matches"][0]["id"],"CWE-89")

    def test_tool_inventory_roles(self):
        result=self.get("/api/agents/tools").json()
        self.assertEqual({x["role"] for x in result["tools"]},{"A1","A2","A3","A4"})
        self.assertEqual(result["dispatch"],"not_unified_yet")

    def test_dependency_projection_scoped_pagination(self):
        from app.dependency_inventory import project
        from test_dependency_inventory import fixture_payloads
        receipt={"sha256":None,"issues":["missing_artifact"],"results_read":0}
        key=store.publish({"title":"Dependencies fixture","repo":"team/repo","commit":"b"*40,
            "tools":{"semgrep":"incomplete"},"findings":[],
            "coverage":{"semgrep":{"base":receipt,"head":receipt}},
            "dependency_inventory":project(fixture_payloads())})
        path=f"/api/runs/{key}/dependencies"
        self.assertEqual(self.get(path,"other").status_code,404)
        self.assertEqual(self.get(path+"?q=urllib3").json()["total"],1)
        self.assertEqual(self.get(path+"?q=unmatched").json()["total"],0)
        self.assertEqual(self.get(path+"?kind=vulnerabilities").json()["items"][0]["vulnerability_id"],"CVE-2020-1234")
        self.assertEqual(self.get(path+"?kind=candidate_links").json()["total"],1)
        self.assertEqual(self.get(f"/api/runs/{self.key}/dependencies").json()["status"],"not_published")
