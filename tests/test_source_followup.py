import json
import sqlite3
import unittest
from app.source_followup import inspect,classify,read_tasks,verify_read
from app.product_receipt import digest

class SourceFollowupTest(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("CREATE TABLE entries(kind,id,source,title,body)")
        self.db.execute("CREATE TABLE catalog_links(kind,target,id,source)")
        self.ident="CVE-2020-1234"

    def add(self,kind,ident,source,**body):
        self.db.execute("INSERT INTO entries VALUES(?,?,?,?,?)",
                        (kind,ident,source,"title",json.dumps(dict(id=ident,**body))))

    def test_nvd_retained_not_applicability(self):
        self.add("advisories",self.ident,"nvd-bulk:2020",configurations_retained=True,
                 configurations=[{"private_fixture":"not exported"}])
        result=inspect(self.db,"inspect_nvd_configuration_projection",self.ident)
        self.assertEqual(result["projection_counts"],{"configuration_retained":1})
        self.assertNotIn("private_fixture",json.dumps(result))

    def test_nvd_unavailable(self):
        self.assertEqual(inspect(self.db,"inspect_nvd_configuration_projection",self.ident)["status"],"source_not_observed")
        self.add("advisories",self.ident,"nvd-bulk:2020",configurations_retained=False,configurations=[])
        self.assertEqual(inspect(self.db,"inspect_nvd_configuration_projection",self.ident)["projection_counts"],
                         {"configuration_not_retained":1})

    def test_cve_summary(self):
        self.add("advisories",self.ident,"cve-list",affected_products_summary=[{"vendor":"fixture"}])
        self.assertEqual(inspect(self.db,"inspect_cve_list_projection",self.ident)["projection_counts"],
                         {"affected_summary_present":1})

    def test_osv_source_alias_required(self):
        for name,aliases in (("GHSA-good",[self.ident]),("GHSA-bad",["CVE-2020-1235"]),
                             ("GHSA-ambiguous",[self.ident,"CVE-2020-1235"])):
            self.add("osv",name,"osv-ecosystem:PyPI",aliases=aliases,affected_retained=True,affected_packages=[{}])
            self.db.execute("INSERT INTO catalog_links VALUES(?,?,?,?)",("osv",self.ident,name,"osv-ecosystem:PyPI"))
        result=inspect(self.db,"inspect_osv_projection",self.ident)
        self.assertEqual(result["records"],1)

    def test_cache_and_tampered_response(self):
        self.add("advisories",self.ident,"cve-list",affected_products_summary=[])
        message={"tasks":[{"case":c,"tool":"inspect_cve_list_projection"} for c in ("a","b")],
                 "deferred_tasks":0}
        subjects={"a":self.ident,"b":self.ident}
        response=read_tasks(message,self.db,subjects)
        self.assertEqual(response["response"]["unique_catalog_queries"],1)
        self.assertEqual(verify_read(message,response,self.db,subjects)["tool_executions"],2)
        response["response"]["results"][0]["applicability"]="confirmed"
        response["sha256"]=digest(response["response"])
        with self.assertRaises(ValueError):
            verify_read(message,response,self.db,subjects)

    def test_unknown_tool_or_subject(self):
        with self.assertRaises(ValueError):
            inspect(self.db,"arbitrary_sql",self.ident)
        with self.assertRaises(ValueError):
            read_tasks({"tasks":[{"case":"a","tool":"inspect_cve_list_projection"}]},self.db,{})
