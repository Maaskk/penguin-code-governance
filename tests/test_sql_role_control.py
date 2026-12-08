import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest
from copy import deepcopy
from zipfile import ZipFile
from unittest.mock import patch

from app.source_evidence import GitEvidence
from app.sql_role_control import (SOURCE, ingest, correlate, investigate, review,
                                  advance_sql, recorded_scan)


class SqlRoleControlTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        def git(*args):
            return subprocess.check_output(["git","-C",str(self.root),*args])
        git("init","-q")
        git("config","user.name","Test")
        git("config","user.email","test@example.invalid")
        self.name = "BenchmarkTest00001.java"
        target = self.root/SOURCE/self.name
        target.parent.mkdir(parents=True)
        body = b"class A {\nvoid run() {\ncreate();\ninsert();\nread();\ndb.execute(q);\n}\n}\n"
        target.write_bytes(body)
        git("add",".")
        git("commit","-qm","fixture")
        self.source = GitEvidence(self.root,git("rev-parse","HEAD").decode().strip())
        self.digest = hashlib.sha256(body).hexdigest()
        self.manifest = {self.name:self.digest}
        self.doc = {"errors":[],"paths":{"scanned":[self.name]},"results":[
            {"path":self.name,"check_id":"sqli-sink-control","start":{"line":6},"end":{"line":6}},
            {"path":self.name,"check_id":"sqli-request-taint","start":{"line":5},"end":{"line":5}}]}
        self.calls = [{"file":self.name,"line":6,"kind":"jdbc_call","detail":"execute","sha256":self.digest}]
        self.reads = [{"file":self.name,"line":5,"created_line":3,"origin_line":4,
                       "kind":"identifier_origin","sha256":self.digest}]
        self.links = [{"file":self.name,"read_line":5,"sink_line":6,"method":"execute",
                       "origin":"identifier_origin","sha256":self.digest,"status":"local_may_dependency"}]

    def a1(self):
        return ingest(self.doc,self.source,self.manifest)

    def a2(self):
        return correlate(self.a1(),self.calls,self.source,self.manifest)

    def test_actual_git_citation_and_overlap(self):
        a1,a2 = self.a1(),self.a2()
        self.assertEqual(a2["calls"][0]["candidate_alert_ids"],["semgrep-0"])
        self.assertEqual(a2["scanner_alerts_without_call_overlap"],["semgrep-1"])
        a3 = investigate(a2,self.reads,self.links,self.source,self.manifest)
        self.assertEqual(len(a3["links"][0]["citation_ids"]),4)
        self.assertEqual(a3["origin_counts"],{"identifier_origin":1})
        a4 = review(a1,a2,a3)
        self.assertEqual(a4["items"][0]["question"],"inspect_collection_origin_and_sql_argument")
        self.assertEqual(a4["status"],"insufficient_evidence")

    def test_missing_scan_coverage_and_bad_lines(self):
        for doc in (dict(self.doc,paths={"scanned":[]}),dict(self.doc,errors=["error"])):
            with self.assertRaises(ValueError):
                ingest(doc,self.source,self.manifest)
        self.doc["results"][0]["end"]["line"]=999
        with self.assertRaises(ValueError):
            self.a1()

    def test_ambiguous_and_unmatched(self):
        a2 = correlate(self.a1(),self.calls*2,self.source,self.manifest)
        self.assertEqual(a2["relationship_counts"],{"ambiguous_call_line":2})
        with self.assertRaises(ValueError):
            investigate(a2,self.reads,self.links,self.source,self.manifest)
        a2 = correlate(self.a1(),[],self.source,self.manifest)
        self.assertEqual(len(a2["scanner_alerts_without_call_overlap"]),2)

    def test_hash_and_origin_mismatch(self):
        for field,value in (("sha256","0"*64),("origin","literal_origin"),("method","unknown")):
            links = [dict(self.links[0],**{field:value})]
            with self.assertRaises(ValueError):
                investigate(self.a2(),self.reads,links,self.source,self.manifest)

    def test_unflagged_not_clean(self):
        self.doc["results"]=[]
        a1 = self.a1()
        a2 = self.a2()
        a3 = investigate(a2,[],[],self.source,self.manifest)
        item = review(a1,a2,a3)["items"][0]
        self.assertEqual(item["question"],"investigate_unflagged_sql_call")
        self.assertTrue(item["review_required"])

    def test_durable_no_replay(self):
        calls = []
        def scan():
            calls.append("scan")
            return self.doc
        def inventory():
            calls.append("inventory")
            return self.calls
        def dependencies():
            calls.append("dependencies")
            return self.reads,self.links
        contract = {"schema":"appsec.sql-role-control.v1","commit":self.source.commit,
                    "source_hashes":self.manifest}
        def step():
            return advance_sql(self.root/"state.sqlite",contract,self.source,self.manifest,
                               scan,inventory,dependencies)
        for _ in range(4):
            result = step()
        self.assertEqual(result["status"],"review_ready")
        self.assertEqual(step(),result)
        self.assertEqual(calls,["scan","inventory","dependencies"])

    def test_zip_exact_artifact_only(self):
        raw = b'{"fixture":true}'
        with patch("app.sql_role_control.ARTIFACT_SHA256",hashlib.sha256(raw).hexdigest()):
            path = self.root/"evidence.zip"
            with ZipFile(path,"w") as bundle:
                bundle.writestr("semgrep.json",raw)
                bundle.writestr("../ignored",b"ignored")
            self.assertEqual(recorded_scan(path),raw)
            self.assertFalse((self.root.parent/"ignored").exists())
        with self.assertRaises(ValueError):
            recorded_scan(path)
