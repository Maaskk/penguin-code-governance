import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from app.defectdojo_adapter import build_plan,send_once
from app.defectdojo_scope import verify_scope

class ScopeTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"outbox.sqlite"
        names=[f"BenchmarkTest{i:05d}.java" for i in range(100)]
        self.raw=json.dumps({"errors":[],"paths":{"scanned":names},"results":[
            {"path":names[i%100],"check_id":"sqli-sink-control"} for i in range(130)]}).encode()
        m=patch("app.defectdojo_adapter.ARTIFACT_SHA256",hashlib.sha256(self.raw).hexdigest())
        m.start()
        self.addCleanup(m.stop)
        self.plan=build_plan(self.raw,"reimport",123,4)
        self.base="https://dojo.example.invalid"
        self.rows={("products",7):{"id":7},("engagements",123):{"id":123,"product":7},
                   ("tests",4):{"id":4,"engagement":123,"test_type":6},
                   ("test_types",6):{"id":6,"name":"Semgrep JSON Report"}}
        self.calls=[]
        self.sent=[]
    def read(self,base,token,resource,identity):
        self.calls.append((resource,identity))
        return self.rows[resource,identity]
    def send(self,*a):
        self.sent.append(1)
        return {"test_id":4,"engagement_id":123,"test_import_id":5}
    def check(self):
        return verify_scope(self.base,"fixture",self.plan,7,self.read)
    def publish(self):
        return send_once(self.db,self.base,"fixture",self.plan,self.raw,self.send,product=7,scope_read=self.read)
    def test_exact_hierarchy(self):
        self.assertEqual(self.check()["remote_reads"],4)
        self.assertEqual(self.calls,[("products",7),("engagements",123),("tests",4),("test_types",6)])
        self.assertFalse(self.db.exists())
    def test_import_only_two_reads(self):
        self.plan=build_plan(self.raw,"import",123)
        self.assertEqual(self.check()["remote_reads"],2)
    def test_wrong_product_blocks_before_post(self):
        self.rows["engagements",123]["product"]=8
        with self.assertRaises(ValueError):
            self.publish()
        self.assertFalse(self.db.exists())
        self.assertEqual(self.sent,[])
    def test_wrong_test_blocks_before_post(self):
        self.rows["tests",4]["engagement"]=999
        with self.assertRaises(ValueError):
            self.publish()
        self.assertEqual(self.sent,[])
    def test_wrong_parser_blocks_before_post(self):
        self.rows["test_types",6]["name"]="Other scanner"
        with self.assertRaises(ValueError):
            self.publish()
        self.assertEqual(self.sent,[])
    def test_valid_send_and_replay(self):
        self.assertFalse(self.publish()["replayed"])
        self.assertTrue(self.publish()["replayed"])
        self.assertEqual(self.sent,[1])
    def test_production_transport_requires_product(self):
        with self.assertRaises(ValueError):
            send_once(self.db,self.base,"fixture",self.plan,self.raw)
        self.assertFalse(self.db.exists())
