import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from app.defectdojo_adapter import build_plan,send_once
from app.defectdojo_reconcile import inspect

class ReconcileTest(unittest.TestCase):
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
        self.plan=build_plan(self.raw,"import",123)
        self.base="https://dojo.example.invalid"
        self.reads=[]
        self.history={"id":5,"test":4,"commit_hash":self.plan["payload"]["commit"],"type":"import",
                      "test_import_finding_action_set":[{"finding":1,"action":"N"},{"finding":2,"action":"U"}]}
    def acknowledge(self,import_id=5):
        send_once(self.db,self.base,"fixture",self.plan,self.raw,
                  lambda *a:{"test_id":4,"engagement_id":123,"test_import_id":import_id})
    def read(self,base,token,resource,identity):
        self.reads.append((resource,identity))
        return {"id":4,"engagement":123} if resource=="tests" else self.history
    def inspect(self):
        before=self.db.read_bytes()
        result=inspect(self.db,self.base,"fixture",self.plan,self.raw,self.read)
        self.assertEqual(self.db.read_bytes(),before)
        self.assertFalse(result["retry_authorized"])
        self.assertEqual(result["remote_writes"],0)
        return result
    def test_exact_history_read(self):
        self.acknowledge()
        r=self.inspect()
        self.assertEqual(r["status"],"bound_history_observed")
        self.assertEqual(r["action_counts"]["created"],1)
        self.assertEqual(self.reads,[("tests",4),("test_imports",5)])
    def test_no_import_id_no_latest_lookup(self):
        self.acknowledge(None)
        self.assertEqual(self.inspect()["reason"],"no_bound_import_history_id")
        self.assertEqual(self.reads,[])
    def test_uncertain_no_retry(self):
        def fail(*a):
            raise TimeoutError()
        send_once(self.db,self.base,"fixture",self.plan,self.raw,fail)
        self.assertEqual(self.inspect()["reason"],"no_bound_remote_acknowledgement")
        self.assertEqual(self.reads,[])
    def test_mismatched_revision(self):
        self.acknowledge()
        self.history["commit_hash"]="a"*40
        self.assertEqual(self.inspect()["status"],"manual_reconciliation_required")
    def test_unexpected_closure(self):
        self.acknowledge()
        self.history["test_import_finding_action_set"].append({"finding":3,"action":"C"})
        self.assertEqual(self.inspect()["status"],"unexpected_lifecycle_actions")
