import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest
from contextlib import closing
from copy import deepcopy

from app.source_evidence import GitEvidence
from app.sql_role_control import SOURCE
from app.sql_selection import digest, canonical
from app.evidence_memory import (SCHEMA, citation_locations, make_record, remember, recall)


class EvidenceMemoryTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.root.chmod(0o700)
        self.db=self.root/"memory.sqlite"
        self.name="BenchmarkTest00001.java"
        self.path=SOURCE+self.name
        file=self.root/self.path
        file.parent.mkdir(parents=True)
        file.write_text("class A {\n void f() {\n  read();\n  db.execute(q);\n }\n}\n")
        self.git("init","-q")
        self.git("config","user.name","Test")
        self.git("config","user.email","test@example.invalid")
        self.git("add",".")
        self.git("commit","-qm","fixture")
        self.source=GitEvidence(self.root,self.git("rev-parse","HEAD").decode().strip())
        cites=[self.source.lookup(self.path,i,i) for i in (3,4)]
        refs=sorted(c["id"] for c in cites)
        self.links=[{"file":self.name,"read_line":3,"sink_line":4,"call_id":"sql-call-0",
                     "origin":"identifier_origin","status":"local_may_dependency","candidate_alert_ids":[],
                     "citation_ids":refs,"review_required":True}]
        self.contract={"runtime_hashes":{"app/worker.py":"a"*64},"baseline_sha256":"b"*64,
                       "source_hashes":{self.name:cites[0]["sha256"]}}
        self.scope={"repository":"Example/Fixture","commit":self.source.commit,
                    "runtime_sha256":digest(self.contract["runtime_hashes"]),
                    "baseline_sha256":self.contract["baseline_sha256"],
                    "source_scope_sha256":digest(self.contract["source_hashes"])}
        arm={"subject":self.name,"evidence_sha256":digest(self.links),"citation_ids":refs,
             "reference_reproduced":True,"review_required":True,"status":"insufficient_evidence",
             "tool_executions":1,"dependency_witnesses":1}
        p=dict(self.scope,schema="appsec.sql-selection-pair.v1",same_action=True,same_evidence=True,
               review_required=True,local=arm,hosted=deepcopy(arm))
        self.receipt={"payload":p,"sha256":digest(p)}
        self.outputs={"investigate":{"links":self.links}}
        self.record=make_record(self.receipt,self.contract,self.outputs,self.source)

    def git(self,*args):
        return subprocess.check_output(["git","-C",str(self.root),*args])

    def test_idempotent_store_and_readonly_recall(self):
        self.assertTrue(remember(self.db,self.record,self.source))
        self.assertFalse(remember(self.db,self.record,self.source))
        before=self.db.read_bytes()
        self.assertEqual(recall(self.db,self.scope,self.name,self.source),self.record)
        self.assertEqual(self.db.read_bytes(),before)
        self.assertEqual(self.db.stat().st_mode & 0o077,0)
        self.assertNotIn("db.execute",str(self.record))
        self.assertEqual(self.record["schema"],SCHEMA)

    def test_repository_runtime_and_baseline_isolation(self):
        remember(self.db,self.record,self.source)
        for field,value in (("repository","Other/Repo"),("runtime_sha256","d"*64),
                            ("baseline_sha256","e"*64),("source_scope_sha256","f"*64)):
            self.assertIsNone(recall(self.db,dict(self.scope,**{field:value}),self.name,self.source))

    def test_revision_isolation_and_immutable_source(self):
        remember(self.db,self.record,self.source)
        (self.root/self.path).write_text("class B {}\n")
        self.assertEqual(recall(self.db,self.scope,self.name,self.source),self.record)
        self.git("add",self.path)
        self.git("commit","-qm","changed")
        new=GitEvidence(self.root,self.git("rev-parse","HEAD").decode().strip())
        self.assertIsNone(recall(self.db,dict(self.scope,commit=new.commit),self.name,new))
        with self.assertRaises(ValueError):
            recall(self.db,self.scope,self.name,new)

    def test_forged_citation_rejected(self):
        bad=deepcopy(self.record)
        bad["citations"][0]["start"]=1
        bad["citations"][0]["end"]=1
        with self.assertRaises(ValueError):
            remember(self.db,bad,self.source)
        with self.assertRaises(ValueError):
            citation_locations(self.source,self.path,["0"*64])

    def test_tampered_storage_rejected(self):
        remember(self.db,self.record,self.source)
        with closing(sqlite3.connect(self.db)) as db,db:
            db.execute("UPDATE evidence_memory SET body=?",(b"{}",))
        with self.assertRaises(ValueError):
            recall(self.db,self.scope,self.name,self.source)

    def test_conflicting_provenance_rejected(self):
        remember(self.db,self.record,self.source)
        bad=dict(self.record,receipt_sha256="f"*64)
        with self.assertRaises(ValueError):
            remember(self.db,bad,self.source)
        self.assertEqual(recall(self.db,self.scope,self.name,self.source),self.record)

    def test_receipt_scope_and_evidence_mismatch(self):
        bad=deepcopy(self.receipt)
        bad["payload"]["same_evidence"]=False
        bad["sha256"]=digest(bad["payload"])
        with self.assertRaises(ValueError):
            make_record(bad,self.contract,self.outputs,self.source)
        with self.assertRaises(ValueError):
            make_record(self.receipt,dict(self.contract,baseline_sha256="f"*64),self.outputs,self.source)

    def test_no_review_promotion(self):
        bad=dict(self.record,status="confirmed")
        with self.assertRaises(ValueError):
            remember(self.db,bad,self.source)
