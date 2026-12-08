import hashlib
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest
from contextlib import closing

from app.source_evidence import GitEvidence
from app.sql_role_control import SOURCE
from app.sql_selection import digest
from app.evidence_memory import remember, SCHEMA
from app.memory_dispatch import advance_dispatch, STAGES


class MemoryDispatchTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.root.chmod(0o700)
        self.memory=self.root/"memory.sqlite"
        self.db=self.root/"dispatch.sqlite"
        self.name="BenchmarkTest00001.java"
        target=self.root/SOURCE/self.name
        target.parent.mkdir(parents=True)
        target.write_text("class A {\n void f() {\n  read();\n  db.execute(q);\n }\n}\n")
        self.git("init","-q")
        self.git("config","user.name","Test")
        self.git("config","user.email","test@example.invalid")
        self.git("add",".")
        self.git("commit","-qm","fixture")
        self.source=GitEvidence(self.root,self.git("rev-parse","HEAD").decode().strip())
        cites=[self.source.lookup(SOURCE+self.name,n,n) for n in (3,4)]
        self.hashes={self.name:cites[0]["sha256"]}
        refs=sorted(c["id"] for c in cites)
        self.scope={"repository":"OWASP-Benchmark/BenchmarkJava","commit":self.source.commit,
                    "runtime_sha256":"a"*64,"baseline_sha256":"b"*64,
                    "source_scope_sha256":digest(self.hashes)}
        self.current=dict(self.scope,runtime_sha256="c"*64)
        self.links=[{"file":self.name,"read_line":3,"sink_line":4,"call_id":"sql-call-0",
                     "origin":"identifier_origin","status":"local_may_dependency","candidate_alert_ids":[],
                     "citation_ids":refs,"review_required":True}]
        self.record={"schema":SCHEMA,"scope":self.scope,"subject":self.name,
                     "source_sha256":self.hashes[self.name],"tool":"trace_collection_to_sql",
                     "evidence_sha256":digest(self.links),"links":self.links,
                     "citations":sorted([{k:c[k] for k in ("id","start","end","blob","sha256")}
                                         for c in cites],key=lambda c:c["id"]),
                     "receipt_sha256":"d"*64,"review_required":True,"status":"insufficient_evidence"}
        remember(self.memory,self.record,self.source)
        self.view={"schema":"appsec.sql-selection-view.v1","budget":1,
                   "candidates":[{"id":"c1","scanner":"neither","collection_origin":"identifier_origin"}]}
        self.mapping={"c1":self.name}
        self.calls=[]

    def git(self,*args):
        return subprocess.check_output(["git","-C",str(self.root),*args])

    def contract(self,mode):
        return {"schema":"appsec.memory-dispatch.v1","mode":mode,
                "scope":self.scope if mode=="historical" else self.current,
                "current_scope":self.current,"source_hashes":self.hashes,
                "view_sha256":digest(self.view),"mapping_sha256":digest(self.mapping),
                "memory_path":str(self.memory.resolve())}

    def tool(self,name):
        self.calls.append(name)
        return self.links

    def run_mode(self,mode):
        for _ in STAGES:
            state=advance_dispatch(self.db,self.memory,self.contract(mode),self.view,self.mapping,self.source,self.tool)
            if state["status"]!="paused":
                break
        return state

    def test_historical_hit_and_resume(self):
        before=self.memory.read_bytes()
        state=self.run_mode("historical")
        self.assertEqual(state["status"],"review_ready")
        self.assertEqual(state["outputs"]["investigate"]["status"],"memory_hit")
        self.assertEqual(state["outputs"]["review"]["recalled_dependency_witnesses"],1)
        self.assertEqual(state["outputs"]["review"]["fresh_dependency_witnesses"],0)
        self.assertEqual(self.run_mode("historical"),state)
        self.assertEqual(self.calls,[])
        self.assertEqual(self.memory.read_bytes(),before)

    def test_current_miss_executes(self):
        state=self.run_mode("current")
        self.assertEqual(state["status"],"review_ready")
        self.assertEqual(state["outputs"]["investigate"]["origin"],"fresh_local_analysis")
        self.assertEqual(state["outputs"]["review"]["fresh_dependency_witnesses"],1)
        self.assertEqual(self.calls,[self.name])
        self.assertEqual(self.run_mode("current"),state)
        self.assertEqual(self.calls,[self.name])

    def test_historical_miss_defers(self):
        with closing(sqlite3.connect(self.memory)) as db,db:
            db.execute("DELETE FROM evidence_memory")
        state=self.run_mode("historical")
        self.assertEqual(state["outputs"]["investigate"]["status"],"historical_memory_miss")
        self.assertEqual(self.calls,[])

    def test_corrupt_memory_blocks_execution(self):
        with closing(sqlite3.connect(self.memory)) as db,db:
            db.execute("UPDATE evidence_memory SET body=?",(b"{}",))
        state=self.run_mode("historical")
        self.assertEqual(state["status"],"failed")
        self.assertEqual(self.calls,[])

    def test_scope_cannot_change(self):
        self.run_mode("historical")
        with self.assertRaises(ValueError):
            self.run_mode("current")
        self.assertEqual(self.calls,[])

    def test_reject_stale_current_scope(self):
        c=self.contract("current")
        c["scope"]=self.scope
        with self.assertRaises(ValueError):
            advance_dispatch(self.db,self.memory,c,self.view,self.mapping,self.source,self.tool)

    def test_bad_fresh_citation_fails_closed(self):
        self.links[0]["citation_ids"]=["0"*64]
        state=self.run_mode("current")
        self.assertEqual(state["status"],"failed")
        self.assertEqual(self.calls,[self.name])
        self.assertEqual(self.run_mode("current"),state)
        self.assertEqual(self.calls,[self.name])

    def test_reject_database_alias(self):
        with self.assertRaises(ValueError):
            advance_dispatch(self.memory,self.memory,self.contract("historical"),self.view,self.mapping,self.source,self.tool)
