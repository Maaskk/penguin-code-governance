import tempfile
import unittest
from pathlib import Path
import subprocess

from app.source_evidence import GitEvidence
from app.sql_role_control import SOURCE
from app.sql_selection import digest
from app.task_delegation import TOOLS,decision_view
from app.adaptive_delegation import advance_adaptive,STAGES


class AdaptiveDelegationTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.db=self.root/"state.sqlite"
        name="BenchmarkTest00001.java"
        path=SOURCE+name
        f=self.root/path
        f.parent.mkdir(parents=True)
        f.write_text("class A {\n void f() {\n  read();\n  db.execute(q);\n }\n}\n")
        def git(*args):
            return subprocess.check_output(["git","-C",str(self.root),*args]).decode().strip()
        git("init","-q")
        git("config","user.name","Test")
        git("config","user.email","test@example.invalid")
        git("add",".")
        git("commit","-qm","fixture")
        self.source=GitEvidence(self.root,git("rev-parse","HEAD"))
        read=self.source.lookup(path,3,3)
        sink=self.source.lookup(path,4,4)
        call={"id":"sql-call-0","file":name,"line":4,"kind":"jdbc_call","detail":"execute",
              "citation_id":sink["id"],"candidate_alert_ids":[]}
        self.tasks=[{"id":f"t{i+1}","case":"c1","tool":tool,"scanner":"neither",
                     "collection_origin":"identifier_origin","file":name,"source_sha256":sink["sha256"],
                     "calls":[call]} for i,tool in enumerate(TOOLS)]
        self.links=[{"file":name,"read_line":3,"sink_line":4,"call_id":"sql-call-0",
                    "origin":"identifier_origin","status":"local_may_dependency","candidate_alert_ids":[],
                    "citation_ids":sorted([read["id"],sink["id"]]),"review_required":True}]
        self.shape={"status":"syntactic_observation","observation":"identifier","argument_range":[4,4],
                    "citation_ids":[sink["id"]],"review_required":True}
        self.calls=[]
    def flow(self,t):
        self.calls.append(t["tool"])
        return self.links
    def argument(self,t):
        self.calls.append(t["tool"])
        return self.shape
    def run_loop(self,goal="coverage_gap",chooser=None):
        c={"schema":"appsec.adaptive-delegation.v1","commit":self.source.commit,"goal":goal,
           "mode":"scripted_fixture" if chooser is not None else "local_policy",
           "catalog_sha256":digest(self.tasks),"view_sha256":digest(decision_view(self.tasks,goal))}
        for _ in STAGES:
            state=advance_adaptive(self.db,c,self.tasks,self.source,
                {TOOLS[0]:self.flow,TOOLS[1]:self.argument},feedback_choose=chooser)
            if state["status"]!="paused":
                break
        return state
    def test_dependency_drives_followup_and_resume(self):
        state=self.run_loop()
        self.assertEqual(state["status"],"review_ready")
        self.assertEqual(self.calls,list(TOOLS))
        self.assertEqual(state["outputs"]["A4_feedback"]["view"]["fact"],"dependency_observed")
        self.assertEqual(state["outputs"]["A4_final"]["tool_executions"],2)
        self.assertEqual(self.run_loop(),state)
        self.assertEqual(self.calls,list(TOOLS))
    def test_no_witness_stops(self):
        self.links=[]
        state=self.run_loop()
        self.assertEqual(state["outputs"]["A4_feedback"]["action"],"stop")
        self.assertEqual(self.calls,[TOOLS[0]])
    def test_shape_drives_dependency(self):
        state=self.run_loop("argument_shape")
        self.assertEqual(state["status"],"review_ready")
        self.assertEqual(self.calls,[TOOLS[1],TOOLS[0]])
    def test_literal_stops(self):
        self.shape["observation"]="string_literal_question_mark"
        state=self.run_loop("argument_shape")
        self.assertEqual(state["outputs"]["A4_feedback"]["action"],"stop")
        self.assertEqual(self.calls,[TOOLS[1]])
    def test_bad_feedback_cannot_repeat_tool(self):
        state=self.run_loop(chooser=lambda v:"t1")
        self.assertEqual(state["status"],"failed")
        self.assertEqual(self.calls,[TOOLS[0]])
    def test_feedback_redacted(self):
        seen=[]
        def chooser(v):
            seen.append(v)
            return "stop"
        state=self.run_loop(chooser=chooser)
        self.assertEqual(state["status"],"review_ready")
        self.assertNotIn("BenchmarkTest",str(seen))
        self.assertEqual(self.calls,[TOOLS[0]])

    def model_loop(self,chooser):
        from app.local_role_model import model_identity
        c={"schema":"appsec.adaptive-delegation.v1","commit":self.source.commit,"goal":"coverage_gap",
           "mode":"local_model","local_model":model_identity("qwen2.5:0.5b","a"*64),
           "catalog_sha256":digest(self.tasks),"view_sha256":digest(decision_view(self.tasks,"coverage_gap"))}
        for _ in STAGES:
            state=advance_adaptive(self.db,c,self.tasks,self.source,
                {TOOLS[0]:self.flow,TOOLS[1]:self.argument},model_choose=chooser)
            if state["status"]!="paused":
                break
        return state

    def model_record(self,role,view,action):
        from app.local_role_model import request_body
        model,checksum="qwen2.5:0.5b","a"*64
        return {"action":action,"model":model,"model_digest":checksum,
                "request_sha256":digest(request_body(role,view,model,checksum)),
                "prompt_tokens":100,"completion_tokens":8}

    def test_two_separate_model_decisions_and_resume(self):
        seen=[]
        def chooser(role,view):
            seen.append((role,view))
            return self.model_record(role,view,"t1" if role=="A2" else "t2")
        state=self.model_loop(chooser)
        self.assertEqual(state["status"],"review_ready")
        self.assertEqual([r for r,v in seen],["A2","A4"])
        self.assertEqual(seen[1][1]["fact"],"dependency_observed")
        self.assertEqual(self.calls,list(TOOLS))
        self.assertEqual(state["outputs"]["A4_final"]["model_invocations"],2)
        self.assertEqual(state["outputs"]["A4_final"]["local_model_tokens"],216)
        self.assertEqual(self.model_loop(chooser),state)
        self.assertEqual(len(seen),2)

    def test_model_abstention_no_second_decision(self):
        seen=[]
        def chooser(role,view):
            seen.append(role)
            return self.model_record(role,view,"stop")
        state=self.model_loop(chooser)
        self.assertEqual(state["status"],"review_ready")
        self.assertEqual(seen,["A2"])
        self.assertEqual(self.calls,[])
        self.assertEqual(state["outputs"]["A4_final"]["model_invocations"],1)

    def test_model_error_fails_without_fallback(self):
        seen=[]
        def chooser(role,view):
            seen.append(role)
            raise TimeoutError()
        state=self.model_loop(chooser)
        self.assertEqual(state["status"],"failed")
        self.assertEqual(self.model_loop(chooser),state)
        self.assertEqual(seen,["A2"])
        self.assertEqual(self.calls,[])
