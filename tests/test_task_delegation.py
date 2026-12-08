import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest
from copy import deepcopy

from app.source_evidence import GitEvidence
from app.sql_role_control import SOURCE
from app.sql_argument_shape import inspect_argument
from app.sql_selection import digest
from app.task_delegation import decision_view,advance_delegation,ROLES,TOOLS


class TaskDelegationTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.db=self.root/"task.sqlite"
        self.name="BenchmarkTest00001.java"
        self.path=SOURCE+self.name
        target=self.root/self.path
        target.parent.mkdir(parents=True)
        target.write_text('class A {\n void f() {\n  String q = read();\n  db.execute("select " + q);\n  db.prepareStatement("select ?");\n  db.execute(q); db.execute(q);\n }\n}\n')
        self.git("init","-q")
        self.git("config","user.name","Test")
        self.git("config","user.email","test@example.invalid")
        self.git("add",".")
        self.git("commit","-qm","fixture")
        self.source=GitEvidence(self.root,self.git("rev-parse","HEAD").decode().strip())
        self.anchor=self.source.lookup(self.path,4,4)
        self.hash=self.anchor["sha256"]
        self.call=self.make_call(4,"execute")
        self.tasks=[{"id":f"t{i+1}","case":"c1","tool":tool,"scanner":"neither",
                     "collection_origin":"identifier_origin","file":self.name,"source_sha256":self.hash,
                     "calls":[self.call]} for i,tool in enumerate(TOOLS)]
        self.links=[{"file":self.name,"read_line":3,"sink_line":4,"call_id":"sql-call-0",
                     "origin":"identifier_origin","status":"local_may_dependency",
                     "candidate_alert_ids":[],"citation_ids":sorted([self.anchor["id"],
                        self.source.lookup(self.path,3,3)["id"]]),"review_required":True}]
        self.calls=[]

    def git(self,*args):
        return subprocess.check_output(["git","-C",str(self.root),*args])

    def make_call(self,line,method):
        return {"id":"sql-call-0","file":self.name,"line":line,"kind":"jdbc_call","detail":method,
                "citation_id":self.source.lookup(self.path,line,line)["id"],"candidate_alert_ids":[]}

    def contract(self,goal,fixture=False):
        return {"schema":"appsec.task-delegation.v1","commit":self.source.commit,"goal":goal,
                "mode":"scripted_fixture" if fixture else "local_policy","catalog_sha256":digest(self.tasks),
                "view_sha256":digest(decision_view(self.tasks,goal))}

    def dependency(self,t):
        self.calls.append(t["tool"])
        return deepcopy(self.links)

    def argument(self,t):
        self.calls.append(t["tool"])
        return inspect_argument(self.source,t["calls"][0],t["source_sha256"])

    def run_goal(self,goal,chooser=None,workers=None):
        contract=self.contract(goal,chooser is not None)
        for _ in ROLES:
            result=advance_delegation(self.db,contract,self.tasks,self.source,
                workers or {TOOLS[0]:self.dependency,TOOLS[1]:self.argument},fixture_choose=chooser)
            if result["status"]!="paused":
                break
        return result

    def test_real_argument_probe(self):
        for line,method,expected in ((4,"execute","plus_expression"),
                                      (5,"prepareStatement","string_literal_question_mark"),
                                      (6,"execute","unknown")):
            with self.subTest(line=line):
                result=inspect_argument(self.source,self.make_call(line,method),self.hash)
                self.assertEqual(result["observation"],expected)
                self.assertTrue(result["review_required"])

    def test_dependency_delegation_resume(self):
        state=self.run_goal("coverage_gap")
        self.assertEqual(state["status"],"review_ready")
        self.assertEqual(state["outputs"]["A3"]["result"]["result"]["links"],self.links)
        self.assertEqual(state["outputs"]["A4"]["status"],"insufficient_evidence")
        self.assertEqual(self.run_goal("coverage_gap"),state)
        self.assertEqual(self.calls,[TOOLS[0]])

    def test_argument_delegation(self):
        state=self.run_goal("argument_shape")
        self.assertEqual(state["status"],"review_ready")
        self.assertEqual(state["outputs"]["A3"]["result"]["result"]["observation"],"plus_expression")
        self.assertEqual(self.calls,[TOOLS[1]])
        self.assertEqual(state["outputs"]["A4"]["result_sha256"],state["outputs"]["A3"]["result_sha256"])

    def test_view_redacted_and_alternate_fixture(self):
        view=decision_view(self.tasks,"coverage_gap")
        self.assertNotIn(self.name,str(view))
        self.assertNotIn(self.anchor["id"],str(view))
        state=self.run_goal("coverage_gap",lambda v:"t2")
        self.assertEqual(state["status"],"review_ready")
        self.assertEqual(state["outputs"]["A2"]["origin"],"scripted_fixture")
        self.assertEqual(self.calls,[TOOLS[1]])

    def test_abstention(self):
        state=self.run_goal("coverage_gap",lambda v:"stop")
        self.assertEqual(state["status"],"review_ready")
        self.assertEqual(state["outputs"]["A3"]["tool_executions"],0)
        self.assertEqual(self.calls,[])

    def test_invalid_task_blocks(self):
        state=self.run_goal("coverage_gap",lambda v:"arbitrary")
        self.assertEqual(state["status"],"failed")
        self.assertEqual(self.calls,[])

    def test_forged_probe_result_rejected(self):
        bad={"status":"syntactic_observation","observation":"identifier","argument_range":[4,4],
             "citation_ids":["0"*64],"review_required":True}
        state=self.run_goal("argument_shape",workers={TOOLS[0]:self.dependency,TOOLS[1]:lambda t:bad})
        self.assertEqual(state["status"],"failed")

    def test_goal_cannot_change_on_resume(self):
        self.run_goal("coverage_gap")
        with self.assertRaises(ValueError):
            self.run_goal("argument_shape")

    def test_immutable_source_and_wrong_anchor(self):
        (self.root/self.path).write_text("class Changed {}\n")
        self.assertEqual(inspect_argument(self.source,self.call,self.hash)["observation"],"plus_expression")
        bad=dict(self.call,citation_id="0"*64)
        with self.assertRaises(ValueError):
            inspect_argument(self.source,bad,self.hash)

    def test_hosted_adapter_selects_second_tool(self):
        c=self.contract("evidence_gap")
        c["mode"]="hosted"
        seen=[]
        def chooser(view):
            seen.append(view)
            return "t2"
        for _ in ROLES:
            state=advance_delegation(self.db,c,self.tasks,self.source,
                {TOOLS[0]:self.dependency,TOOLS[1]:self.argument},hosted_choose=chooser)
        self.assertEqual(state["status"],"review_ready")
        self.assertEqual(state["outputs"]["A2"]["decision"]["accepted_responses"],1)
        self.assertEqual(self.calls,[TOOLS[1]])
        self.assertEqual(len(seen),1)

    def test_hosted_failure_does_not_fallback(self):
        from app.claim_provider import ProviderUnavailable
        c=self.contract("evidence_gap")
        c["mode"]="hosted"
        def chooser(view):
            raise ProviderUnavailable("provider_http_429")
        for _ in ROLES:
            state=advance_delegation(self.db,c,self.tasks,self.source,
                {TOOLS[0]:self.dependency,TOOLS[1]:self.argument},hosted_choose=chooser)
        self.assertEqual(state["status"],"review_ready")
        self.assertEqual(state["outputs"]["A2"]["decision"]["status"],"provider_unavailable")
        self.assertEqual(state["outputs"]["A3"]["tool_executions"],0)
        self.assertEqual(self.calls,[])
