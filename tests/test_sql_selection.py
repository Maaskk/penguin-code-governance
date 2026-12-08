import json
from pathlib import Path
import tempfile
import unittest
from copy import deepcopy

from app.sql_selection import candidate_view,validate_view,choose_local,digest,advance_selection
from app.sql_selection_provider import request_body
from app.hosted_budget import GROQ_MODEL
from app.claim_provider import ProviderUnavailable
from app.sqli_benchmark import PIN
from app.sqli_audit import ARTIFACT_SHA256


class SqlSelectionTest(unittest.TestCase):
    def setUp(self):
        self.names=[f"BenchmarkTest{i:05d}.java" for i in range(100)]
        a,b,c,d=self.names[:4]
        self.report={"schema":"appsec.sql-role-result.v1","commit":PIN,
                     "artifact_sha256":ARTIFACT_SHA256,"model_attempts":0,
                     "state":{"status":"review_ready","outputs":{
                         "A1":{"role":"A1","commit":PIN,"files":self.names,
                               "observations":[{"file":b,"rule":"sqli-sink-control"},
                                               {"file":c,"rule":"sqli-sink-control"},
                                               {"file":c,"rule":"sqli-request-taint"}]},
                         "A2":{"role":"A2","commit":PIN,"calls":[{"file":n,"kind":"jdbc_call"} for n in (a,b,c,d)]},
                         "A3":{"role":"A3","commit":PIN,"collection_reads":[
                             {"file":a,"kind":"identifier_origin"},{"file":b,"kind":"literal_origin"},
                             {"file":c,"kind":"identifier_origin"},{"file":d,"kind":"unresolved"}],
                               "links":[{"secret":"DO NOT READ"}]}}}}
        self.view,self.mapping=candidate_view(self.report,self.names)
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"state.sqlite"
        self.calls=[]

    def contract(self,mode):
        return {"schema":"appsec.sql-selection.v1","commit":PIN,"mode":mode,
                "view_sha256":digest(self.view),"mapping_sha256":digest(self.mapping)}

    def tool(self,name):
        self.calls.append(name)
        return [{"file":name,"status":"local_may_dependency","origin":"identifier_origin",
                 "review_required":True,"citation_ids":["a"*64]}]

    def test_view_redaction_and_no_outcome_leakage(self):
        self.assertEqual(len(self.view["candidates"]),4)
        self.assertNotIn("BenchmarkTest",str(self.view))
        self.assertNotIn("DO NOT READ",str(self.view))
        self.report["state"]["outputs"]["A3"]["links"]=None
        self.assertEqual(candidate_view(self.report,self.names),(self.view,self.mapping))
        self.assertEqual(choose_local(self.view),"c1")

    def test_request_budget_and_invalid_view(self):
        body=request_body(self.view,GROQ_MODEL)
        self.assertLessEqual(len(json.dumps(body,sort_keys=True,separators=(",",":")).encode()),2048)
        self.assertEqual(body["max_completion_tokens"],50)
        v=deepcopy(self.view)
        v["candidates"][0]["source"]="private"
        with self.assertRaises(ValueError):
            validate_view(v)

    def run_mode(self,mode,chooser=None):
        for _ in range(3):
            result=advance_selection(self.db,self.contract(mode),self.view,self.mapping,
                                     self.tool,hosted_choose=chooser)
        return result

    def test_actual_dispatch_and_resume(self):
        result=self.run_mode("local_policy")
        self.assertEqual(result["status"],"review_ready")
        self.assertEqual(self.calls,[self.mapping["c1"]])
        self.assertEqual(result["outputs"]["review"]["new_local_dependency_witnesses"],1)
        self.assertEqual(self.run_mode("local_policy"),result)
        self.assertEqual(len(self.calls),1)

    def test_hosted_fixture_routes_selected_case(self):
        invoked=[]
        def choose(v):
            invoked.append(v)
            return "c2"
        result=self.run_mode("hosted",choose)
        self.assertEqual(len(invoked),1)
        self.assertEqual(self.calls,[self.mapping["c2"]])
        self.assertEqual(result["outputs"]["decision"]["accepted_responses"],1)

    def test_provider_failure_no_fallback(self):
        def choose(v):
            raise ProviderUnavailable("provider_http_429")
        result=self.run_mode("hosted",choose)
        self.assertEqual(result["outputs"]["decision"]["reason"],"provider_http_429")
        self.assertEqual(result["outputs"]["investigate"]["tool_executions"],0)
        self.assertEqual(self.calls,[])

    def test_invalid_action_no_execution(self):
        result=self.run_mode("hosted",lambda v:"arbitrary/path")
        self.assertEqual(result["outputs"]["decision"]["status"],"invalid_decision")
        self.assertEqual(self.calls,[])

    def test_abstention_preserved(self):
        result=self.run_mode("hosted",lambda v:"stop")
        self.assertEqual(result["outputs"]["decision"]["status"],"accepted")
        self.assertEqual(result["outputs"]["investigate"]["status"],"not_executed")
        self.assertEqual(self.calls,[])
