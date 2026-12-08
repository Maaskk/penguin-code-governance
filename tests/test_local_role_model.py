import unittest
from unittest.mock import patch
from app.local_role_model import choose,request_body,model_identity,validate_decision
from app.task_delegation import TOOLS

MODEL="qwen2.5:0.5b"
SHA="a"*64
class LocalRoleModelTest(unittest.TestCase):
    def view(self):
        return {"schema":"appsec.delegation-view.v1","goal":"coverage_gap","budget":1,
                "candidates":[{"id":"t1","case":"c1","tool":TOOLS[0],"scanner":"neither",
                               "collection_origin":"identifier_origin"}]}
    def test_separate_prompts_and_redaction(self):
        a=request_body("A2",self.view(),MODEL,SHA)
        b=request_body("A4",{"schema":"appsec.feedback-view.v1","first_tool":TOOLS[0],"fact":"dependency_observed",
                             "budget":1,"allowed":[{"id":"t2","tool":TOOLS[1]}]},MODEL,SHA)
        self.assertNotEqual(a["prompt"],b["prompt"])
        self.assertEqual(b["format"]["properties"]["action"]["enum"],["t2","stop"])
        self.assertNotIn("BenchmarkTest",str(a))
    def test_actual_adapter_with_mocked_loopback(self):
        reply={"model":MODEL,"done":True,"done_reason":"stop","response":"{\"action\":\"t1\"}",
               "prompt_eval_count":160,"eval_count":8}
        with patch("app.local_role_model.read_http",side_effect=[{"models":[{"name":MODEL,"digest":SHA}]},reply]) as req:
            result=choose("A2",self.view(),MODEL,SHA)
        self.assertEqual(validate_decision("A2",self.view(),model_identity(MODEL,SHA),result),"t1")
        self.assertEqual([c.args[:2] for c in req.call_args_list],[("GET","/api/tags"),("POST","/api/generate")])
    def test_model_mismatch_no_generation(self):
        with patch("app.local_role_model.read_http",return_value={"models":[{"name":MODEL,"digest":"b"*64}]}) as req:
            with self.assertRaises(ValueError):
                choose("A2",self.view(),MODEL,SHA)
        self.assertEqual(req.call_count,1)
    def test_reject_cloud_and_private_field(self):
        with self.assertRaises(ValueError):
            model_identity("model:cloud",SHA)
        v=self.view()
        v["candidates"][0]["path"]="private.java"
        with self.assertRaises(ValueError):
            request_body("A2",v,MODEL,SHA)
    def test_invalid_action_and_usage(self):
        for action,count in (("shell",8),("t1",51)):
            reply={"model":MODEL,"done":True,"response":'{"action":"'+action+'"}',
                   "prompt_eval_count":100,"eval_count":count}
            with patch("app.local_role_model.read_http",side_effect=[{"models":[{"name":MODEL,"digest":SHA}]},reply]):
                with self.assertRaises(ValueError):
                    choose("A2",self.view(),MODEL,SHA)

    def test_compact_menu_preserves_abstention_and_all_choices(self):
        v=self.view()
        v["candidates"].append({"id":"t2","case":"c1","tool":TOOLS[1],"scanner":"neither",
                                "collection_origin":"identifier_origin"})
        a=request_body("A2",v,MODEL,SHA)
        self.assertIn("t1 c1 trace neither identifier_origin",a["prompt"])
        self.assertIn("t2 c1 shape neither identifier_origin",a["prompt"])
        self.assertEqual(a["format"]["properties"]["action"]["enum"],["t1","t2","stop"])
        self.assertEqual(a["options"]["seed"],42)
