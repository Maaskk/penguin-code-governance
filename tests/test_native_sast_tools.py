import json
import tempfile
import unittest
from pathlib import Path
from app import provider_gateway as gateway
from app.native_sast_tools import registry,schemas,validate_call,parse_response,request_for,run
from benchmark.native_sast_acceptance import scripted

def source():
    return {"status":"syntactic_observation","observations":["weak_digest_named_call"],"citations":[{"id":"local"}]}

def call(name="inspect_digest_source",args='{"case":"c1"}'):
    return {"id":"call_1","type":"function","function":{"name":name,"arguments":args}}

class NativeSastTest(unittest.TestCase):
    def test_introspection(self):
        items=schemas(registry(source))
        self.assertEqual(len(items),2)
        self.assertEqual(items[0]["function"]["parameters"]["properties"]["case"]["enum"],["c1"])
    def test_unknown_tool(self):
        with self.assertRaises(ValueError):
            validate_call(call("shell"),set(),set())
    def test_arguments_scope(self):
        for args in ('{"case":"c2"}','{"case":"c1","path":"secret"}','{"case":"c2","case":"c1"}'):
            with self.assertRaises(ValueError):
                validate_call(call(args=args),set(),set())
    def test_repeat_rejected(self):
        with self.assertRaises(ValueError):
            validate_call(call(),{"inspect_digest_source"},set())
    def test_native_response(self):
        cfg=gateway.config("Groq")
        data={"model":cfg["model"],"choices":[{"finish_reason":"tool_calls","message":{"tool_calls":[call()]}}],
              "usage":{"prompt_tokens":100,"completion_tokens":10,"total_tokens":110}}
        self.assertEqual(parse_response(cfg,data,set(),set(),1,True)["call"],call())
        with self.assertRaises(ValueError):
            parse_response(cfg,data,set(),set(),3,False)
    def test_request_native_not_json_menu(self):
        cfg=gateway.config("Groq")
        body=json.loads(request_for(cfg,registry(source),[],1,True))
        self.assertEqual(body["tool_choice"],"required")
        self.assertIn("tools",body)
        self.assertNotIn("response_format",body)
    def test_replay_and_history(self):
        seen=[]
        def choose(cfg,raw,*args):
            seen.append(json.loads(raw))
            return scripted(cfg,raw,*args)
        with tempfile.TemporaryDirectory() as tmp:
            db=Path(tmp)/"job.sqlite"
            out=run(db,"a"*64,source,chooser=choose,mode="scripted_fixture")
            self.assertEqual(out["status"],"review_ready")
            self.assertEqual(out["outputs"]["A4_verify"]["tool_executions"],2)
            self.assertEqual(len(seen),3)
            self.assertEqual(seen[1]["messages"][-1]["tool_call_id"],"fixture1")
            self.assertEqual(seen[2]["tool_choice"],"none")
            self.assertEqual(run(db,"a"*64,source,chooser=lambda *_:self.fail("replayed model"),mode="scripted_fixture"),out)
    def test_abstention_no_dispatch(self):
        def stop(*args):
            return {"status":"accepted","attempted":False,"request_sha256":None,"kind":"stop","call":None}
        with tempfile.TemporaryDirectory() as tmp:
            out=run(Path(tmp)/"job.sqlite","a"*64,source,chooser=stop,mode="scripted_fixture")
            self.assertEqual(out["status"],"review_ready")
            self.assertEqual(out["outputs"]["A4_verify"]["tool_executions"],0)
