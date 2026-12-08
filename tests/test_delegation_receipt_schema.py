import copy
import hashlib
import unittest

from app.delegation_receipt_schema import canonical,verify_delegation,REPO,PIN,MODEL,SOURCE,TOOLS,LIMITATIONS


def seal(p):
    return {"payload":p,"sha256":hashlib.sha256(canonical(p)).hexdigest()}


def fixture(tool=TOOLS[0]):
    p={"schema":"appsec.delegation-receipt.v1","repository":REPO,"commit":PIN,
       "mode":"local_policy","model":None,"goal":"coverage_gap","action":"t1",
       "tool":tool,"subject":{"path":SOURCE+"BenchmarkTest00769.java","source_sha256":"a"*64,"call_lines":[42]},
       "task_sha256":"b"*64,"result_sha256":"c"*64,"baseline_sha256":"d"*64,
       "view_sha256":"e"*64,"runtime_sha256":"f"*64,"tool_executions":1,
       "usage":{"requests":0,"prompt_tokens":0,"completion_tokens":0,"total_tokens":0,"request_sha256":None},
       "review_required":True,"status":"insufficient_evidence","limitations":list(LIMITATIONS)}
    if tool==TOOLS[0]:
        p.update(result={"kind":"dependency_witnesses","dependency_witnesses":1,"citation_ids":["1"*64]},
                 question="assess_dependency_origin_and_sql_semantics")
    else:
        p.update(result={"kind":"sql_first_argument_shape","status":"syntactic_observation","observation":"identifier",
                         "argument_range":[42,42],"citation_ids":["1"*64]},
                 question="assess_query_construction_and_actual_parameter_binding")
    return p


class DelegationConsumerTest(unittest.TestCase):
    def verify(self,p):
        return verify_delegation(seal(p),repository=REPO,commit=PIN)
    def test_both_tools(self):
        for tool in TOOLS:
            self.assertEqual(self.verify(fixture(tool))["tool"],tool)
    def test_hosted_stop(self):
        p=fixture()
        p.update(mode="hosted",model=MODEL,action="stop",tool=None,subject=None,result=None,
                 task_sha256=None,result_sha256=None,tool_executions=0,question="obtain_investigation_evidence",
                 usage={"requests":1,"prompt_tokens":200,"completion_tokens":10,"total_tokens":210,"request_sha256":"9"*64})
        self.assertEqual(self.verify(p)["action"],"stop")
    def test_scope_and_digest(self):
        p=fixture()
        with self.assertRaises(ValueError):
            verify_delegation(seal(p),repository="other/repo",commit=PIN)
        e=seal(p)
        e["sha256"]="0"*64
        with self.assertRaises(ValueError):
            verify_delegation(e,repository=REPO,commit=PIN)
    def test_reject_resealed_invalid_claims(self):
        for key,value in (("review_required",False),("status","confirmed"),("tool_executions",True),
                          ("tool","shell"),("action","t9"),("extra","secret")):
            p=fixture()
            p[key]=value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.verify(p)
    def test_bad_usage(self):
        p=fixture()
        p["usage"]["requests"]=True
        with self.assertRaises(ValueError):
            self.verify(p)
    def test_bad_path(self):
        p=fixture()
        p["subject"]["path"]="../private.java"
        with self.assertRaises(ValueError):
            self.verify(p)
    def test_forged_argument_state(self):
        p=fixture(TOOLS[1])
        p["result"]["argument_range"]=[1,2]
        with self.assertRaises(ValueError):
            self.verify(p)
    def test_missing_witness_citations(self):
        p=fixture()
        p["result"]["citation_ids"]=[]
        with self.assertRaises(ValueError):
            self.verify(p)
