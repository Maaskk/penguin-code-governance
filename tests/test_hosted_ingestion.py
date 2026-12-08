"""Offline API acceptance and redaction checks for the hosted receipt boundary."""
import hashlib
import os
from copy import deepcopy
import unittest
from unittest.mock import patch

import test_workspace_api
from hosted_receipt_schema import canonical, verify_hosted


def fixture():
    p = dict(schema="appsec.hosted-claim.v1", repository="team/repo", commit="a"*40,
             run_id="hosted-0", role="A3", mode="hosted", provider="groq", model="qwen/qwen3.8-27b",
             review_required=True, status="needs_review", selected_action="stop", decision_steps=1,
             model_attempts=1, model_responses=1, tool_executions=0, claims={},
             events=[dict(event="decision_reserved",step=1),dict(event="review_requested")],
             subject=dict(source="src/A.java",sink_line=7,citation_ids=["b"*64]),
             input_sha256="c"*64,request_sha256="d"*64,runtime_sha256="e"*64,policy_id="local-v1",
             usage=dict(scope="dedicated_one_request_experiment",prompt_tokens=95,completion_tokens=12,total_tokens=107))
    return signed(p)


def signed(p):
    return {"payload": p, "sha256": hashlib.sha256(canonical(p)).hexdigest()}


class HostedAPI(unittest.TestCase):
    setUp = test_workspace_api.WorkspaceAPI.setUp
    post = test_workspace_api.WorkspaceAPI.post

    def test_immutable_replay_and_scope(self):
        path = self.base+"/hosted-claims"
        body = fixture()
        self.assertEqual(self.post(path,body).status_code,403)
        with patch.dict(os.environ,REVIEW_ENGINE_PUBLISHERS="writer"):
            result = self.post(path,body)
            self.assertEqual(result.status_code,200)
            self.assertEqual(self.post(path,body).json(),result.json())
            self.assertEqual(self.post(path,body,"reader").status_code,403)
        records = self.api.get(path,auth=("reader",self.password)).json()
        self.assertEqual(len(records),1)
        self.assertEqual(records[0]["receipt"],body)
        self.assertEqual(self.api.get(path,auth=("other",self.password)).status_code,404)
        self.assertEqual(self.api.get(path).status_code,401)
        self.assertEqual(self.api.get(self.base+"/executions",auth=("writer",self.password)).json(),[])
        self.assertEqual(self.api.get(self.base,auth=("writer",self.password)).json()["investigations"][0]["history"],[])

    def test_wrong_scope_and_digest(self):
        path = self.base+"/hosted-claims"
        with patch.dict(os.environ,REVIEW_ENGINE_PUBLISHERS="writer,other"):
            for key,value in (("repository","other/repo"),("commit","b"*40)):
                p=fixture()["payload"];p[key]=value
                self.assertEqual(self.post(path,signed(p)).status_code,422)
            self.assertEqual(self.post(path,fixture(),"other").status_code,404)
            body=fixture();body["sha256"]="f"*64
            self.assertEqual(self.post(path,body).status_code,422)

    def test_reject_extra_authority_and_inconsistent_usage(self):
        path = self.base+"/hosted-claims"
        with patch.dict(os.environ,REVIEW_ENGINE_PUBLISHERS="writer"):
            for key,value in (("release_approved",True),("tool_executions",1),("model_responses",True),
                              ("review_required",False),("status","claims_supported")):
                p=fixture()["payload"];p[key]=value
                self.assertEqual(self.post(path,signed(p)).status_code,422)
            p=fixture()["payload"];p["usage"]["total_tokens"]=0
            self.assertEqual(self.post(path,signed(p)).status_code,422)
            p=fixture()["payload"];p["subject"]["secret"]="not allowed"
            self.assertEqual(self.post(path,signed(p)).status_code,422)

    def test_tool_result_requires_citation(self):
        p=fixture()["payload"]
        p.update(status="paused",selected_action="verify_flow",tool_executions=1,
                 claims={"verify_flow":{"status":"supported","citation_ids":["b"*64]}})
        p["events"]=[dict(event="decision_reserved",step=1),dict(event="tool_selected",tool="verify_flow"),
                     dict(event="tool_result",tool="verify_flow",status="supported")]
        self.assertEqual(verify_hosted(signed(p)),p)
        altered=deepcopy(p);altered["claims"]["verify_flow"]["citation_ids"]=["f"*64]
        with self.assertRaises(ValueError):
            verify_hosted(signed(altered))
