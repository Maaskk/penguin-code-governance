"""Isolated API regression tests; no live server, provider or scanner."""
import json
import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

import test_workspace_api
import store
from accounts import provision
from test_delegation_receipt_schema import fixture,seal,REPO,PIN,TOOLS


class DelegationAPI(unittest.TestCase):
    post=test_workspace_api.WorkspaceAPI.post

    def setUp(self):
        test_workspace_api.WorkspaceAPI.setUp(self)
        self.other_run=self.run_id
        provision("writer","reviewer",self.password,[REPO])
        provision("outsider","reviewer",self.password,["other/repo"])
        self.run_id=store.publish(dict(title="Isolated delegation fixture",repo=REPO,commit=PIN,
            tools={"scanner":"incomplete"},findings=[dict(tool="scanner",file=fixture()["subject"]["path"],
            line=42,rule="fixture",message="Synthetic observation for API testing",severity="warning",state="New")]))
        self.base="/api/workspace/"+self.run_id
        self.path=self.base+"/delegations"
        self.auth=("reader",self.password)
        self.case=store.read(self.run_id)["reviews"][0]["id"]
        self.writer=("writer",self.password)

    def test_authorization_and_scope(self):
        body=seal(fixture())
        self.assertEqual(self.api.get(self.path).status_code,401)
        self.assertEqual(self.post(self.path,body).status_code,403)
        with patch.dict(os.environ,REVIEW_ENGINE_PUBLISHERS="writer,reader,outsider"):
            self.assertEqual(self.post(self.path,body,"reader").status_code,403)
            self.assertEqual(self.post(self.path,body,"outsider").status_code,404)
            self.assertEqual(self.api.get(self.path,auth=("outsider",self.password)).status_code,404)
            self.assertEqual(self.post(self.path,body).status_code,200)
        self.assertEqual(len(self.api.get(self.path,auth=self.auth).json()),1)
        self.assertEqual(self.api.get("/api/workspace/"+self.other_run+"/delegations",auth=self.auth).json(),[])

    def test_concurrent_replay_preserves_original_publisher(self):
        body=seal(fixture())
        provision("publisher2","reviewer",self.password,[REPO])
        with patch.dict(os.environ,REVIEW_ENGINE_PUBLISHERS="writer,publisher2"):
            with ThreadPoolExecutor(2) as pool:
                answers=list(pool.map(lambda _:self.post(self.path,body),range(2)))
            self.assertEqual([r.status_code for r in answers],[200,200])
            self.assertEqual(answers[0].json(),answers[1].json())
            self.assertEqual(self.post(self.path,body,"publisher2").status_code,200)
        rows=self.api.get(self.path,auth=self.auth).json()
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]["publisher"],"writer")
        self.assertEqual(rows[0]["receipt"],body)

    def test_different_revision_and_repository_rejected(self):
        body=seal(fixture())
        wrong=store.publish(dict(title="Other revision",repo=REPO,commit="a"*40,tools={},findings=[]))
        provision("writer","reviewer",self.password,[REPO,"team/repo"])
        with patch.dict(os.environ,REVIEW_ENGINE_PUBLISHERS="writer"):
            for run in (wrong,self.other_run):
                self.assertEqual(self.post("/api/workspace/"+run+"/delegations",body).status_code,422)
        self.assertEqual(self.api.get(self.path,auth=self.auth).json(),[])

    def test_review_unchanged_and_receipts_separate(self):
        decision=f"/api/runs/{self.run_id}/findings/{self.case}/decision"
        self.assertEqual(self.post(decision,self.payload).status_code,200)
        before=self.api.get(self.base,auth=self.auth).json()
        with patch.dict(os.environ,REVIEW_ENGINE_PUBLISHERS="writer"):
            for tool in TOOLS:
                self.assertEqual(self.post(self.path,seal(fixture(tool))).status_code,200)
        after=self.api.get(self.base,auth=self.auth).json()
        self.assertEqual(after,before)
        self.assertEqual(self.api.get(self.base+"/executions",auth=self.auth).json(),[])
        self.assertEqual(self.api.get(self.base+"/hosted-claims",auth=self.auth).json(),[])
        self.assertEqual(len(self.api.get(self.path,auth=self.auth).json()),2)
        first=self.api.get(self.path+"?limit=1&offset=0",auth=self.auth).json()
        second=self.api.get(self.path+"?limit=1&offset=1",auth=self.auth).json()
        self.assertNotEqual(first[0]["digest"],second[0]["digest"])

    def test_invalid_payloads_and_body_limit(self):
        with patch.dict(os.environ,REVIEW_ENGINE_PUBLISHERS="writer"):
            bad=seal(fixture());bad["sha256"]="0"*64
            self.assertEqual(self.post(self.path,bad).status_code,422)
            p=fixture();p["review_required"]=False
            self.assertEqual(self.post(self.path,seal(p)).status_code,422)
            self.assertEqual(self.api.post(self.path,auth=self.writer,
                content=b'{"payload":{},"payload":{}}',headers={"content-type":"application/json"}).status_code,422)
            self.assertEqual(self.api.post(self.path,auth=self.writer,
                content=b" "*131073,headers={"content-type":"application/json"}).status_code,413)
            self.assertEqual(self.api.post(self.path,auth=self.writer,content=b"{}").status_code,415)
        self.assertEqual(self.api.get(self.path,auth=self.auth).json(),[])

    def test_scope_revocation_blocks_replay(self):
        body=seal(fixture())
        with patch.dict(os.environ,REVIEW_ENGINE_PUBLISHERS="writer"):
            self.assertEqual(self.post(self.path,body).status_code,200)
            with store.database() as db:
                db.execute("UPDATE scopes SET repos='[]' WHERE name='writer'")
            self.assertEqual(self.post(self.path,body).status_code,404)
            self.assertEqual(self.api.get(self.path,auth=self.writer).status_code,404)
        self.assertEqual(len(self.api.get(self.path,auth=self.auth).json()),1)
