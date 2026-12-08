import os
from unittest.mock import patch
import unittest
import test_workspace_api
import store


class IntegrationAPI(unittest.TestCase):
    setUp = test_workspace_api.WorkspaceAPI.setUp
    post = test_workspace_api.WorkspaceAPI.post
    def test_cross_repository_scope_pagination_and_assignment(self):
        path = "/api/workspace/inbox/all"
        auth = ("writer", self.password)
        first = self.api.get(path+"?limit=1", auth=auth).json()
        self.assertEqual((first["total"],len(first["items"])),(1,1))
        self.assertEqual(first["items"][0]["run"],self.run_id)
        self.assertEqual(self.api.get(path+"?offset=1",auth=auth).json()["items"],[])
        self.assertEqual(self.api.get(path+"?owner=me",auth=auth).json()["total"],0)
        self.assertEqual(self.api.get(path,auth=("other",self.password)).json()["total"],0)
        self.assertEqual(self.api.get(path).status_code,401)
        report=store.read(self.run_id)
        report["repo"]="another/repo"
        second=store.publish(report)
        with store.database() as db:
            db.execute("UPDATE scopes SET repos=? WHERE name='writer'", ('["team/repo","another/repo"]',))
        response=self.api.get(path,auth=auth).json()
        self.assertEqual(response["total"],2)
        self.assertEqual({i["run"] for i in response["items"]},{self.run_id,second})
        self.assertEqual(self.api.get(path+"?q=observation",auth=auth).json()["total"],2)
        snapshot=response["snapshot"]
        self.post(self.base+"/"+self.case+"/status",dict(expected_version=0,status="investigating"))
        query="&".join(k+"="+str(v) for k,v in snapshot.items())
        old=self.api.get(path+"?status=open&"+query,auth=auth).json()
        current=self.api.get(path+"?status=open",auth=auth).json()
        self.assertEqual(old["total"],2)
        self.assertEqual(current["total"],1)

    def test_execution_version_replay_and_access(self):
        path=self.base+"/executions"
        result=dict(mode="deterministic_four_role_control",commit="a"*40,review_required=True,
                    model_attempts=0,A1={},A2={},A3={},A4={})
        body=dict(schema_version=1,execution_id="test-fixture",expected_version=0,result=result)
        self.assertEqual(self.post(path,body).status_code,403)
        with patch.dict(os.environ,REVIEW_ENGINE_PUBLISHERS="writer"):
            initial=self.post(path,body)
            self.assertEqual(initial.status_code,200)
            self.assertEqual(self.post(path,body).json(),initial.json())
            changed=dict(body,result=dict(result,A1={"mode":"archive_ingestion"}))
            self.assertEqual(self.post(path,changed).status_code,409)
            changed["expected_version"]=1
            self.assertEqual(self.post(path,changed).json()["version"],2)
            self.assertEqual(self.post(path,dict(body,result=dict(result,commit="b"*40))).status_code,422)
            self.assertEqual(self.post(path,body,"other").status_code,403)
            self.assertEqual(self.post(path,body,"reader").status_code,403)
        records=self.api.get(path,auth=("writer",self.password)).json()
        self.assertEqual((len(records),records[0]["version"]),(1,2))
        history=self.api.get(path+"?history=true",auth=("writer",self.password)).json()
        self.assertEqual([r["version"] for r in history],[2,1])
        self.assertEqual(self.api.get(path,auth=("other",self.password)).status_code,404)
        self.assertEqual(len(self.api.get(self.base,auth=("writer",self.password)).json()["investigations"][0]["history"]),0)

    def test_pipeline_attempts_are_versioned_and_scoped(self):
        path=self.base+"/pipelines"
        payload=dict(schema_version=1,id=123,attempt=1,commit="a"*40,status="in_progress",
                     repo="team/repo",
                     conclusion=None,expected_version=0)
        self.assertEqual(self.post(path,payload).status_code,403)
        with patch.dict(os.environ,REVIEW_ENGINE_PUBLISHERS="writer"):
            self.assertEqual(self.post(path,payload).json()["version"],1)
            self.assertEqual(self.post(path,payload).json()["version"],1)
            done=dict(payload,status="completed",conclusion="failure",expected_version=1)
            self.assertEqual(self.post(path,done).json()["version"],2)
            self.assertEqual(self.post(path,dict(done,expected_version=0)).status_code,409)
            self.assertEqual(self.post(path,dict(done,commit="b"*40)).status_code,422)
            self.assertEqual(self.post(path,dict(done,repo="different/repo")).status_code,422)
            self.assertEqual(self.post(path,dict(payload,conclusion="success")).status_code,422)
        history=self.api.get(path,auth=("reader",self.password)).json()
        self.assertEqual([r["version"] for r in history],[2,1])
        self.assertEqual(self.api.get(path,auth=("other",self.password)).status_code,404)

    def test_exact_evidence_association(self):
        from integration import associate
        row=dict(tool="semgrep",source_ref="digest#/runs/0/results/0",location_index=0)
        report=dict(reviews=[dict(id="case",evidence=[row])])
        result=dict(A2=dict(groups=[dict(observations=[row])]))
        self.assertEqual(associate(report,result)[0]["case_id"],"case")
        self.assertFalse(associate(report,result)[0]["claim_subject"])
        result["A3"]=dict(binding=dict(source="A.java",sink_line=5))
        result["A2"]["groups"][0]["observations"][0]=dict(row,source_path="A.java",line=5)
        self.assertTrue(associate(report,result)[0]["claim_subject"])
        result["A2"]["groups"][0]["observations"][0]=dict(row,location_index=1)
        self.assertEqual(associate(report,result),[])

    def test_evidence_response_and_scoped_activity(self):
        prefix=self.base+"/"+self.case
        self.assertEqual(self.post(prefix+"/notes",dict(expected_version=0,kind="evidence_request",text="Verify source")).status_code,200)
        response=dict(expected_version=1,request_version=1,text="Source reviewed")
        self.assertEqual(self.post(prefix+"/evidence-response",response,"reader").status_code,403)
        self.assertEqual(self.post(prefix+"/evidence-response",response,"other").status_code,404)
        self.assertEqual(self.post(prefix+"/evidence-response",response).status_code,200)
        self.assertEqual(self.post(prefix+"/evidence-response",dict(response,expected_version=2)).status_code,422)
        item=self.api.get(self.base,auth=("writer",self.password)).json()["investigations"][0]
        self.assertEqual(item["status"],"investigating")
        self.assertTrue(item["evidence_requests"][0]["resolved"])
        path="/api/workspace/activity/all"
        first=self.api.get(path+"?limit=1",auth=("reader",self.password)).json()
        self.assertEqual(first[0]["kind"],"evidence_response")
        previous=self.api.get(path+"?before="+str(first[0]["seq"]),auth=("reader",self.password)).json()
        self.assertEqual(previous[0]["kind"],"evidence_request")
        self.assertEqual(self.api.get(path,auth=("other",self.password)).json(),[])

