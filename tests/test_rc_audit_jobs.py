import os
from contextlib import ExitStack
from pathlib import Path
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"deploy"),str(ROOT/"app")]
from fastapi.testclient import TestClient
from accounts import provision
import store
from server import app
from deploy import audit_worker
from app.audit_execution import investigate


class AuditJobs(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(store,"DB",self.root/"work.db"))
        stack.enter_context(patch.dict(os.environ,PENGUIN_AUTH="accounts"))
        self.pw = "rc-disposable-password"
        for name,role,scope in (("one","reviewer","team/repo"),("two","viewer","team/repo"),("other","reviewer","other/repo")):
            provision(name,role,self.pw,[scope])
        self.client = stack.enter_context(TestClient(app,base_url="http://localhost"))
        self.run = store.publish(dict(repo="team/repo",title="Private test input",commit="a"*40,
            tools={"bandit":"incomplete"},findings=[dict(file="example.py",message="untrusted text",
            tool="bandit",rule="B101",line=1,severity="warning",state="New")]))
        self.url = "/api/workspace/"+self.run+"/audit-jobs"

    def request(self,method,url,user="one",**kwargs):
        return self.client.request(method,url,auth=(user,self.pw),**kwargs)

    def create(self):
        return self.request("POST",self.url,json={"inference":"hosted"}).raise_for_status().json()

    def test_idempotent_isolated_workflow(self):
        with ThreadPoolExecutor(2) as pool:
            a,b = list(pool.map(lambda _:self.create(),range(2)))
        self.assertEqual(a["id"],b["id"])
        url = self.url+"/"+a["id"]
        self.assertEqual(self.request("GET",url,"other").status_code,404)
        self.assertEqual(self.request("POST",self.url,"two",json={}).status_code,403)
        for invalid in ({"shell":"ls"},{"profile":"../../etc"},{"profile":"public_java_rescan"},{"profile":"enrolled_pair","inference":"hosted"},{"profile":"enrolled_full","inference":"hosted"}):
            self.assertEqual(self.request("POST",self.url,json=invalid).status_code,422)
        audit_worker.drain(self.root/"worker")
        self.assertEqual(self.request("GET",url).json()["status"],"review_ready")
        trace = self.request("GET",url+"/trace","two").json()
        self.assertEqual(list(trace),["collect","correlate","investigate","report"])
        self.assertEqual(trace["investigate"]["reflection"]["status"],"private_egress_disabled")
        self.assertEqual(trace["report"]["coverage"],{"bandit":"incomplete"})
        self.assertEqual(trace["report"]["automatic_decisions"],0)
        view=self.request("GET",url+"/integrations","two").raise_for_status().json()
        self.assertEqual(view["scanners"],[{"tool":"bandit","status":"incomplete","kind":"scanner","observations":1}])
        self.assertTrue(all(x["status"]=="not_requested" for x in view["companions"]))
        self.assertFalse(view["production_approved"])
        self.assertEqual(self.request("GET",url+"/integrations","other").status_code,404)
        with store.database() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM events").fetchone()[0],0)
            db.execute("UPDATE audit_steps SET body='{}' WHERE position=0")
        self.assertEqual(self.request("GET",url+"/trace").status_code,409)
        self.assertEqual(self.request("GET",url+"/integrations").status_code,409)

    def test_cancellation_and_interruption(self):
        job = self.create()
        url = self.url+"/"+job["id"]
        with store.database() as db:
            db.execute("UPDATE audit_jobs SET status='running'")
        audit_worker.drain(self.root/"worker")
        rec = self.request("GET",url).json()
        self.assertEqual(rec["status"],"interrupted")
        self.assertEqual(self.request("POST",url+"/recover?expected_version=0").status_code,409)
        recovered = self.request("POST",url+"/recover",params={"expected_version":rec["version"]}).json()
        self.assertEqual(recovered["status"],"queued")
        cancelled = self.request("POST",url+"/cancel",params={"expected_version":recovered["version"]}).json()
        self.assertEqual(cancelled["status"],"cancelled")
        self.assertEqual(audit_worker.drain(self.root/"worker"),0)

    def test_uncertain_model_and_timeout(self):
        job = self.create()
        url = self.url+"/"+job["id"]
        with store.database() as db:
            db.execute("UPDATE audit_jobs SET status='running',cursor=2")
        audit_worker.drain(self.root/"worker")
        rec = self.request("GET",url).json()
        self.assertEqual(rec["issue"],"uncertain_model_dispatch")
        self.assertEqual(self.request("POST",url+"/recover",params={"expected_version":rec["version"]}).status_code,409)
        with store.database() as db:
            db.execute("UPDATE audit_jobs SET status='queued',cursor=0,deadline=1")
        audit_worker.drain(self.root/"worker")
        self.assertEqual(self.request("GET",url).json()["status"],"timed_out")

    def test_provider_configuration_is_optional(self):
        from app.audit_execution import PUBLIC
        report = dict(repo=PUBLIC[0],commit=PUBLIC[1],snapshot_scope="public_owasp_digest_cohort",reviews=[])
        with patch.dict(os.environ,{},clear=True):
            res = investigate(report,None,self.root,"hosted",lambda:None,set())
        self.assertEqual(res["readiness"]["Alibaba"],"configuration_unavailable")
        self.assertEqual(res["reflection"]["model_requests"],0)
