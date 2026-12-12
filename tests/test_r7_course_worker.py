"""Actual MCP execution through the existing authenticated durable worker."""
import json
import os
import unittest
from unittest.mock import patch
import test_rc_audit_jobs
from deploy import audit_worker
import store
from app.course_admission import public_report, allowed_report


class CourseWorker(test_rc_audit_jobs.AuditJobs):
    def use_public(self):
        report=dict(public_report(),title="Pinned public two-scanner course receipt")
        from accounts import provision
        for name,role in (("one","reviewer"),("two","viewer")):
            provision(name,role,self.pw,[report["repo"]])
        self.run=store.publish(report)
        self.url="/api/workspace/"+self.run+"/audit-jobs"

    def test_public_worker(self):
        self.use_public()
        interpreter=os.environ.get("APPSEC_COURSE_PYTHON")
        if not interpreter:
            self.skipTest("isolated MCP interpreter required")
        job=self.request("POST",self.url,json={"profile":"public_course_mcp"}).raise_for_status().json()
        self.assertEqual(self.request("POST",self.url,json={"profile":"public_course_mcp"}).json()["id"],job["id"])
        audit_worker.drain(self.root/"worker")
        url=self.url+"/"+job["id"]
        self.assertEqual(self.request("GET",url).json()["status"],"review_ready")
        trace=self.request("GET",url+"/trace").json()
        course=trace["investigate"]["course"]
        self.assertEqual(course["disagreements"],8)
        self.assertEqual(course["reflection"]["totals"]["V2"]["unjudged"],16)
        self.assertEqual(trace["report"]["course"],course)
        self.assertEqual(audit_worker.drain(self.root/"worker"),0)
        self.assertEqual(self.request("GET",url+"/trace").json(),trace)
        self.assertEqual(self.request("GET",url+"/integrations").json()["course"],course)
        self.assertEqual(self.request("GET",url+"/trace","other").status_code,404)
        self.assertEqual(self.request("POST",self.url,"two",json={"profile":"public_course_mcp"}).status_code,403)
        with store.database() as db:
            self.assertEqual(db.execute("select count(*) from events").fetchone()[0],0)
            db.execute("update audit_steps set body='{}' where position=2")
        self.assertEqual(self.request("GET",url+"/trace").status_code,409)

    @unittest.skipUnless(os.getenv("APPSEC_TEST_COURSE_GUEST") == "yes", "pinned analytics guest suite is opt-in")
    def test_analytics_worker(self):
        self.use_public()
        job=self.request("POST",self.url,json={"profile":"public_course_analytics"}).raise_for_status().json()
        audit_worker.drain(self.root/"worker")
        state=self.request("GET",self.url+"/"+job["id"]).json()
        self.assertEqual(state["status"],"review_ready",state)
        trace=self.request("GET",self.url+"/"+job["id"]+"/trace").json()
        self.assertEqual(trace["report"]["course"]["analytics"],"verified")

    def test_hosted_and_origin_rejected(self):
        self.use_public()
        self.assertEqual(self.request("POST",self.url,json={"profile":"public_course_mcp","inference":"hosted"}).status_code,422)
        self.assertEqual(self.request("POST",self.url,headers={"Origin":"https://example.invalid"},json={"profile":"public_course_mcp"}).status_code,403)

    def test_public_mcp_can_run_again_without_replacing_history(self):
        self.use_public()
        body = {"profile": "public_course_mcp"}
        previous = self.request("POST", self.url, json=body).raise_for_status().json()
        with store.database() as db:
            db.execute("UPDATE audit_jobs SET status='review_ready' WHERE id=?", (previous["id"],))
        fresh = dict(body, fresh=True)
        self.assertEqual(self.request("POST", self.url, "two", json=fresh).status_code, 403)
        result = self.request("POST", self.url, json=fresh).raise_for_status().json()
        self.assertNotEqual(result["id"], previous["id"])
        self.assertEqual(result["profile"], "public_course_mcp:" + result["id"])
        self.assertEqual(self.request("POST", self.url, json=fresh).json()["id"], result["id"])
        self.assertEqual(self.request("POST", self.url, json=body).json()["id"], previous["id"])

    def test_restricted_and_revision(self):
        report=public_report()
        for restricted in ({"source.java"},):
            with self.assertRaises(ValueError):
                allowed_report(report,restricted)
        for key,value in (("repo","private/repo"),("commit","a"*40),("findings",[])):
            with self.assertRaises(ValueError):
                allowed_report(dict(report,**{key:value}),set())

    def test_missing_runtime(self):
        self.use_public()
        job=self.request("POST",self.url,json={"profile":"public_course_mcp"}).json()
        with patch.dict(os.environ,{"APPSEC_COURSE_PYTHON":""}):
            audit_worker.drain(self.root/"worker")
        self.assertEqual(self.request("GET",self.url+"/"+job["id"]).json()["status"],"failed")
