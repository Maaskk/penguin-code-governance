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

    def test_public_hosted_receipt_offers_readback_not_a_worker_scan(self):
        url = "/api/operations/tools.status?tool=syft"
        response = self.request("GET", url, "two").raise_for_status().json()
        self.assertEqual(response["allowed_actions"], ["open_execution"])
        self.assertEqual(response["hosted"]["run"], "49046611771")
        self.assertEqual(self.client.get(url).status_code, 401)

    def test_codeql_execution_is_visible_only_for_public_scope(self):
        from app.course_admission import PIN

        report = {
            "repo": "OWASP-Benchmark/BenchmarkJava", "commit": PIN, "title": "Hosted CodeQL",
            "tools": {"pmd": "complete", "semgrep": "complete", "codeql": "incomplete"},
            "findings": [], "snapshot_scope": "public_owasp_digest_cohort", "codeql_diagnostics": [],
            "coverage": {
                tool: {"head": {"sha256": "a" * 64, "issues": issues, "results_read": 0}}
                for tool, issues in (("pmd", []), ("semgrep", []), ("codeql", ["scanner_diagnostic"]))
            },
            "codeql_execution": {"run": "12345", "version": "2.27.6", "workflow_commit": "a" * 40},
        }
        published = store.publish(report, public_snapshot=True)
        provision("public-codeql", "viewer", self.pw, [report["repo"]])
        url = "/api/operations/tools.status?tool=codeql"
        result = self.request("GET", url, "public-codeql").raise_for_status().json()
        self.assertEqual((result["run"], result["execution"]), (published, "12345"))
        self.assertEqual(result["allowed_actions"], ["open_report"])
        self.assertIn("incomplete", result["reason"])
        hidden = self.request("GET", url).raise_for_status().json()
        self.assertEqual(hidden["availability"], "not_configured")
        self.assertNotIn("execution", hidden)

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

    def test_fresh_preflight_binds_scanner_and_repository(self):
        pair = "a" * 32
        entry = dict(id=pair, run=self.run, repo_id=1, repo="team/repo",
                     base="b" * 40, head="a" * 40, version="7.10.0", paths=["Example.java"])
        runtime = dict(version="1.188.0", runtime_sha256="2" * 64)
        operations = "/api/operations/"
        with store.database() as db:
            audit_worker.operations_api.schema(db)
            audit_worker.worker_catalog(db, [entry], runtime)

        request = dict(pair=pair, tool="semgrep")
        path = operations + "audit.preflight"
        self.assertEqual(self.request("POST", path, "other", json=request).status_code, 404)
        self.assertEqual(self.request("POST", path, "two", json=request).status_code, 403)
        preflight = self.request("POST", path, json=request).raise_for_status().json()
        self.assertEqual(preflight["tools"][0]["tool"], "semgrep")
        route = operations + "tools.operation"
        payload = dict(preflight=preflight["id"], consent=True, op="scan", tool="pmd")
        headers = {"Idempotency-Key": "7" * 32}
        self.assertEqual(self.request("POST", route, json=payload, headers=headers).status_code, 409)
        result = self.request("POST", route, json=dict(payload, tool="semgrep"), headers=headers)
        self.assertEqual(result.status_code, 202)
        self.assertTrue(result.json()["profile"].startswith("fresh_semgrep:"))
        self.assertEqual(self.request("GET", operations + "tools.history?tool=pmd").json(), [])
        self.assertEqual(len(self.request("GET", operations + "tools.history?tool=semgrep").json()), 1)
        self.assertEqual(self.request("GET", operations + "tools.history?tool=semgrep", "other").json(), [])

    def test_paired_java_preflight_requires_both_scanners(self):
        pair = "a" * 32
        entry = dict(id=pair, run=self.run, repo_id=1, repo="team/repo",
                     base="b" * 40, head="a" * 40, version="7.10.0", paths=["Example.java"])
        runtime = dict(version="1.188.0", runtime_sha256="2" * 64)
        operations = "/api/operations/"
        path = operations + "audit.preflight"
        selection = {"pair": pair, "tool": "java_pair"}
        with store.database() as db:
            audit_worker.operations_api.schema(db)
            audit_worker.worker_catalog(db, [entry])
        self.assertEqual(self.request("POST", path, json=selection).status_code, 503)
        with store.database() as db:
            audit_worker.worker_catalog(db, [entry], runtime)
        preflight = self.request("POST", path, json=selection).raise_for_status().json()
        self.assertEqual([tool["tool"] for tool in preflight["tools"]], ["pmd", "semgrep"])
        self.assertEqual(preflight["profile"], "fresh_java_pair")
        payload = dict(preflight=preflight["id"], consent=True)
        key = {"Idempotency-Key": "8" * 32}
        start = operations + "audit.startFresh"
        with store.database() as db:
            audit_worker.worker_catalog(db, [entry], dict(runtime, runtime_sha256="3" * 64))
        self.assertEqual(self.request("POST", start, json=payload, headers=key).status_code, 409)
        fresh = self.request("POST", path, json=selection).raise_for_status().json()
        result = self.request("POST", start, json=dict(payload, preflight=fresh["id"]), headers=key)
        self.assertEqual(result.status_code, 202)
        for tool in ("pmd", "semgrep"):
            history = self.request("GET", operations + "tools.history?tool=" + tool).json()
            self.assertEqual([row["id"] for row in history], [result.json()["id"]])

    def test_python_enrollment_does_not_advertise_java_scanners(self):
        pair = "a" * 32
        entry = dict(id=pair, run=self.run, repo_id=1, repo="team/repo",
                     base="b" * 40, head="a" * 40, version="7.10.0", paths=["example.py"])
        runtime = dict(version="1.9.4", runtime_sha256="2" * 64)
        operations = "/api/operations/"
        with store.database() as db:
            audit_worker.operations_api.schema(db)
            audit_worker.worker_catalog(db, [entry], bandit=runtime, telemetry=True)
        view, = self.request("GET", operations + "enrollments.list").json()
        self.assertEqual(view["tools"], ["bandit"])
        self.assertEqual(view["version"], "1.9.4")
        status = self.request("GET", operations + "tools.status?tool=otel").json()
        self.assertEqual(status["allowed_actions"], ["read_trace"])
        path = operations + "audit.preflight"
        self.assertEqual(self.request("POST", path, json={"pair": pair}).status_code, 503)
        plan = self.request("POST", path, json={"pair": pair, "tool": "bandit"}).raise_for_status().json()
        self.assertEqual(plan["tools"][0]["version"], "1.9.4")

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
