"""HTTP and SQLite integration on an isolated team database."""
import os
import json
import subprocess
import sys
import tempfile
import uuid
import unittest
from contextlib import ExitStack
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "app"), str(ROOT / "deploy")]
from fastapi.testclient import TestClient
import store
from accounts import provision
from server import app


class WorkspaceAPI(unittest.TestCase):
    def test_submission_retry_is_atomic_scoped_and_content_bound(self):
        path = self.base + "/reports"
        token = str(uuid.uuid4())
        headers = {"Idempotency-Key": token}
        body = dict(title="Retry-safe report", description="Observation from an engineer", proposed_severity="warning")
        def submit():
            return self.api.post(path, json=body, headers=headers, auth=("writer", self.password))
        with ThreadPoolExecutor(2) as pool:
            responses = list(pool.map(lambda _: submit(), range(2)))
        self.assertEqual([r.status_code for r in responses], [201, 201])
        self.assertEqual(responses[0].json(), responses[1].json())
        self.assertEqual(submit().json(), responses[0].json())
        changed = self.api.post(path, json=dict(body, title="Different payload"),
                                headers=headers, auth=("writer", self.password))
        self.assertEqual(changed.status_code, 409)
        denied = self.api.post(path, json=body, headers=headers, auth=("other", self.password))
        self.assertEqual(denied.status_code, 404)
        self.assertEqual(self.api.post(path, json=body, headers={"Idempotency-Key":"bad"},
                                      auth=("writer", self.password)).status_code, 422)
        with store.database() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM events WHERE kind='submitted'").fetchone()[0], 1)
            db.execute("UPDATE scopes SET repos='[]' WHERE name='writer'")
        self.assertEqual(submit().status_code, 404)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        contexts=ExitStack()
        self.addCleanup(contexts.close)
        contexts.enter_context(patch.object(store, "DB", Path(tmp.name) / "test.db"))
        contexts.enter_context(patch.dict(os.environ, PENGUIN_AUTH="accounts"))
        self.password = "disposable-test-password"
        for name, role, repos in [("writer", "reviewer", ["team/repo"]), ("reader", "viewer", None),
                                  ("other", "reviewer", ["other/repo"])]:
            provision(name, role, self.password, repos)
        self.api = contexts.enter_context(TestClient(app, base_url="http://localhost"))
        self.run_id = store.publish(dict(title="Fixture", repo="team/repo", commit="a"*40,
            tools={"scanner":"incomplete"}, findings=[dict(tool="scanner", file="Example.java",
            line=7, rule="fixture", message="Inspect this test observation", severity="warning", state="New")]))
        self.case = store.read(self.run_id)["reviews"][0]["id"]
        self.base = "/api/workspace/" + self.run_id
        self.decision = f"/api/runs/{self.run_id}/findings/{self.case}/decision"
        self.payload = dict(expected_version=0, status="confirmed", priority="note", reason="Reviewed evidence")

    def post(self, path, body, user="writer"):
        return self.api.post(path, json=body, auth=(user,self.password))

    def test_racing_and_legacy_history(self):
        with store.database() as db:
            db.execute("INSERT INTO events(run,finding,kind,body) VALUES(?,?,'decision',?)",
                       (self.run_id,self.case,'{"status":"deferred","priority":"warning","reason":"old"}'))
        payload = dict(self.payload, expected_version=1)
        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(lambda _: self.post(self.decision,payload).status_code, range(2)))
        self.assertEqual(sorted(results), [200,409])
        self.assertEqual(self.post(self.decision,dict(status="confirmed",priority="note",reason="no token")).status_code,422)
        item = store.read(self.run_id)["reviews"][0]
        self.assertEqual((item["version"],item["priority"],item["adjudicated_severity"]), (2,"warning","note"))

    def test_malformed_and_empty_scopes_fail_closed(self):
        for value in ("null","{}","not-json","[123]"):
            with store.database() as db:
                db.execute("UPDATE scopes SET repos=? WHERE name='writer'",(value,))
            self.assertEqual(self.api.get(self.base,auth=("writer",self.password)).status_code,403)
            self.assertEqual(self.post(self.decision,self.payload).status_code,403)
        with store.database() as db:
            db.execute("UPDATE scopes SET repos='[]' WHERE name='writer'")
        self.assertEqual(self.api.get(self.base,auth=("writer",self.password)).status_code,404)
        self.assertEqual(self.post(self.decision,self.payload).status_code,404)

    def test_scoped_operations(self):
        events = [
            (self.base+"/reports",dict(title="Manual finding",description="Observed issue",proposed_severity="note")),
            (self.base+"/"+self.case+"/assignment",dict(expected_version=0,owner="writer")),
            (self.base+"/"+self.case+"/status",dict(expected_version=0,status="investigating")),
            (self.base+"/"+self.case+"/notes",dict(expected_version=0,kind="comment",text="Review this")),
            (self.decision,self.payload)]
        for path, body in events:
            with self.subTest(path=path):
                self.assertEqual(self.api.post(path,json=body).status_code,401)
                self.assertEqual(self.post(path,body,"reader").status_code,403)
                self.assertEqual(self.post(path,body,"other").status_code,404)
        for path in [self.base,"/api/report?run="+self.run_id,"/report.md?run="+self.run_id]:
            self.assertEqual(self.api.get(path,auth=("other",self.password)).status_code,404)
        self.assertEqual(self.api.get("/api/runs",auth=("other",self.password)).json(),[])
        with patch.dict(os.environ, PENGUIN_AUTH="tunnel"):
            self.assertEqual(self.api.post(self.decision,json=self.payload).status_code,403)
            self.assertEqual(self.api.get(self.base).status_code,403)

    def test_manual_collaboration_persists(self):
        response=self.post(self.base+"/reports",dict(title="Manual finding",description="Engineer observation",proposed_severity="warning"))
        self.assertEqual(response.status_code,201)
        fid=response.json()["id"]
        case=self.base+"/"+fid
        self.assertEqual(self.post(case+"/assignment",dict(expected_version=1,owner="other")).status_code,422)
        for index,(operation,fields) in enumerate([
            ("assignment",dict(owner="writer")), ("status",dict(status="investigating")),
            ("notes",dict(kind="comment",text="Manual note")), ("notes",dict(kind="evidence_request",text="Please attach the cited revision"))],1):
            self.assertEqual(self.post(case+"/"+operation,dict(expected_version=index,**fields)).status_code,200)
        result=self.api.get(self.base,auth=("reader",self.password)).json()
        manual=next(i for i in result["investigations"] if i["id"]==fid)
        self.assertEqual((manual["version"],manual["owner"],manual["status"]),(5,"writer","awaiting_evidence"))
        self.assertEqual(manual["evidence"],[])
        self.assertEqual(len(manual["history"]),5)
        self.assertEqual(len(store.read(self.run_id)["reviews"]),1)

    def test_pipeline_requires_bound_receipt(self):
        auth = ("reader", self.password)
        self.assertIsNone(self.api.get(self.base, auth=auth).json()["pipeline"])
        report = store.read(self.run_id)
        receipt = dict(id=123, repo=report["repo"], commit=report["commit"], conclusion="success")
        with self.assertRaises(ValueError):
            store.publish(report, 123, dict(receipt, commit="b"*40))
        self.assertEqual(store.publish(report, 123, receipt), self.run_id)
        data = self.api.get(self.base, auth=auth).json()
        self.assertEqual(data["pipeline"], {"id":123,"conclusion":"success"})
        self.assertEqual(data["tools"]["scanner"], "incomplete")

    def test_citation_bound_to_authorized_observation(self):
        auth = ("reader", self.password)
        base = self.base+"/"+self.case+"/source/"
        self.assertEqual(self.api.get(base+"0",auth=auth).status_code,503)
        self.assertEqual(self.api.get(base+"0",auth=("other",self.password)).status_code,404)
        self.assertEqual(self.api.get(base+"0").status_code,401)
        self.assertEqual(self.api.get(base+"1",auth=auth).status_code,404)
        sha = subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT,text=True).strip()
        report = store.read(self.run_id)
        report.update(commit=sha)
        report["findings"][0].update(file="README.md",line=1)
        run = store.publish(report)
        fid = store.read(run)["reviews"][0]["id"]
        with patch.dict(os.environ, REVIEW_SOURCE_CHECKOUTS=json.dumps({"team/repo":str(ROOT)})):
            result=self.api.get(f"/api/workspace/{run}/{fid}/source/0",auth=auth)
        self.assertEqual(result.status_code,200)
        self.assertEqual(result.json()["commit"],sha)
        self.assertEqual(result.json()["path"],"README.md")
        self.assertEqual(len(result.json()["sha256"]),64)

    def test_cross_origin_and_unknown_case_do_not_append(self):
        for headers in ([("Origin","https://elsewhere.example")],
                        [("Origin","http://[invalid")],
                        [("Origin","http://localhost"),("Origin","http://localhost")]):
            with self.subTest(headers=headers):
                response=self.api.post(self.decision,auth=("writer",self.password),
                                       json=self.payload,headers=headers)
                self.assertEqual(response.status_code,403)
        wrong = self.decision.replace(self.case, "unknown")
        self.assertEqual(self.post(wrong,self.payload).status_code,404)
        self.assertEqual(self.api.get(f"/api/runs/{self.run_id}/history",
                                      auth=("reader",self.password)).json(),[])


    def test_secret_candidate_restricts_same_revision_other_report(self):
        from app.review import compare
        from test_product_scanners import limited_sarif
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            for side,rows in (("base",[]),("head",[{"File":"Example.java","StartLine":2,"EndLine":2}])):
                path=root/f"{side}-gitleaks.sarif"
                path.write_text(json.dumps(limited_sarif(rows)))
                path.with_suffix(".exitcode").write_text("0")
            coverage={}
            tools,findings=compare(root,["gitleaks"],coverage)
            secret=store.publish(dict(repo="team/repo",commit="a"*40,title="Restricted fixture",
                                      tools=tools,findings=findings,coverage=coverage))
            fid=store.read(secret)["reviews"][0]["id"]
            auth=("reader",self.password)
            self.assertEqual(self.api.get(f"/api/workspace/{secret}/{fid}/source/0",auth=auth).status_code,403)
            self.assertEqual(self.api.get(f"/api/workspace/{self.run_id}/{self.case}/source/0",auth=auth).status_code,403)
            self.assertEqual(self.api.get(f"/api/workspace/{secret}/{fid}/source/0",
                                          auth=("other",self.password)).status_code,404)
            with patch("server.urllib.request.urlopen") as call:
                self.assertEqual(self.api.post(f"/api/runs/{self.run_id}/findings/{self.case}/assist",
                                               auth=("writer",self.password)).status_code,403)
                call.assert_not_called()
            report=store.read(self.run_id)
            report["commit"]="b"*40
            other=store.publish(report)
            case=store.read(other)["reviews"][0]["id"]
            self.assertEqual(self.api.get(f"/api/workspace/{other}/{case}/source/0",auth=auth).status_code,503)
