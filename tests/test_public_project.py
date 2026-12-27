from unittest import TestCase
from unittest.mock import patch, call

from fastapi import HTTPException
import test_workspace_api as fixture
import github_access as gh


class PublicProject(TestCase):
    def setUp(self):
        fixture.WorkspaceAPI.setUp(self)
        self.url = "/api/operations/github.project"
        self.head = [{"sha": "a"*40, "commit": {"tree": {"sha": "b"*40}}}]
        self.tree = {"truncated": False, "sha": "b"*40, "tree": [
            {"type": "blob", "mode": "100644", "path": "README.md"},
            {"type": "blob", "mode": "100755", "path": "tests/start.py"},
            {"type": "blob", "mode": "120000", "path": "link"},
            {"type": "commit", "mode": "160000", "path": "submodule"},
            {"type": "tree", "mode": "040000", "path": "tests"}]}

    def test_anonymous_requests_do_not_contact_github(self):
        with patch.object(gh, "fetch") as fetch:
            response = self.api.get(self.url, params={"repository": "team/course"})
            self.assertIn(response.status_code,(401,403))
            fetch.assert_not_called()

    def test_read_only_viewer_no_actions_no_installation(self):
        with patch.object(gh,"fetch",side_effect=[self.head,self.tree]) as fetch:
            r = self.api.get(self.url,params={"repository":"https://github.com/team/course.git/"},
                                auth=("reader",self.password))
            self.assertEqual(r.status_code,200,r.text[:135])
            self.assertEqual(r.json(),{"name":"team/course","commit":"a"*40,
                                       "paths":["README.md","tests/start.py"]})
            self.assertEqual(fetch.call_args_list,[
                call("/repos/team/course/commits?per_page=1"),
                call("/repos/team/course/git/trees/"+"b"*40+"?recursive=1")])

    def test_non_repository_links_are_rejected_locally(self):
        with patch.object(gh,"fetch") as fetch:
            for name in ("", "https://example.com/a/b", "a/b?query", "a/..", "a/b/tree/main",
                         "repo", "hello/./branch","https://github.com/team/%2Fabc"):
                with self.subTest(name=name),self.assertRaises(HTTPException) as error:
                    gh.public_inventory(name)
                self.assertEqual(422,error.exception.status_code)
            fetch.assert_not_called()

    def test_incomplete_results_do_not_produce_a_review(self):
        for listing,status in [(dict(self.tree,truncated=True),422),
                               (dict(self.tree,tree=[]),422),
                               (dict(self.tree,sha="0"*40),502),({},502)]:
            with patch.object(gh,"fetch",side_effect=[self.head,listing]),self.assertRaises(HTTPException) as error:
                gh.public_inventory("team/course")
            self.assertEqual(error.exception.status_code,status)
        with patch.object(gh,"fetch",return_value=[]),self.assertRaises(HTTPException) as error:
            gh.public_inventory("team/course")
        self.assertEqual(error.exception.status_code,409)

    def test_project_actions_empty_and_unrun(self):
        for n in (0,1):
            enabled = [{"name":"QA","state":"active","path":".github/workflows/my test.yml"}][:n]
            with patch.object(gh, "fetch",side_effect=[
                {"total_count":0,"workflow_runs":[]},
                {"total_count":n,"workflows":enabled},
            ]) as reads:
                r=self.api.get(self.url.replace("github.project","github.history"),
                                params={"repository":"team/course"},auth=("reader",self.password))
                self.assertEqual(r.status_code,200,r.text[:100])
                self.assertEqual(len(r.json()["workflows"]),n)
                self.assertIsNone(r.json()["latest"])
                self.assertEqual(reads.call_count,2)
                self.assertTrue(all(len(c.args)==1 for c in reads.call_args_list))

    def test_actions_history_does_not_require_a_current_workflow(self):
        run={"id":789,"name":"Build","head_branch":"development","head_sha":"d"*40,
             "status":"completed","conclusion":"success"}
        with patch.object(gh,"fetch",side_effect=[
            {"total_count":2,"workflow_runs":[run]},
            {"total_count":0,"workflows":[]}]):
            r=self.api.get(self.url.replace("github.project","github.history"),
                           params={"repository":"team/course"},auth=("reader",self.password))
            self.assertEqual(r.status_code,200,r.text[:80])
            self.assertEqual(r.json()["runs"],2)
            self.assertEqual(r.json()["latest"],run)
            self.assertEqual(r.json()["workflowCount"],0)

    def test_content_checks_pinned_and_lock_mismatch(self):
        import base64
        def blob(text):
            return {"size":len(text), "encoding":"base64",
                    "content":base64.b64encode(text.encode()).decode()}
        snapshot = dict(name="team/course", commit="a"*40,
                        paths=["README.md", "package.json", "package-lock.json", "lib/main.js"])
        with patch.object(gh,"fetch",side_effect=[
                blob("Project overview"),
                blob('{"scripts":{"build":"example"},"dependencies":{"x":"1"}}'),
                blob('{"packages":{"":{"dependencies":{"x":"2"}}}}')]) as read:
            checks = gh.content_checks(snapshot)
            self.assertEqual([c["status"] for c in checks],["passed","passed","failed"])
            self.assertEqual(read.call_args_list, [call("/repos/team/course/contents/"+p+"?ref="+"a"*40)
                                                   for p in snapshot["paths"][:3]])

    def test_malformed_manifest_and_unavailable_readme(self):
        with patch.object(gh, "fetch", side_effect=[HTTPException(429),
                {"encoding":"base64","content":"ew==","size":1}]):
            checks = gh.content_checks(dict(name="team/course",commit="a"*40,
                                            paths=["README.md","package.json"]))
            self.assertEqual([c["status"] for c in checks],["incomplete","failed"])


class AgentChoices(TestCase):
    def choices(self, role, **fields):
        agent = gh.Arbitration(role=role, mode="live", **fields)
        return gh.role_options(agent)[1]

    def test_only_fixed_launch_orders(self):
        self.assertEqual(set(self.choices("launch")), {"semgrep_first","codeql_first"})

    def test_ambiguous_identity_cannot_merge(self):
        for args in (dict(family="unknown",same_site=True),
                     dict(family="console",same_site=False),
                     dict(family="console",same_site=True,partial=True)):
            self.assertNotIn("pair", self.choices("deduplicate",**args))
        self.assertIn("pair", self.choices("deduplicate",family="console",same_site=True))

    def test_no_invented_severity_or_compliance(self):
        for levels in (["note","warning"],["warning","error"]):
            self.assertEqual(set(self.choices("severity",levels=levels)), set(levels+["defer"]))
        self.assertEqual(set(self.choices("asvs",family="course")),{"request_evidence","manual_review"})
        self.assertNotIn("warning",self.choices("severity",levels=["warning"],partial=True))

    def test_reject_untrusted_text(self):
        for fields in (dict(priority="approve"),dict(source="source code"),dict(levels=["outside"])):
            with self.assertRaises(ValueError):
                self.choices("severity",**fields)


class ClassroomTests(TestCase):
    def test_server_never_accepts_arbitrary_inputs(self):
        for tool,case in (("other","print"),("semgrep","owner/repo"),("codeql","../print")):
            with self.assertRaises(ValueError):
                gh.read_lesson(tool,case)

    def test_order_is_honored_and_empty_control_remains_empty(self):
        from types import SimpleNamespace
        request=SimpleNamespace(state=SimpleNamespace(session="test"))
        calls=[]
        def result(tool, case):
            calls.append((tool,case))
            return {"items":[],"sha256":"a"*64,"seconds":2}
        with patch.dict(gh.LESSON_RUNS,{},clear=True),patch.object(gh,"read_lesson",result):
            gh.LESSON_RUNS["abc"]=dict(state="queued", owner=gh.hashlib.sha256(b"test").digest())
            gh.execute_lesson("abc","control",["codeql","semgrep"])
            info=gh.lesson_progress(request,"abc")
            self.assertEqual(calls,[("codeql","control"),("semgrep","control")])
            self.assertEqual(info["state"],"complete")
            self.assertEqual(info["evidence"]["items"],[])
            self.assertNotIn("owner",info)
            request.state.session="other"
            with self.assertRaises(HTTPException):
                gh.lesson_progress(request,"abc")

    def test_unrelated_receipt_is_rejected(self):
        import json
        with patch.object(gh.http.client,"HTTPConnection") as connection:
            reply=connection.return_value.getresponse.return_value
            reply.status=200
            reply.read.return_value=json.dumps({"tool":"semgrep","revision":"1"*64})
            with self.assertRaises(ValueError):
                gh.read_lesson("semgrep","control")
            connection.return_value.close.assert_called_once()

class PublicReviewTests(TestCase):
    def test_follow_up_is_bound_to_actual_gaps(self):
        data = dict(checks={"tests":"incomplete","readme":"passed"})
        def options(role, **fields):
            return gh.project_options(gh.ProjectReview(role=role, **data, **fields))[1]
        self.assertEqual(options("focus"), ["tests"])
        with self.assertRaises(HTTPException):
            options("coverage", selected="readme")
        data.update(selected="tests")
        self.assertIn("missing", options("coverage"))
        data.update(coverage="missing")
        self.assertIn("request_proof", options("action"))
        with self.assertRaises(HTTPException):
            options("decision", action="correct")
        self.assertEqual(options("decision", action="request_proof"), ["follow-up", "open"])

    def test_invalid_and_empty_inputs(self):
        with self.assertRaises(ValueError):
            gh.ProjectReview(role="focus", checks={"file contents":"passed"})
        with self.assertRaises(HTTPException):
            gh.project_options(gh.ProjectReview(role="focus", checks={}))

    def test_failure_precedes_unavailable_evidence(self):
        case = gh.ProjectReview(role="focus", checks={"ci":"incomplete","scripts":"failed"})
        self.assertEqual(gh.project_options(case)[1], ["scripts"])
