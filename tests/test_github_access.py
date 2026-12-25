import os
from unittest import TestCase
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

from fastapi.testclient import TestClient
import test_workspace_api as fixture
import github_access as gh
from server import app


class GitHubAccess(TestCase):
    def setUp(self):
        fixture.WorkspaceAPI.setUp(self)
        for p in (patch.dict(os.environ, APPSEC_PUBLIC_HOST="localhost", APPSEC_SESSION_AUTH="1",
                             APPSEC_PUBLIC_SIGN_UP="1"),
                  patch.object(gh, "TOKENS", {}),
                  patch.object(gh, "CONFIG")):
            p.start()
            self.addCleanup(p.stop)
        gh.CONFIG.read_text.return_value = '{"client_id":"example","client_secret":"private","slug":"penguin"}'
        self.client = TestClient(app, base_url="https://localhost", follow_redirects=False)
        self.prefix = "/api/operations/github."

    def start(self):
        result = self.client.get(self.prefix + "start")
        self.assertEqual(result.status_code, 303)
        params = parse_qs(urlparse(result.headers["location"]).query)
        self.assertEqual(params["code_challenge_method"], ["S256"])
        self.assertNotIn("client_secret", params)
        return params["state"][0]

    def test_state_mismatch_and_disabled(self):
        with patch.object(gh, "fetch") as fetch:
            self.start()
            self.assertEqual(self.client.get(self.prefix+"callback?code=x&state="+"a"*43).status_code, 303)
            fetch.assert_not_called()
        with patch.dict(os.environ, APPSEC_PUBLIC_SIGN_UP="0"):
            self.assertFalse(self.client.get(self.prefix+"status").json()["enabled"])
            self.assertEqual(self.client.get(self.prefix+"start").status_code, 503)

    def test_identity_is_personal_and_repo_is_rechecked(self):
        def login():
            state = self.start()
            with patch.object(gh, "fetch", side_effect=[{"access_token":"secret-value"}, {"id": 7}]):
                response = self.client.get(self.prefix+"callback?code=x&state="+state)
            self.assertEqual(response.status_code, 200)
            self.assertNotIn("secret-value", response.text + str(response.headers))
        login()
        with gh.database() as db:
            first = db.execute("SELECT name FROM github_users WHERE uid=7").fetchone()[0]
            self.assertEqual(db.execute("SELECT repos FROM scopes WHERE name=?", (first,)).fetchone()[0], "[]")
        self.assertEqual(self.client.get(self.base).status_code, 404)
        with patch.object(gh, "fetch", return_value={"total_count":0, "installations":[]}):
            empty = self.client.get(self.prefix+"installations").json()
            self.assertTrue(empty["connected"])
            self.assertEqual(empty["accounts"], [])
            self.assertEqual(empty["install"], "https://github.com/apps/penguin/installations/new")
        with patch.object(gh, "fetch", return_value={"total_count":1, "installations":[
                {"id":12,"account":{"login":"team"}}]}):
            self.assertEqual(self.client.get(self.prefix+"installations").json()["accounts"],
                             [{"id":12, "login":"team"}])
        url = self.prefix+"evidence?installation=12&repo=3"
        repo = {"repositories":[{"id":3,"full_name":"team/demo","default_branch":"main"}]}
        with patch.object(gh, "fetch", return_value=dict(repo, total_count=1)):
            result = self.client.get(self.prefix+"repositories?installation=12").json()
            self.assertEqual(result["repos"], [{"id":3, "name":"team/demo", "branch":"main"}])
        with patch.object(gh, "fetch", side_effect=[repo, {"workflow_runs":[]}]) as fetch:
            self.assertEqual(self.client.get(url).json()["runs"], [])
            self.assertIn("/repos/team/demo/actions/runs?", fetch.call_args.args[0])
        with patch.object(gh, "fetch", return_value={"repositories":[]}) as fetch:
            self.assertEqual(self.client.get(url).status_code, 403)
            self.assertEqual(fetch.call_count, 1)
        login()
        with gh.database() as db:
            self.assertEqual(db.execute("SELECT name FROM github_users").fetchall(), [(first,)])
        self.client.post("/api/operations/logout", headers={"Origin":"https://localhost"})
        self.assertEqual(self.client.get(url).status_code, 401)
