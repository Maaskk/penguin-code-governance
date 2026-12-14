import json
import os
from unittest import TestCase
from unittest.mock import patch

import test_workspace_api as fixture
import personal_audit
from fastapi.testclient import TestClient
from server import app


class PersonalAudit(TestCase):
    def setUp(self):
        fixture.WorkspaceAPI.setUp(self)
        env = patch.dict(os.environ, APPSEC_SESSION_AUTH="1", APPSEC_PUBLIC_SIGN_UP="1",
                         APPSEC_SESSION_OPERATORS="writer")
        env.start()
        self.addCleanup(env.stop)
        self.origin = {"Origin": "https://localhost"}
        self.first = TestClient(app, base_url="https://localhost")
        self.second = TestClient(app, base_url="https://localhost")
        self.signup = "/api/operations/auth.sign-up"
        self.check = "/api/operations/personal.audit"

    def register(self, client, name):
        return client.post(self.signup, headers=self.origin,
                           json={"user": name, "password": "local-proof-2026"})

    def sample(self, consent=True):
        return {"repository": "my-app", "consent": consent, "lockfile": json.dumps({
            "lockfileVersion": 3, "packages": {
                "": {"name": "local-project"},
                "node_modules/express": {"version": "4.17.1"},
                "node_modules/local-module": {"link": True},
            },
        })}

    def test_sign_up_is_origin_bound_and_cannot_claim_team_accounts(self):
        self.assertEqual(self.first.post(self.signup, json={"user": "tester", "password": "local-proof-2026"}).status_code, 403)
        self.assertEqual(self.register(self.first, "writer").status_code, 409)
        response = self.register(self.first, "reader-two")
        self.assertEqual(response.status_code, 201)
        self.assertIn("HttpOnly", response.headers["set-cookie"])
        self.assertIn("Secure", response.headers["set-cookie"])
        self.assertEqual(self.register(self.second, "reader-two").status_code, 409)
        self.assertEqual(self.first.get("/api/runs").json(), [])
        self.assertEqual(self.first.get("/api/operations/team.members").status_code, 403)
        self.assertEqual(self.first.get(self.base).status_code, 404)

    def test_owned_scan_uses_one_advisory_request_and_remains_private(self):
        self.assertEqual(self.register(self.first, "alice").status_code, 201)
        self.assertEqual(self.register(self.second, "bruno").status_code, 201)
        outcome = [("express", "4.17.1", "GHSA-aaaa-bbbb-cccc")]
        with patch.object(personal_audit, "match_advisories", return_value=(outcome, "d" * 64)) as match:
            self.assertEqual(self.first.post(self.check, headers=self.origin, json=self.sample(False)).status_code, 422)
            self.assertEqual(self.api.post(self.check, auth=("writer", self.password),
                                          headers={"Origin": "http://localhost"}, json=self.sample()).status_code, 403)
            match.assert_not_called()
            response = self.first.post(self.check, headers=self.origin, json=self.sample())
        match.assert_called_once_with([("express", "4.17.1")])
        self.assertEqual(response.status_code, 201, response.text)
        report = response.json()
        self.assertEqual((report["packages_checked"], report["entries_skipped"], report["matches"]), (1, 1, 1))
        path = "/api/workspace/" + report["run"]
        self.assertEqual(self.second.get(path).status_code, 404)
        self.assertEqual(self.api.get(path, auth=("reader", self.password)).status_code, 404)
        self.assertEqual(len(self.first.get("/api/runs").json()), 1)
        workspace = self.first.get(path).json()
        self.assertEqual(workspace["tools"], {"osv": "incomplete"})
        self.assertEqual(workspace["personal_audit"]["osv_response_sha256"], "d" * 64)
        issue = workspace["investigations"][0]
        self.assertEqual(issue["title"], "express@4.17.1 matches GHSA-aaaa-bbbb-cccc")
        self.assertEqual(self.first.post(path + "/reports", headers=self.origin, json={}).status_code, 403)

    def test_incomplete_provider_response_preserves_no_report(self):
        self.assertEqual(self.register(self.first, "charlie").status_code, 201)
        with patch.object(personal_audit.http.client, "HTTPSConnection") as connect:
            response = connect.return_value.getresponse.return_value
            response.status = 200
            response.read.return_value = b'{"results":[{"next_page_token":"more"}]}'
            r = self.first.post(self.check, headers=self.origin, json=self.sample())
        self.assertEqual(r.status_code, 502)
        self.assertEqual(self.first.get("/api/runs").json(), [])
