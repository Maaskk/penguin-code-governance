"""HTTP boundaries for provider keys and the public-only evidence menu."""
import unittest
from unittest.mock import patch
from uuid import uuid4

import test_workspace_api as fixture
import model_operations as models
import store
from accounts import provision


class WorkspaceModels(unittest.TestCase):
    def setUp(self):
        fixture.WorkspaceAPI.setUp(self)
        repo, commit = models.PUBLIC
        self.public = store.publish(
            dict(title="Approved public snapshot", repo=repo, commit=commit,
                 snapshot_scope="public_owasp_digest_cohort", tools={"pmd": "complete",
                 "semgrep": "complete", "codeql": "complete"}, findings=[],
                 coverage={tool: {"head": {"sha256": "a" * 64, "issues": [], "results_read": 0}}
                           for tool in ("pmd", "semgrep", "codeql")}, codeql_diagnostics=[]),
            public_snapshot=True,
        )
        provision("public-reviewer", "reviewer", self.password, [repo, "team/repo"])
        self.values = {"APPSEC_HOSTED_OPT_IN": "yes", "APPSEC_PUBLIC_BENCHMARK_CONSENT": "yes",
                       "GROQ_API_KEY": "fixture-groq", "GEMINI_API_KEY": "fixture-gemini",
                       "APPSEC_GROQ_FREE_CONFIRMED": "yes"}
        setup = patch.object(models, "settings", return_value=self.values)
        setup.start()
        self.addCleanup(setup.stop)

    def call(self, action, *, provider="Groq", run=None, consent=True,
             user="public-reviewer", key=None):
        return self.api.post("/api/operations/model." + action,
            json={"provider": provider, "run": run or self.public, "consent": consent},
            headers={"Idempotency-Key": key or str(uuid4())}, auth=(user, self.password))

    def test_scope_consent_budget_and_result(self):
        with patch.object(models.gateway, "choose", return_value={"status": "accepted", "action": "t1"}) as choose:
            self.assertEqual(self.call("dispatch", user="reader").status_code, 403)
            self.assertEqual(self.call("dispatch", user="writer").status_code, 404)
            self.assertEqual(self.call("dispatch", run=self.run_id).status_code, 403)
            self.assertEqual(self.call("dispatch", consent=False).status_code, 422)
            self.assertEqual(self.call("dispatch", provider="Gemini").status_code, 503)
            choose.assert_not_called()
            key = str(uuid4())
            result = self.call("dispatch", key=key)
            self.assertEqual(result.status_code, 200)
            self.assertEqual(result.json()["status"], "accepted")
            self.assertEqual(self.call("dispatch", key=key).json(), result.json())
            self.assertEqual(self.call("verify", key=key).status_code, 409)
            choose.assert_called_once()
            for _ in range(models.DAILY_LIMIT - 1):
                self.assertEqual(self.call("dispatch").status_code, 200)
            self.assertEqual(self.call("dispatch").status_code, 429)
            self.assertEqual(choose.call_count, models.DAILY_LIMIT)

    def test_paid_unconfirmed_can_verify_credentials_without_dispatch(self):
        with patch.object(models.http.client, "HTTPSConnection") as connect:
            connect.return_value.getresponse.return_value.status = 200
            outcome = self.call("verify", provider="Gemini")
        self.assertEqual(outcome.status_code, 200)
        self.assertEqual(outcome.json()["receipt"], {"provider": "Gemini", "status": "verified", "http_status": 200})
        self.assertEqual(connect.return_value.request.call_args.args[0], "GET")
        response = self.api.get("/api/operations/model.providers", auth=("public-reviewer", self.password))
        gemini = next(p for p in response.json()["providers"] if p["provider"] == "Gemini")
        self.assertEqual(gemini["dispatch_status"], "free_only_account_control_unconfirmed")
        self.assertEqual(gemini["verification"]["status"], "verified")
        self.assertNotIn("fixture-gemini", response.text)
