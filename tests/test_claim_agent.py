import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
import sqlite3
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from app.claim_agent import AgentError, advance_claims
from app.claim_provider import ProviderUnavailable, choose_claim_tool
from app.config_investigation import ConfigScope, investigate_binding
from app.java_flow_claims import compiled_verifier


@unittest.skipUnless(shutil.which("java") and shutil.which("javac"), "JDK required")
class ClaimAgentTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cm = compiled_verifier()
        cls.command = cm.__enter__()
        cls.addClassCleanup(cm.__exit__, None, None, None)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.git("init", "-q")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.invalid")
        (self.root / "resources").mkdir()
        (self.root / "A.java").write_text('class A {\nvoid run() throws Exception {\n'
            'java.util.Properties p = new java.util.Properties();\n'
            'p.load(getClass().getClassLoader().getResourceAsStream("a.properties"));\n'
            'String alg = p.getProperty("algorithm");\n'
            'java.security.MessageDigest md = java.security.MessageDigest.getInstance(alg);\n}}\n')
        raw = b"algorithm=MD5\n"
        (self.root / "resources/a.properties").write_bytes(raw)
        self.git("add", ".")
        self.git("commit", "-qm", "fixture")
        commit = self.git("rev-parse", "HEAD").decode().strip()
        self.artifact = self.root / "bindings.tsv"
        self.artifact.write_text("\t".join(["A.java", "6", "4", "5", "resources/a.properties",
            hashlib.sha256(raw).hexdigest(), "algorithm", "weak_digest_candidate"]) + "\n")
        scope = ConfigScope(commit, hashlib.sha256(self.artifact.read_bytes()).hexdigest(),
                            frozenset({"A.java"}), {"resources/a.properties": (1, 1)})
        self.investigation = investigate_binding(self.root, scope, self.artifact, 0)
        self.db = self.root / "agent.sqlite"

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args])

    def step(self, **kwargs):
        return advance_claims(self.db, "agent", "fixture", self.root, self.investigation,
                              "resources", self.command, **kwargs)

    def test_real_tools_deterministic_and_resume(self):
        self.assertEqual(self.step()["status"], "paused")
        result = self.step()
        self.assertEqual(result["status"], "claims_supported")
        self.assertEqual(result["model_attempts"], 0)
        self.assertTrue(result["review_required"])
        self.assertEqual(self.step(), result)

    def test_adaptive_fixture_reacts_to_contradiction(self):
        self.investigation["binding"]["analyzer_classification"] = "outside_weak_list"
        def choose(view):
            self.assertNotIn("evidence", view)
            return "stop" if view["claims"].get("verify_resource") == "contradicted" else "verify_resource"
        first = self.step(mode="scripted_fixture", choose=choose)
        self.assertEqual(first["claims"]["verify_resource"]["status"], "contradicted")
        final = self.step(mode="scripted_fixture", choose=choose)
        self.assertEqual(final["status"], "claim_contradicted")
        self.assertEqual(set(final["claims"]), {"verify_resource"})
        self.assertEqual(final["model_attempts"], 0)

    def test_early_stop_and_invalid_action(self):
        for action in ("confirm", "stop"):
            self.db = self.root / (action + ".sqlite")
            result = self.step(mode="scripted_fixture", choose=lambda _: action)
            self.assertEqual(result["status"], "needs_review")
            self.assertFalse(result["claims"])

    def test_scope_change_and_tampered_source(self):
        self.step()
        with self.assertRaises(AgentError):
            self.step(policy_id="different")
        self.investigation["evidence"]["configuration"]["text"] = "forged"
        with self.assertRaises(AgentError):
            self.step()

    def test_interrupted_reservation_never_repeats(self):
        def interrupt(_):
            raise KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.step(mode="scripted_fixture", choose=interrupt)
        result = self.step(mode="scripted_fixture", choose=lambda _: self.fail("must not call again"))
        self.assertEqual(result["status"], "in_flight")
        self.assertEqual(result["decision_steps"], 1)

    def test_unconfigured_hosted_no_network(self):
        with patch.dict(os.environ, {}, clear=True), patch("app.claim_provider.http.client.HTTPSConnection") as conn:
            result = self.step(mode="hosted")
            self.assertEqual(result["status"], "provider_unavailable")
            self.assertEqual(result["model_attempts"], 0)
            conn.assert_not_called()

    def test_hosted_transport_mock_is_bounded(self):
        env = {"APPSEC_FREE_MODEL": "test/model:free", "APPSEC_PUBLIC_BENCHMARK_CONSENT": "yes",
               "OPENROUTER_API_KEY": "fixture-only", "APPSEC_HOSTED_OPT_IN": "yes",
               "APPSEC_HOSTED_LEDGER": str(self.root / "budget.sqlite"), "APPSEC_HOSTED_MAX_REQUESTS": "2"}
        with patch.dict(os.environ, env, clear=True), patch("app.claim_provider.http.client.HTTPSConnection") as conn:
            response = conn.return_value.getresponse.return_value
            response.status = 200
            response.read.side_effect = [json.dumps({"choices": [{"message": {"content": json.dumps({"action": t})}}], "usage": {"prompt_tokens": 100, "completion_tokens": 10}}).encode()
                                         for t in ("verify_flow", "verify_resource")]
            self.assertEqual(self.step(mode="hosted")["status"], "paused")
            final = self.step(mode="hosted")
            self.assertEqual(final["status"], "claims_supported")
            self.assertEqual(final["model_attempts"], 2)
            self.assertEqual(final["model_responses"], 2)
            self.assertEqual(self.step(mode="hosted"), final)
            self.assertEqual(conn.call_count, 2)
            body = json.loads(conn.return_value.request.call_args.args[2])
            self.assertFalse(body["provider"]["allow_fallbacks"])
            self.assertEqual(set(body["provider"]["max_price"].values()), {0})
            self.assertEqual(json.loads(body["messages"][1]["content"]),
                             {"allowed": ["verify_resource", "stop"], "claims": {"verify_flow": "supported"}})
            self.assertNotIn("MD5", json.dumps(body))

    def test_provider_failure_no_fallback(self):
        env = {"APPSEC_FREE_MODEL": "test/model:free", "APPSEC_PUBLIC_BENCHMARK_CONSENT": "yes",
               "OPENROUTER_API_KEY": "fixture-only", "APPSEC_HOSTED_OPT_IN": "yes",
               "APPSEC_HOSTED_LEDGER": str(self.root / "budget.sqlite"), "APPSEC_HOSTED_MAX_REQUESTS": "2"}
        with patch.dict(os.environ, env, clear=True), patch("app.claim_provider.http.client.HTTPSConnection") as conn:
            conn.return_value.getresponse.return_value.status = 429
            result = self.step(mode="hosted")
            self.assertEqual(result["status"], "needs_review")
            self.assertEqual(result["model_attempts"], 1)
            self.assertEqual(result["model_responses"], 0)
            self.assertEqual(result["provider_failure"], "provider_http_429")
            self.assertEqual(self.step(mode="hosted"), result)
            self.assertEqual(conn.call_count, 1)
            with patch.dict(os.environ, {"APPSEC_FREE_MODEL": "test/model"}):
                with self.assertRaises(ProviderUnavailable):
                    choose_claim_tool({"allowed": ["verify_flow", "verify_resource", "stop"], "claims": {}}, "test/model")
                self.assertEqual(conn.call_count, 1)

    def test_evidence_first_single_model_two_real_tools(self):
        env = {"APPSEC_FREE_MODEL": "qwen/qwen3.8-27b", "GROQ_API_KEY": "fixture",
               "APPSEC_GROQ_FREE_CONFIRMED": "yes", "APPSEC_PUBLIC_BENCHMARK_CONSENT": "yes",
               "APPSEC_HOSTED_OPT_IN": "yes", "APPSEC_HOSTED_LEDGER": str(self.root / "budget.sqlite"),
               "APPSEC_HOSTED_MAX_REQUESTS": "1"}
        with patch.dict(os.environ, env, clear=True), patch("app.claim_provider.http.client.HTTPSConnection") as conn:
            reply = conn.return_value.getresponse.return_value
            reply.status = 200
            reply.read.return_value = json.dumps({"choices": [{"message": {"content": '{"action":"verify_flow"}'}}],
                                                 "usage": {"prompt_tokens": 140, "completion_tokens": 12}}).encode()
            first = self.step(mode="hosted", policy_id="evidence-first-v2")
            self.assertEqual(first["status"], "paused")
            self.assertEqual(first["claims"]["verify_flow"]["status"], "supported")
            self.assertEqual(first["model_attempts"], 1)
            body = json.loads(conn.return_value.request.call_args.args[2])
            self.assertIn("Prefer gathering evidence", body["messages"][0]["content"])
            self.assertNotIn("MD5", json.dumps(body))
            final = self.step(mode="hosted", policy_id="evidence-first-v2")
            self.assertEqual(final["status"], "claims_supported")
            self.assertEqual(final["model_attempts"], 1)
            self.assertEqual(final["model_responses"], 1)
            self.assertEqual(final["decision_steps"], 2)
            self.assertIn({"event":"policy_selected","tool":"verify_resource",
                           "reason":"remaining_independent_verifier"}, final["events"])
            self.assertTrue(final["review_required"])
            self.assertEqual(self.step(mode="hosted", policy_id="evidence-first-v2"), final)
            self.assertEqual(conn.call_count, 1)
            with closing(sqlite3.connect(env["APPSEC_HOSTED_LEDGER"])) as db:
                self.assertEqual(db.execute("SELECT status,prompt_tokens,completion_tokens FROM requests").fetchall(),
                                 [("completed",140,12)])

    def test_evidence_first_contradiction_stops_without_second_model(self):
        self.investigation["binding"]["analyzer_classification"] = "outside_weak_list"
        env = {"APPSEC_FREE_MODEL":"test/model:free", "OPENROUTER_API_KEY":"fixture",
               "APPSEC_PUBLIC_BENCHMARK_CONSENT":"yes", "APPSEC_HOSTED_OPT_IN":"yes",
               "APPSEC_HOSTED_LEDGER":str(self.root / "budget.sqlite"), "APPSEC_HOSTED_MAX_REQUESTS":"1"}
        with patch.dict(os.environ,env,clear=True), patch("app.claim_agent.choose_claim_tool",return_value="verify_resource") as choose:
            first = self.step(mode="hosted",policy_id="evidence-first-v2")
            self.assertEqual(first["claims"]["verify_resource"]["status"],"contradicted")
            final = self.step(mode="hosted",policy_id="evidence-first-v2")
            self.assertEqual(final["status"],"claim_contradicted")
            self.assertEqual(set(final["claims"]),{"verify_resource"})
            self.assertEqual(final["model_attempts"],1)
            self.assertEqual(final["events"][-1],{"event":"policy_stop","reason":"contradiction"})
            choose.assert_called_once()

    def test_evidence_first_preserves_model_abstention(self):
        env = {"APPSEC_FREE_MODEL":"test/model:free","OPENROUTER_API_KEY":"fixture",
               "APPSEC_PUBLIC_BENCHMARK_CONSENT":"yes","APPSEC_HOSTED_OPT_IN":"yes",
               "APPSEC_HOSTED_LEDGER":str(self.root / "budget.sqlite")}
        with patch.dict(os.environ,env,clear=True), patch("app.claim_agent.choose_claim_tool",return_value="stop") as choose:
            final = self.step(mode="hosted",policy_id="evidence-first-v2")
            self.assertEqual(final["status"],"needs_review")
            self.assertEqual(final["claims"],{})
            self.assertEqual(final["model_responses"],1)
            self.assertEqual(self.step(mode="hosted",policy_id="evidence-first-v2"),final)
            choose.assert_called_once()
