import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.claim_provider import ProviderUnavailable, choose_claim_tool
from app.hosted_budget import GROQ_MODEL


class GroqProviderTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ledger = Path(tmp.name) / "ledger.sqlite"
        env = patch.dict(os.environ, {
            "APPSEC_FREE_MODEL": GROQ_MODEL,
            "APPSEC_GROQ_FREE_CONFIRMED": "yes",
            "APPSEC_PUBLIC_BENCHMARK_CONSENT": "yes",
            "APPSEC_HOSTED_OPT_IN": "yes",
            "APPSEC_HOSTED_LEDGER": str(self.ledger),
            "APPSEC_HOSTED_MAX_REQUESTS": "1",
            "GROQ_API_KEY": "fixture-groq",
            "OPENROUTER_API_KEY": "fixture-openrouter",
        }, clear=True)
        env.start()
        self.addCleanup(env.stop)
        p = patch("app.claim_provider.http.client.HTTPSConnection")
        self.conn = p.start()
        self.addCleanup(p.stop)
        self.response = self.conn.return_value.getresponse.return_value
        self.response.status = 200
        self.response.read.return_value = json.dumps({
            "choices": [{"message": {"content": '{"action":"verify_flow"}'}}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 10},
        }).encode()

    def choose(self):
        return choose_claim_tool({"allowed": ["verify_resource", "verify_flow", "stop"], "claims": {}}, GROQ_MODEL)

    def test_explicit_free_confirmation(self):
        with patch.dict(os.environ, {"APPSEC_GROQ_FREE_CONFIRMED": "no"}):
            with self.assertRaisesRegex(ProviderUnavailable, "groq_free_tier_unconfirmed"):
                self.choose()
        self.conn.assert_not_called()
        self.assertFalse(self.ledger.exists())

    def test_groq_request_and_single_budget(self):
        self.assertEqual(self.choose(), "verify_flow")
        self.conn.assert_called_once_with("api.groq.com", timeout=20)
        args = self.conn.return_value.request.call_args.args
        self.assertEqual(args[:2], ("POST", "/openai/v1/chat/completions"))
        self.assertEqual(args[3]["Authorization"], "Bearer fixture-groq")
        body = json.loads(args[2])
        self.assertEqual(body["model"], GROQ_MODEL)
        self.assertEqual(body["max_completion_tokens"], 50)
        self.assertEqual(body["reasoning_effort"], "none")
        self.assertEqual(body["response_format"], {"type": "json_object"})
        self.assertNotIn("provider", body)
        self.assertNotIn("max_tokens", body)
        self.assertEqual(json.loads(body["messages"][1]["content"]), {
            "allowed": ["verify_resource", "verify_flow", "stop"], "claims": {}})
        with self.assertRaisesRegex(ProviderUnavailable, "budget_exhausted_or_uncertain"):
            self.choose()
        self.assertEqual(self.conn.call_count, 1)
        with sqlite3.connect(self.ledger) as db:
            self.assertEqual(db.execute("SELECT status,prompt_tokens,completion_tokens FROM requests").fetchall(),
                             [("completed", 100, 10)])

    def test_http_failure_no_retry(self):
        self.response.status = 429
        with self.assertRaisesRegex(ProviderUnavailable, "provider_http_429"):
            self.choose()
        with self.assertRaisesRegex(ProviderUnavailable, "budget_exhausted_or_uncertain"):
            self.choose()
        self.assertEqual(self.conn.call_count, 1)

    def test_unsupported_model_never_dispatches(self):
        with patch.dict(os.environ, {"APPSEC_FREE_MODEL": "openai/gpt-oss-120b"}):
            with self.assertRaises(ProviderUnavailable):
                self.choose()
        self.conn.assert_not_called()
