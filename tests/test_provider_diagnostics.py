import json
import os
import unittest
from unittest.mock import patch

from app.claim_provider import ProviderUnavailable, safe_reason, http_reason
from benchmark.inspect_openrouter import inspect_key


class ProviderDiagnosticTest(unittest.TestCase):
    def test_only_known_diagnostics(self):
        self.assertEqual(safe_reason(ProviderUnavailable("secret response")), "provider_failure")
        self.assertEqual(http_reason(404), "provider_http_404")
        self.assertEqual(http_reason(999), "provider_http_other")

    def test_metadata_only_and_redaction(self):
        with patch.dict(os.environ, {"OPENROUTER_API_KEY": "fixture"}, clear=True), patch("benchmark.inspect_openrouter.http.client.HTTPSConnection") as connection:
            response = connection.return_value.getresponse.return_value
            response.status = 200
            response.read.return_value = json.dumps({"data": {"label": "secret", "is_free_tier": True, "usage": 0, "usage_daily": 0}}).encode()
            result = inspect_key()
            self.assertEqual(result["status"], "authenticated")
            self.assertEqual(result["inference_requests"], 0)
            self.assertTrue(result["is_free_tier"])
            self.assertNotIn("secret", json.dumps(result))
            self.assertEqual(connection.return_value.request.call_args.args, ("GET", "/api/v1/key"))

    def test_missing_key_never_connects(self):
        with patch.dict(os.environ, {}, clear=True), patch("benchmark.inspect_openrouter.http.client.HTTPSConnection") as connection:
            self.assertEqual(inspect_key()["status"], "key_missing")
            connection.assert_not_called()
